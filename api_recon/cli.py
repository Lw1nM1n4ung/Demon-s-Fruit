from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import List, Optional

import typer
import yaml
from rich.console import Console
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from .auth_flow import perform_login
from .ai_assist import ai_review_report
from .baseline import baseline_to_requests, diff_baseline, load_baseline, make_baseline_entries, save_baseline
from .chaos_client import fetch_chaos_subdomains
from .core.config import load_config
from .coverage import coverage_from_spec
from .docs_discovery import discover_docs
from .dir_fuzzer import fuzz_paths
from .core.http_utils import RequestConfig
from .idor_compare import compare_idor
from .js_scan import scan_paths, scan_text
from .json_fuzzer import fuzz_json_fields
from .jwt_inspect import analyze_jwt, decode_jwt
from .matrix_runner import run_matrix
from .method_probe import probe_methods
from .notify import format_summary, send_telegram
from .openapi import ApiEndpoint, GeneratedRequest, generate_requests, load_openapi_spec, parse_openapi
from .openapi_runner import RunResult, run_openapi_requests
from .plugins import run_plugins
from .param_fuzzer import fuzz_params
from .reporting.report_html import write_report_html
from .reporting.report_json import write_report_json
from .reporting.report_md import write_report
from .core.response_diff import DiffConfig
from .core.scoring import build_summary
from .core.seclists import DEFAULT_CACHE, SECLISTS_API_DIR_KEYS, SECLISTS_MAP, ensure_seclists_file, sync_all
from .ssti_tester import test_ssti_json, test_ssti_query
from .core.utils import load_wordlist, normalize_base, parse_headers, pretty_json
from .wayback import fetch_wayback_paths
from .core.wordlists import ASSIGN_FIELDS, DEFAULT_STRIP_KEYS, DIR_WORDS, DOC_ENDPOINTS, PARAM_WORDS

app = typer.Typer(add_completion=False, help="Demon's Fruit - API reconnaissance and testing helper")
console = Console()
VERBOSE = False

RATE_PROFILES = {
    "polite": {"rate": 1.0, "retries": 2, "backoff": 1.5, "max_backoff": 8.0, "jitter": 0.2},
    "normal": {"rate": 3.0, "retries": 2, "backoff": 1.0, "max_backoff": 8.0, "jitter": 0.1},
    "aggressive": {"rate": 8.0, "retries": 1, "backoff": 0.5, "max_backoff": 4.0, "jitter": 0.05},
}

ROLE_RANK = {
    "guest": 0,
    "anonymous": 0,
    "user": 1,
    "member": 1,
    "customer": 1,
    "admin": 2,
    "privileged": 2,
    "owner": 2,
}
DIFF_PROFILES = {
    "default": {"mode": "length", "strip_defaults": False},
    "api": {"mode": "both", "strip_defaults": True},
    "strict": {"mode": "hash", "strip_defaults": True},
}


@app.callback()
def _global_options(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
) -> None:
    global VERBOSE
    VERBOSE = verbose


def _coerce_headers(header: Optional[List[str]]) -> dict:
    return parse_headers(header or [])


def _coerce_params(pairs: Optional[List[str]]) -> dict:
    params: dict = {}
    for item in pairs or []:
        if "=" not in item:
            raise typer.BadParameter("Params must look like key=value")
        key, value = item.split("=", 1)
        params[key] = value
    return params


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _load_seclists_words(keys: List[str], cache_dir: Path) -> List[str]:
    words: List[str] = []
    for key in keys:
        path = ensure_seclists_file(key, cache_dir=cache_dir)
        words.extend(load_wordlist(path, []))
    return list(dict.fromkeys(words))


def _load_json_body(body: Optional[str], body_file: Optional[Path]) -> dict:
    if body and body_file:
        raise typer.BadParameter("Use either --body or --body-file, not both")
    if not body and not body_file:
        raise typer.BadParameter("Provide --body or --body-file with a JSON object")
    raw = body
    if body_file is not None:
        raw = body_file.read_text(encoding="utf-8")
    try:
        data = json.loads(raw or "")
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"Invalid JSON body: {exc}") from exc
    if not isinstance(data, dict):
        raise typer.BadParameter("JSON body must be an object (top-level dict)")
    return data


def _coerce_json_value(value: str, parse_json: bool) -> object:
    if not parse_json:
        return value
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"Invalid JSON value: {exc}") from exc


def _parse_identity(identity: str) -> dict:
    if ":" not in identity:
        raise typer.BadParameter("Identity must be name:token")
    name, token = identity.split(":", 1)
    return {"name": name.strip(), "token": token.strip()}


def _endpoints_from_openapi(endpoints: List[ApiEndpoint]) -> List[dict]:
    output = []
    for ep in endpoints:
        output.append(
            {
                "path": ep.path,
                "methods": ep.methods,
                "query_params": ep.query_params,
                "path_params": ep.path_params,
                "has_body": ep.has_body,
                "tags": ep.tags,
            }
        )
    return output


def _load_requests_file(path: Path) -> List[GeneratedRequest]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("requests")
    if not isinstance(items, list):
        raise typer.BadParameter("Requests file must contain a 'requests' list")
    requests: List[GeneratedRequest] = []
    for item in items:
        requests.append(
            GeneratedRequest(
                method=str(item.get("method", "GET")).upper(),
                path=str(item.get("path")),
                params=item.get("params") or {},
                body=item.get("body"),
                operation_id=item.get("operation_id"),
            )
        )
    return requests


def _build_diff_config(
    diff_mode: str,
    strip_key: List[str],
    strip_defaults: bool,
    diff_profile: str | None = None,
) -> DiffConfig:
    if diff_profile and diff_profile in DIFF_PROFILES:
        profile = DIFF_PROFILES[diff_profile]
        diff_mode = profile["mode"]
        strip_defaults = profile["strip_defaults"]
    keys = list(strip_key)
    if strip_defaults:
        keys.extend(DEFAULT_STRIP_KEYS)
    return DiffConfig(mode=diff_mode, strip_keys=keys, strip_defaults=strip_defaults)


def _apply_login(identity_entry: dict, base_url: str, timeout: float, verify: bool) -> None:
    login_cfg = identity_entry.get("login")
    if not login_cfg:
        return
    result = perform_login(login_cfg, base_url=base_url, timeout=timeout, verify=verify)
    if result.token and result.token_header:
        prefix = f"{result.token_prefix} " if result.token_prefix else ""
        identity_entry.setdefault("headers", {})
        identity_entry["headers"][result.token_header] = f"{prefix}{result.token}"
    if result.cookies:
        cookie_header = "; ".join(f"{k}={v}" for k, v in result.cookies.items())
        identity_entry.setdefault("headers", {})
        identity_entry["headers"].setdefault("Cookie", cookie_header)


def _build_request_config(
    rate: Optional[float],
    jitter: float,
    retries: int,
    backoff: float,
    max_backoff: float,
    honor_retry_after: bool,
    verbose: Optional[bool] = None,
) -> RequestConfig:
    if verbose is None:
        verbose = VERBOSE
    return RequestConfig(
        rate=rate,
        jitter=jitter,
        max_retries=retries,
        backoff=backoff,
        max_backoff=max_backoff,
        honor_retry_after=honor_retry_after,
        verbose=bool(verbose),
    )


def _profile_to_request_config(
    profile: Optional[str],
    rate: Optional[float],
    jitter: float,
    retries: int,
    backoff: float,
    max_backoff: float,
    honor_retry_after: bool,
    verbose: Optional[bool] = None,
) -> RequestConfig:
    if profile and profile in RATE_PROFILES:
        settings = RATE_PROFILES[profile]
        rate = rate if rate is not None else settings["rate"]
        jitter = settings["jitter"]
        retries = settings["retries"]
        backoff = settings["backoff"]
        max_backoff = settings["max_backoff"]
    return _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after, verbose)


def _identity_rank(identity: dict) -> int:
    role = str(identity.get("role", "user")).lower()
    return ROLE_RANK.get(role, 1)


@app.command()
def docs(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    wordlist: Path | None = typer.Option(
        None, "--wordlist", "-w", help="Custom list of doc endpoints to probe"
    ),
    concurrency: int = typer.Option(15, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(8.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Probe for exposed API documentation endpoints (OpenAPI/Swagger/GraphQL)."""
    candidates = load_wordlist(wordlist, DOC_ENDPOINTS)
    headers = _coerce_headers(header)

    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    hits = asyncio.run(
        discover_docs(
            base_url=base_url,
            candidates=candidates,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
        )
    )
    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return

    table = Table(title="Doc discovery", show_lines=False)
    table.add_column("Path")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    table.add_column("Content-Type")
    for hit in hits:
        status = str(hit.status) if hit.status is not None else "-"
        length = str(hit.length) if hit.length is not None else "-"
        table.add_row(hit.path, status, length, hit.content_type or "-")
    console.print(table)


@app.command()
def dirs(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    wordlist: Path | None = typer.Option(
        None, "--wordlist", "-w", help="Custom list of paths to fuzz"
    ),
    use_seclists: bool = typer.Option(
        False,
        "--use-seclists",
        help="Use SecLists API endpoint wordlists (common + api_routes) when no custom list is given",
    ),
    seclists_cache: Path = typer.Option(
        DEFAULT_CACHE, "--seclists-cache", help="Cache directory for downloaded SecLists files"
    ),
    method: str = typer.Option("GET", "--method", "-X", help="HTTP method to use"),
    concurrency: int = typer.Option(25, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(8.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    interesting: str = typer.Option(
        "200,201,202,203,204,301,302,307,308,401,403,405",
        "--interesting",
        help="Comma-separated status codes to keep",
    ),
    keep_all: bool = typer.Option(False, "--all", help="Do not filter by status code"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Fuzz directories/paths to find exposed API endpoints."""
    chosen_wordlist = wordlist
    if use_seclists and chosen_wordlist is None:
        words = _load_seclists_words(["dirs", *SECLISTS_API_DIR_KEYS], seclists_cache)
    else:
        words = load_wordlist(chosen_wordlist, DIR_WORDS)
    headers = _coerce_headers(header)
    interesting_set = {int(code.strip()) for code in interesting.split(",") if code.strip()}
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)

    hits = asyncio.run(
        fuzz_paths(
            base_url=base_url,
            paths=words,
            method=method,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            interesting_status=interesting_set,
            keep_all=keep_all,
            request_config=request_config,
        )
    )

    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return

    table = Table(title="Directory fuzz", show_lines=False)
    table.add_column("Path")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    table.add_column("Location")
    for hit in hits:
        table.add_row(
            hit.path,
            str(hit.status) if hit.status is not None else "-",
            str(hit.length) if hit.length is not None else "-",
            hit.location or "-",
        )
    console.print(table)


@app.command()
def params(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    endpoint: str = typer.Argument(..., help="Endpoint path, e.g. /v1/users"),
    wordlist: Path | None = typer.Option(None, "--wordlist", "-w", help="Custom param names"),
    use_seclists: bool = typer.Option(
        False,
        "--use-seclists",
        help="Use SecLists burp-parameter-names list when no custom list is given",
    ),
    seclists_cache: Path = typer.Option(
        DEFAULT_CACHE, "--seclists-cache", help="Cache directory for downloaded SecLists files"
    ),
    method: str = typer.Option("GET", "--method", "-X", help="HTTP method"),
    baseline_param: List[str] = typer.Option(
        [], "--base-param", "-p", metavar="K=V", help="Baseline param(s) to include on every request"
    ),
    value: str = typer.Option("1", "--value", "-v", help="Value to send for fuzz params"),
    length_threshold: int = typer.Option(
        120, "--len-threshold", help="Min body length delta to flag as interesting"
    ),
    diff_mode: str = typer.Option(
        "length", "--diff-mode", help="Diff mode: length, hash, or both"
    ),
    diff_profile: str | None = typer.Option(
        None, "--diff-profile", help="Diff profile: default, api, strict"
    ),
    strip_key: List[str] = typer.Option(
        [], "--strip-key", help="JSON key to ignore during hash diff (repeatable)"
    ),
    strip_key_defaults: bool = typer.Option(
        False, "--strip-key-defaults/--no-strip-key-defaults", help="Ignore common dynamic JSON keys"
    ),
    concurrency: int = typer.Option(15, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(8.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Fuzz query parameters and highlight responses that differ from baseline."""
    chosen_wordlist = wordlist
    if use_seclists and chosen_wordlist is None:
        chosen_wordlist = ensure_seclists_file("params", cache_dir=seclists_cache)
    params_list = load_wordlist(chosen_wordlist, PARAM_WORDS)
    headers = _coerce_headers(header)
    baseline_params = _coerce_params(baseline_param)
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    diff_config = _build_diff_config(diff_mode, strip_key, strip_key_defaults, diff_profile)

    hits = asyncio.run(
        fuzz_params(
            base_url=base_url,
            endpoint=endpoint,
            params=params_list,
            method=method,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            baseline_params=baseline_params,
            value=value,
            length_threshold=length_threshold,
            request_config=request_config,
            diff_config=diff_config,
        )
    )

    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return

    table = Table(title="Parameter fuzz", show_lines=False)
    table.add_column("Param")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    table.add_column("Δ", justify="right")
    table.add_column("Note")
    for hit in hits:
        table.add_row(
            hit.name,
            str(hit.status) if hit.status is not None else "-",
            str(hit.length) if hit.length is not None else "-",
            str(hit.delta) if hit.delta is not None else "-",
            hit.note or hit.error or "-",
        )
    console.print(table)


@app.command()
def methods(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    endpoint: str = typer.Argument(..., help="Endpoint path, e.g. /v1/users/123"),
    methods: str = typer.Option(
        "GET,POST,PUT,PATCH,DELETE,OPTIONS,HEAD", "--methods", help="Comma-separated methods"
    ),
    concurrency: int = typer.Option(4, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(8.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Probe which HTTP methods are accepted on an endpoint."""
    headers = _coerce_headers(header)
    method_list = [m.strip().upper() for m in methods.split(",") if m.strip()]
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)

    hits = asyncio.run(
        probe_methods(
            base_url=base_url,
            endpoint=endpoint,
            methods=method_list,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
        )
    )
    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return

    table = Table(title="Method probe", show_lines=False)
    table.add_column("Method")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    table.add_column("Allow")
    for hit in hits:
        table.add_row(
            hit.method,
            str(hit.status) if hit.status is not None else "-",
            str(hit.length) if hit.length is not None else "-",
            hit.allow or "-",
        )
    console.print(table)


@app.command()
def wayback(
    target: str = typer.Argument(..., help="Domain or URL, e.g. api.example.com"),
    limit: int = typer.Option(50, "--limit", "-l", help="Max results to fetch"),
    timeout: float = typer.Option(8.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Pull archived paths from the Wayback Machine to seed further fuzzing."""
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    paths = asyncio.run(
        fetch_wayback_paths(target=target, limit=limit, timeout=timeout, request_config=request_config)
    )
    if json_out:
        console.print(pretty_json(paths))
        return
    table = Table(title="Wayback paths", show_lines=False)
    table.add_column("#", justify="right")
    table.add_column("Path")
    for idx, path in enumerate(paths, start=1):
        table.add_row(str(idx), path)
    console.print(table)


@app.command()
def wordlists(
    list_builtin: bool = typer.Option(False, "--list", help="List built-in wordlists"),
    list_seclists: bool = typer.Option(False, "--seclists", help="List mapped SecLists files"),
) -> None:
    """List available built-in wordlists and SecLists mappings."""
    if not list_builtin and not list_seclists:
        list_builtin = True
        list_seclists = True

    if list_builtin:
        table = Table(title="Built-in wordlists", show_lines=False)
        table.add_column("Name")
        table.add_column("Count", justify="right")
        table.add_row("docs", str(len(DOC_ENDPOINTS)))
        table.add_row("dirs", str(len(DIR_WORDS)))
        table.add_row("params", str(len(PARAM_WORDS)))
        table.add_row("assign_fields", str(len(ASSIGN_FIELDS)))
        console.print(table)

    if list_seclists:
        table = Table(title="SecLists mappings", show_lines=False)
        table.add_column("Key")
        table.add_column("Path")
        for key, rel in SECLISTS_MAP.items():
            table.add_row(key, rel)
        console.print(table)


@app.command("config-init")
def config_init(
    output: Path = typer.Option(Path("config.yml"), "--output", "-o", help="Write config to this file"),
    base_url: str | None = typer.Option(None, "--base-url", help="Base URL for the target"),
    openapi_url: str | None = typer.Option(None, "--openapi-url", help="OpenAPI spec URL"),
    openapi_file: Path | None = typer.Option(None, "--openapi-file", help="OpenAPI spec file path"),
    include_optional: Optional[bool] = typer.Option(
        None, "--include-optional/--no-include-optional", help="Include optional params/bodies"
    ),
    chaos_domain: str | None = typer.Option(None, "--chaos-domain", help="Chaos root domain"),
    telegram: Optional[bool] = typer.Option(
        None, "--telegram/--no-telegram", help="Include Telegram section"
    ),
    js_path: List[Path] = typer.Option([], "--js-path", help="JS file/dir to scan (repeatable)"),
    js_url: List[str] = typer.Option([], "--js-url", help="JS URL to scan (repeatable)"),
    js_urls_file: Path = typer.Option(Path("js_urls.txt"), "--js-urls-file", help="File with JS URLs"),
    include_identities: Optional[bool] = typer.Option(
        None, "--identities/--no-identities", help="Include identities section"
    ),
    include_endpoints: Optional[bool] = typer.Option(
        None, "--endpoints/--no-endpoints", help="Include endpoints section"
    ),
    plugin: List[Path] = typer.Option([], "--plugin", help="Plugin file to include (repeatable)"),
    interactive: bool = typer.Option(True, "--interactive/--no-interactive", help="Prompt for missing fields"),
    force: bool = typer.Option(False, "--force", help="Overwrite output if it exists"),
) -> None:
    """Interactive config.yml writer."""
    if output.exists() and not force:
        raise typer.BadParameter("Output file exists. Use --force to overwrite.")

    if openapi_url and openapi_file:
        raise typer.BadParameter("Provide --openapi-url or --openapi-file, not both.")

    if interactive:
        typer.echo("This wizard builds a config.yml for full recon and auth testing.")
        typer.echo("Each prompt explains why it matters; you can skip anything optional.")
        typer.echo("")

        if not base_url:
            typer.echo("Base URL is required so every request has a target.")
            base_url = typer.prompt("Base URL", default="https://api.example.com")

        if not openapi_url and not openapi_file:
            typer.echo("OpenAPI spec unlocks method/param/body fuzz and coverage checks.")
            openapi_url = typer.prompt(
                "OpenAPI spec URL (blank to skip)", default="", show_default=False
            ).strip()
            if not openapi_url:
                openapi_url = None
                typer.echo("If you have a local spec file, provide the path now (optional).")
                openapi_file_raw = typer.prompt(
                    "OpenAPI spec file path (blank to skip)", default="", show_default=False
                ).strip()
                if openapi_file_raw:
                    openapi_file = Path(openapi_file_raw)

        if include_optional is None and (openapi_url or openapi_file):
            typer.echo("Include optional params/bodies for deeper coverage (more traffic).")
            include_optional = typer.confirm("Include optional params/bodies?", default=True)

        if openapi_file:
            typer.echo("For portability across systems, store the spec in the project root.")
            copy_spec = typer.confirm("Copy spec to ./openapi.json?", default=True)
            if copy_spec:
                dest = Path("openapi.json")
                if openapi_file.resolve() != dest.resolve():
                    shutil.copyfile(openapi_file, dest)
                openapi_file = dest

        if chaos_domain is None:
            typer.echo("Chaos is optional and finds subdomains (needs PDCP_API_KEY).")
            chaos_domain = typer.prompt(
                "Chaos root domain (blank to skip)", default="", show_default=False
            ).strip() or None

        if telegram is None:
            typer.echo("Telegram alerts send a summary to your channel after the run.")
            telegram = typer.confirm("Include Telegram section?", default=False)

        if not js_path and not js_url:
            typer.echo("JS scan can discover hidden endpoints/secrets in frontend bundles.")
            if js_urls_file.exists():
                js_urls_from_file = [
                    line.strip()
                    for line in js_urls_file.read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.strip().startswith("#")
                ]
                if js_urls_from_file:
                    js_url = js_urls_from_file
                    typer.echo(f"Loaded {len(js_url)} JS URL(s) from {js_urls_file}.")
            if not js_url:
                typer.echo("Tip: you can also store URLs one-per-line in js_urls.txt.")
            js_paths_raw = typer.prompt(
                "JS scan paths (comma-separated, blank to skip)", default="", show_default=False
            ).strip()
            js_urls_raw = typer.prompt(
                "JS scan URLs (comma-separated, blank to skip)", default="", show_default=False
            ).strip()
            if js_paths_raw:
                js_path = [Path(p) for p in _split_csv(js_paths_raw)]
            if js_urls_raw:
                js_url = _split_csv(js_urls_raw)
                if js_url and not js_urls_file.exists():
                    js_urls_file.write_text("\n".join(js_url) + "\n", encoding="utf-8")
                    typer.echo(f"Wrote {len(js_url)} JS URL(s) to {js_urls_file}.")

        if include_identities is None:
            typer.echo("Identities are required for auth tests (matrix/idor/body fuzz).")
            include_identities = typer.confirm("Include identities section?", default=True)
        if include_endpoints is None:
            typer.echo("Endpoints define what the auth matrix should test.")
            include_endpoints = typer.confirm("Include endpoints section?", default=True)
    else:
        if not base_url:
            raise typer.BadParameter("Provide --base-url or use --interactive.")

    if include_optional is None:
        include_optional = True
    if telegram is None:
        telegram = False
    if include_identities is None:
        include_identities = True
    if include_endpoints is None:
        include_endpoints = True

    spec = None
    if openapi_url or openapi_file:
        try:
            spec = load_openapi_spec(spec_file=openapi_file, spec_url=openapi_url, timeout=10.0, verify=True)
        except Exception as exc:  # noqa: BLE001
            typer.echo(f"Warning: could not parse OpenAPI spec: {exc}")

    cfg: dict = {"base_url": base_url}

    if openapi_url or openapi_file:
        openapi_cfg: dict = {"include_optional": bool(include_optional)}
        if openapi_url:
            openapi_cfg["url"] = openapi_url
        if openapi_file:
            try:
                openapi_cfg["file"] = str(openapi_file.relative_to(Path.cwd()))
            except ValueError:
                openapi_cfg["file"] = str(openapi_file)
        cfg["openapi"] = openapi_cfg

    if chaos_domain:
        cfg["chaos"] = {"domain": chaos_domain, "api_key": "${PDCP_API_KEY}"}

    if telegram:
        cfg["telegram"] = {"token": "${TELEGRAM_BOT_TOKEN}", "chat_id": "${TELEGRAM_CHAT_ID}"}

    if js_path or js_url:
        js_cfg: dict = {}
        if js_path:
            js_cfg["paths"] = [str(p) for p in js_path]
        if js_url:
            js_cfg["urls"] = list(js_url)
        cfg["js_scan"] = js_cfg

    if include_identities:
        cfg["identities"] = [
            {"name": "user", "token": "${USER_TOKEN}", "headers": {"Accept": "application/json"}},
            {"name": "admin", "token": "${ADMIN_TOKEN}", "headers": {"Accept": "application/json"}},
        ]

    if include_endpoints:
        endpoints = []
        if spec is not None:
            _, openapi_endpoints = parse_openapi(spec, server_override=None)
            for ep in openapi_endpoints:
                for method in ep.methods:
                    endpoints.append({"path": ep.path, "method": method})
        if endpoints:
            cfg["endpoints"] = endpoints
        else:
            cfg["endpoints"] = [
                {"path": "/v1/users/{id}", "method": "GET", "ids": [1, 2], "sensitive": True},
                {"path": "/v1/users/{id}", "method": "PUT", "ids": [1], "sensitive": True},
                {"path": "/v1/search", "method": "GET", "params": {"q": "test"}},
            ]

    if plugin:
        cfg["plugins"] = [str(p) for p in plugin]

    output.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    console.print(f"Wrote config to {output}")


@app.command("js-scan")
def js_scan(
    path: List[Path] = typer.Option([], "--path", "-p", help="File or directory to scan (repeatable)"),
    url: List[str] = typer.Option([], "--url", help="Remote JS URL to scan (repeatable)"),
    extensions: str = typer.Option("js,mjs,cjs", "--ext", help="Comma-separated extensions"),
    endpoints: bool = typer.Option(True, "--endpoints/--no-endpoints", help="Detect API endpoints"),
    secrets: bool = typer.Option(True, "--secrets/--no-secrets", help="Detect hardcoded secrets"),
    graphql: bool = typer.Option(True, "--graphql/--no-graphql", help="Detect GraphQL ops/URLs"),
    websocket: bool = typer.Option(True, "--websocket/--no-websocket", help="Detect ws/wss URLs"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Scan JavaScript for API endpoints, secrets, GraphQL, and WebSocket URLs."""
    exts = [ext.strip() if ext.startswith(".") else f".{ext.strip()}" for ext in extensions.split(",")]
    findings = []

    if path:
        findings.extend(scan_paths(path, exts, endpoints, secrets, graphql, websocket))

    if url:
        import httpx

        with httpx.Client(timeout=timeout, verify=verify, follow_redirects=True) as client:
            for target in url:
                resp = client.get(target)
                resp.raise_for_status()
                findings.extend(
                    scan_text(
                        resp.text,
                        label=target,
                        endpoints=endpoints,
                        secrets=secrets,
                        graphql=graphql,
                        websocket=websocket,
                    )
                )

    if json_out:
        console.print(pretty_json([f.__dict__ for f in findings]))
        return

    table = Table(title="JS Scan Findings", show_lines=False)
    table.add_column("Kind")
    table.add_column("Value")
    table.add_column("File")
    table.add_column("Line", justify="right")
    for finding in findings:
        table.add_row(finding.kind, finding.value, finding.file, str(finding.line))
    console.print(table)


@app.command()
def openapi(
    spec_url: str | None = typer.Option(None, "--spec-url", help="URL to OpenAPI/Swagger spec"),
    spec_file: Path | None = typer.Option(None, "--spec-file", help="Path to OpenAPI/Swagger spec"),
    server: str | None = typer.Option(None, "--server", help="Override server/base URL"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write endpoints to JSON file"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Parse an OpenAPI/Swagger spec and list endpoints."""
    spec = load_openapi_spec(spec_file=spec_file, spec_url=spec_url, timeout=timeout, verify=verify)
    base_url, endpoints = parse_openapi(spec, server_override=server)
    payload = {"base_url": base_url, "endpoints": _endpoints_from_openapi(endpoints)}

    if output:
        output.write_text(pretty_json(payload), encoding="utf-8")

    if json_out or output:
        console.print(pretty_json(payload))
        return

    table = Table(title="OpenAPI endpoints", show_lines=False)
    table.add_column("Path")
    table.add_column("Methods")
    table.add_column("Query Params")
    for ep in endpoints:
        table.add_row(ep.path, ",".join(ep.methods), ",".join(ep.query_params) or "-")
    console.print(table)


@app.command("openapi-gen")
def openapi_gen(
    spec_url: str | None = typer.Option(None, "--spec-url", help="URL to OpenAPI/Swagger spec"),
    spec_file: Path | None = typer.Option(None, "--spec-file", help="Path to OpenAPI/Swagger spec"),
    server: str | None = typer.Option(None, "--server", help="Override server/base URL"),
    include_optional: bool = typer.Option(
        False, "--include-optional", help="Include optional parameters in generated requests"
    ),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write requests to JSON file"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Generate sample requests from an OpenAPI/Swagger spec."""
    spec = load_openapi_spec(spec_file=spec_file, spec_url=spec_url, timeout=timeout, verify=verify)
    base_url, requests = generate_requests(spec, include_optional=include_optional, server_override=server)
    payload = {
        "base_url": base_url,
        "requests": [
            {
                "method": req.method,
                "path": req.path,
                "params": req.params,
                "body": req.body,
                "operation_id": req.operation_id,
            }
            for req in requests
        ],
    }

    if output:
        output.write_text(pretty_json(payload), encoding="utf-8")

    if json_out or output:
        console.print(pretty_json(payload))
        return

    table = Table(title="OpenAPI generated requests", show_lines=False)
    table.add_column("Method")
    table.add_column("Path")
    table.add_column("Params")
    for req in requests:
        table.add_row(req.method, req.path, ",".join(req.params.keys()) or "-")
    console.print(table)


@app.command("openapi-run")
def openapi_run(
    spec_url: str | None = typer.Option(None, "--spec-url", help="URL to OpenAPI/Swagger spec"),
    spec_file: Path | None = typer.Option(None, "--spec-file", help="Path to OpenAPI/Swagger spec"),
    requests_file: Path | None = typer.Option(None, "--requests-file", help="JSON from openapi-gen"),
    base_url: str | None = typer.Option(None, "--base-url", help="Override base URL"),
    server: str | None = typer.Option(None, "--server", help="Override server/base URL"),
    include_optional: bool = typer.Option(
        False, "--include-optional", help="Include optional parameters in generated requests"
    ),
    limit: int = typer.Option(50, "--limit", help="Max requests to execute"),
    method_filter: str | None = typer.Option(None, "--methods", help="Comma-separated methods"),
    header: List[str] = typer.Option([], "--header", "-H", help="Header key:value", metavar="K:V"),
    diff_profile: str | None = typer.Option(
        None, "--diff-profile", help="Diff profile: default, api, strict"
    ),
    diff_mode: str = typer.Option("hash", "--diff-mode", help="Diff mode: length, hash, both"),
    strip_key: List[str] = typer.Option(
        [], "--strip-key", help="JSON key to ignore during hash diff (repeatable)"
    ),
    strip_key_defaults: bool = typer.Option(
        False, "--strip-key-defaults/--no-strip-key-defaults", help="Ignore common dynamic JSON keys"
    ),
    capture_dir: Path | None = typer.Option(None, "--capture-dir", help="Save request/response pairs"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    concurrency: int = typer.Option(8, "--concurrency", "-c", help="Concurrent requests"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write results to JSON file"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Run generated OpenAPI requests against a live target."""
    if requests_file:
        requests = _load_requests_file(requests_file)
        base = base_url
    else:
        spec = load_openapi_spec(spec_file=spec_file, spec_url=spec_url, timeout=timeout, verify=verify)
        base, requests = generate_requests(spec, include_optional=include_optional, server_override=server)

    if base_url:
        base = base_url
    if not base:
        raise typer.BadParameter("Base URL missing (use --base-url or spec server)")

    if method_filter:
        allowed = {m.strip().upper() for m in method_filter.split(",") if m.strip()}
        requests = [r for r in requests if r.method in allowed]

    if limit > 0:
        requests = requests[:limit]

    headers = _coerce_headers(header)
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    diff_config = _build_diff_config(diff_mode, strip_key, strip_key_defaults, diff_profile)

    results = asyncio.run(
        run_openapi_requests(
            base_url=base,
            requests=requests,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
            diff_config=diff_config,
            capture_dir=capture_dir,
        )
    )

    payload = {
        "base_url": base,
        "results": [r.__dict__ for r in results],
    }
    if output:
        output.write_text(pretty_json(payload), encoding="utf-8")
    if json_out or output:
        console.print(pretty_json(payload))
        return

    table = Table(title="OpenAPI run results", show_lines=False)
    table.add_column("Method")
    table.add_column("Path")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    for res in results:
        table.add_row(
            res.method,
            res.path,
            str(res.status) if res.status is not None else "-",
            str(res.length) if res.length is not None else "-",
        )
    console.print(table)


@app.command("openapi-coverage")
def openapi_coverage(
    spec_url: str | None = typer.Option(None, "--spec-url", help="URL to OpenAPI/Swagger spec"),
    spec_file: Path | None = typer.Option(None, "--spec-file", help="Path to OpenAPI/Swagger spec"),
    results_file: Path = typer.Option(..., "--results", help="Results JSON from openapi-run or baseline"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Compare OpenAPI spec coverage against executed results."""
    spec = load_openapi_spec(spec_file=spec_file, spec_url=spec_url, timeout=timeout, verify=verify)
    _, endpoints = parse_openapi(spec)
    raw = json.loads(results_file.read_text(encoding="utf-8"))
    results_items = raw.get("results")
    if results_items is None and "entries" in raw:
        results_items = [
            {"method": entry.get("method"), "path": entry.get("path")} for entry in raw.get("entries", [])
        ]
    if not isinstance(results_items, list):
        raise typer.BadParameter("Results file missing results/entries list")
    results = [
        RunResult(
            method=str(item.get("method", "GET")).upper(),
            path=str(item.get("path")),
            url="",
            status=None,
            length=None,
            body_hash=None,
        )
        for item in results_items
    ]
    coverage = coverage_from_spec(endpoints, results)
    payload = {
        "total": coverage.total,
        "covered": coverage.covered,
        "missing": coverage.missing,
        "missing_keys": sorted(list(coverage.missing_keys))[:200],
    }
    if json_out:
        console.print(pretty_json(payload))
        return
    console.print(f"Coverage: {coverage.covered}/{coverage.total} (missing {coverage.missing})")


@app.command("baseline-save")
def baseline_save(
    spec_url: str | None = typer.Option(None, "--spec-url", help="URL to OpenAPI/Swagger spec"),
    spec_file: Path | None = typer.Option(None, "--spec-file", help="Path to OpenAPI/Swagger spec"),
    requests_file: Path | None = typer.Option(None, "--requests-file", help="JSON from openapi-gen"),
    base_url: str | None = typer.Option(None, "--base-url", help="Override base URL"),
    server: str | None = typer.Option(None, "--server", help="Override server/base URL"),
    include_optional: bool = typer.Option(
        False, "--include-optional", help="Include optional parameters in generated requests"
    ),
    limit: int = typer.Option(50, "--limit", help="Max requests to execute"),
    header: List[str] = typer.Option([], "--header", "-H", help="Header key:value", metavar="K:V"),
    capture_dir: Path | None = typer.Option(None, "--capture-dir", help="Save request/response pairs"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    concurrency: int = typer.Option(8, "--concurrency", "-c", help="Concurrent requests"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    output: Path = typer.Option(Path("baseline.json"), "--output", "-o", help="Baseline output file"),
) -> None:
    """Create a baseline snapshot for drift detection."""
    if requests_file:
        requests = _load_requests_file(requests_file)
        base = base_url
    else:
        spec = load_openapi_spec(spec_file=spec_file, spec_url=spec_url, timeout=timeout, verify=verify)
        base, requests = generate_requests(spec, include_optional=include_optional, server_override=server)

    if base_url:
        base = base_url
    if not base:
        raise typer.BadParameter("Base URL missing (use --base-url or spec server)")

    if limit > 0:
        requests = requests[:limit]

    headers = _coerce_headers(header)
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    diff_config = _build_diff_config("hash", [], False, "strict")

    results = asyncio.run(
        run_openapi_requests(
            base_url=base,
            requests=requests,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
            diff_config=diff_config,
            capture_dir=capture_dir,
        )
    )
    entries = make_baseline_entries(requests, results)
    save_baseline(output, base, entries)
    console.print(f"Wrote baseline to {output}")


@app.command("baseline-diff")
def baseline_diff(
    baseline_file: Path = typer.Option(..., "--baseline", help="Baseline file from baseline-save"),
    base_url: str | None = typer.Option(None, "--base-url", help="Override base URL"),
    header: List[str] = typer.Option([], "--header", "-H", help="Header key:value", metavar="K:V"),
    capture_dir: Path | None = typer.Option(None, "--capture-dir", help="Save request/response pairs"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    concurrency: int = typer.Option(8, "--concurrency", "-c", help="Concurrent requests"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Compare current responses against a saved baseline."""
    data = load_baseline(baseline_file)
    base = base_url or data.get("base_url")
    if not base:
        raise typer.BadParameter("Base URL missing (use --base-url or baseline file)")

    requests = baseline_to_requests(data.get("entries", []))
    headers = _coerce_headers(header)
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    diff_config = _build_diff_config("hash", [], False, "strict")

    results = asyncio.run(
        run_openapi_requests(
            base_url=base,
            requests=requests,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
            diff_config=diff_config,
            capture_dir=capture_dir,
        )
    )
    diffs = diff_baseline(data.get("entries", []), results)

    if json_out:
        console.print(pretty_json([d.__dict__ for d in diffs]))
        return

    table = Table(title="Baseline drift", show_lines=False)
    table.add_column("Method")
    table.add_column("Path")
    table.add_column("Before", justify="right")
    table.add_column("After", justify="right")
    table.add_column("Note")
    for diff in diffs:
        before = str(diff.status_before) if diff.status_before is not None else "-"
        after = str(diff.status_after) if diff.status_after is not None else "-"
        table.add_row(diff.method, diff.path, before, after, diff.note)
    console.print(table)


@app.command()
def chaos(
    domain: str = typer.Argument(..., help="Root domain, e.g. example.com"),
    api_key: str | None = typer.Option(None, "--api-key", help="Chaos API key"),
    api_key_env: str = typer.Option("PDCP_API_KEY", "--api-key-env", help="Env var for API key"),
    timeout: float = typer.Option(12.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Fetch subdomains from ProjectDiscovery Chaos (API key required)."""
    key = api_key or os.getenv(api_key_env)
    if not key:
        raise typer.BadParameter("Provide --api-key or set --api-key-env")
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    subdomains = asyncio.run(
        fetch_chaos_subdomains(domain=domain, api_key=key, timeout=timeout, request_config=request_config)
    )

    if json_out:
        console.print(pretty_json({"domain": domain, "subdomains": subdomains}))
        return

    table = Table(title="Chaos subdomains", show_lines=False)
    table.add_column("#", justify="right")
    table.add_column("Subdomain")
    for idx, sub in enumerate(subdomains, start=1):
        table.add_row(str(idx), sub)
    console.print(table)


@app.command()
def matrix(
    base_url: str | None = typer.Option(None, "--base-url", help="Base URL, e.g. https://api.example.com"),
    config: Path | None = typer.Option(None, "--config", help="Config file (YAML/JSON)"),
    endpoint: List[str] = typer.Option([], "--endpoint", "-e", help="Endpoint path or 'METHOD /path'"),
    identity: List[str] = typer.Option(
        [], "--identity", "-i", help="Identity as name:token (repeatable)"
    ),
    id_value: List[str] = typer.Option([], "--id", help="Object ID(s) for {id} placeholders"),
    param: str | None = typer.Option(None, "--param", help="Query param to receive object id"),
    header: List[str] = typer.Option([], "--header", "-H", help="Common header key:value", metavar="K:V"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    concurrency: int = typer.Option(8, "--concurrency", "-c", help="Concurrent requests"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm you are authorized to test the target"
    ),
) -> None:
    """Run an auth matrix across identities and endpoints (authorized only)."""
    if not i_am_authorized:
        raise typer.BadParameter("Refusing to send without --i-am-authorized")

    cfg = {}
    if config:
        cfg = load_config(config)

    resolved_base = base_url or cfg.get("base_url")
    if not resolved_base:
        raise typer.BadParameter("Provide --base-url or config.base_url")

    identities_cfg = cfg.get("identities") if cfg else None
    if identities_cfg is None:
        identities_cfg = [_parse_identity(item) for item in identity]
    if not identities_cfg:
        raise typer.BadParameter("Provide --identity entries or config.identities")

    endpoints_cfg = cfg.get("endpoints") if cfg else None
    if endpoints_cfg is None:
        endpoints_cfg = []
        for item in endpoint:
            if " " in item:
                method, path = item.split(" ", 1)
                endpoints_cfg.append({"path": path.strip(), "method": method.strip()})
            else:
                endpoints_cfg.append({"path": item.strip(), "method": "GET"})

    if not endpoints_cfg:
        raise typer.BadParameter("Provide --endpoint entries or config.endpoints")

    if id_value:
        for entry in endpoints_cfg:
            entry.setdefault("ids", id_value)
    if param:
        for entry in endpoints_cfg:
            entry.setdefault("param", param)

    headers_common = _coerce_headers(header)
    for identity_entry in identities_cfg:
        identity_headers = identity_entry.get("headers") or {}
        identity_entry["headers"] = {**headers_common, **identity_headers}
        if identity_entry.get("token") and "Authorization" not in identity_entry["headers"]:
            identity_entry["headers"]["Authorization"] = f"Bearer {identity_entry.get('token')}"
        _apply_login(identity_entry, base_url=resolved_base, timeout=timeout, verify=verify)

    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    rows = asyncio.run(
        run_matrix(
            base_url=resolved_base,
            endpoints=endpoints_cfg,
            identities=identities_cfg,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
        )
    )

    if json_out:
        console.print(pretty_json([row.__dict__ for row in rows]))
        return

    table = Table(title="Auth matrix", show_lines=False)
    table.add_column("Endpoint")
    table.add_column("Method")
    table.add_column("ID")
    for ident in identities_cfg:
        table.add_column(str(ident.get("name", "id")))
    for row in rows:
        values = []
        for entry in row.entries:
            if entry.status is None:
                values.append("-")
            else:
                values.append(str(entry.status))
        table.add_row(row.endpoint, row.method, row.object_id or "-", *values)
    console.print(table)


@app.command()
def full(
    base_url: str | None = typer.Option(None, "--base-url", help="Base URL, e.g. https://api.example.com"),
    config: Path | None = typer.Option(None, "--config", help="Config file (YAML/JSON)"),
    use_identities: bool = typer.Option(
        True, "--use-identities/--no-identities", help="Use identities from config (auth features)"
    ),
    openapi_url: str | None = typer.Option(None, "--openapi-url", help="OpenAPI/Swagger spec URL"),
    openapi_file: Path | None = typer.Option(None, "--openapi-file", help="OpenAPI/Swagger spec file"),
    chaos_domain: str | None = typer.Option(None, "--chaos-domain", help="Root domain for Chaos"),
    chaos_key: str | None = typer.Option(None, "--chaos-key", help="Chaos API key"),
    chaos_key_env: str = typer.Option("PDCP_API_KEY", "--chaos-key-env", help="Env var for Chaos key"),
    report: Path = typer.Option(Path("report.md"), "--report", help="Report output file"),
    report_format: str = typer.Option("md", "--report-format", help="Report format: md|json|html"),
    include_matrix: bool = typer.Option(False, "--include-matrix", help="Include auth matrix in report"),
    include_body_fuzz: bool = typer.Option(
        False, "--include-body-fuzz", help="Include OpenAPI-driven body fuzzing"
    ),
    progress: bool = typer.Option(True, "--progress/--no-progress", help="Show progress bar"),
    include_js_scan: bool = typer.Option(
        False, "--include-js-scan", help="Include JavaScript scan in report"
    ),
    use_seclists: bool = typer.Option(
        False,
        "--use-seclists",
        help="Use SecLists API wordlists for dir/param fuzzing",
    ),
    seclists_cache: Path = typer.Option(
        DEFAULT_CACHE, "--seclists-cache", help="Cache directory for downloaded SecLists files"
    ),
    js_path: List[Path] = typer.Option([], "--js-path", help="JS file/dir to scan (repeatable)"),
    js_url: List[str] = typer.Option([], "--js-url", help="JS URL to scan (repeatable)"),
    js_extensions: str = typer.Option("js,mjs,cjs", "--js-ext", help="JS extensions to scan"),
    js_endpoints: bool = typer.Option(True, "--js-endpoints/--no-js-endpoints", help="Find endpoints"),
    js_secrets: bool = typer.Option(True, "--js-secrets/--no-js-secrets", help="Find hardcoded secrets"),
    js_graphql: bool = typer.Option(True, "--js-graphql/--no-js-graphql", help="Find GraphQL indicators"),
    js_websocket: bool = typer.Option(True, "--js-websocket/--no-js-websocket", help="Find WebSocket URLs"),
    auth_identity: str | None = typer.Option(
        None, "--auth-identity", help="Identity name for body fuzzing"
    ),
    body_fuzz_limit: int = typer.Option(3, "--body-fuzz-limit", help="Max body endpoints to fuzz"),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm you are authorized to test the target"
    ),
    telegram: bool = typer.Option(False, "--telegram", help="Send report summary to Telegram"),
    telegram_token: str | None = typer.Option(None, "--telegram-token", help="Telegram bot token"),
    telegram_chat_id: str | None = typer.Option(None, "--telegram-chat-id", help="Telegram chat id"),
    plugin: List[Path] = typer.Option([], "--plugin", help="Run plugin script(s) after scan"),
    profile: str | None = typer.Option(None, "--profile", help="Rate profile: polite|normal|aggressive"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    concurrency: int = typer.Option(15, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    param_endpoint: str | None = typer.Option(
        None, "--param-endpoint", help="Endpoint for param fuzz (optional)"
    ),
    param_limit: int = typer.Option(1, "--param-limit", help="Max endpoints to param-fuzz"),
    method_limit: int = typer.Option(30, "--method-limit", help="Max endpoints to method-probe"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON summary"),
) -> None:
    """Run an end-to-end recon workflow and write a Markdown report."""
    cfg = load_config(config) if config else {}

    resolved_base = base_url or cfg.get("base_url")
    if not resolved_base:
        raise typer.BadParameter("Provide --base-url or config.base_url")

    headers = _coerce_headers(header)
    request_config = _profile_to_request_config(
        profile, rate, jitter, retries, backoff, max_backoff, honor_retry_after
    )

    sections = []
    notes = []

    step_count = 6  # docs, dirs, wayback, openapi, methods, params
    if chaos_domain or (cfg.get("chaos") or {}).get("domain"):
        step_count += 1
    if include_matrix:
        step_count += 1
    if include_body_fuzz:
        step_count += 1
    if include_js_scan:
        step_count += 1

    progress_bar = None
    task_id = None
    if progress:
        progress_bar = Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            transient=True,
        )
        progress_bar.start()
        task_id = progress_bar.add_task("Starting", total=step_count)

    def advance(step_name: str) -> None:
        if progress_bar and task_id is not None:
            progress_bar.update(task_id, description=step_name)
            progress_bar.advance(task_id, 1)

    identities_cfg = cfg.get("identities") or []
    if not use_identities:
        identities_cfg = []
    if identities_cfg:
        for identity_entry in identities_cfg:
            identity_headers = identity_entry.get("headers") or {}
            identity_entry["headers"] = {**headers, **identity_headers}
            if identity_entry.get("token") and "Authorization" not in identity_entry["headers"]:
                identity_entry["headers"]["Authorization"] = f"Bearer {identity_entry.get('token')}"
            _apply_login(identity_entry, base_url=resolved_base, timeout=timeout, verify=verify)

    dir_words = DIR_WORDS
    param_words = PARAM_WORDS
    if use_seclists:
        dir_words = _load_seclists_words(["dirs", *SECLISTS_API_DIR_KEYS], seclists_cache)
        param_words = load_wordlist(ensure_seclists_file("params", cache_dir=seclists_cache), PARAM_WORDS)

    doc_hits = asyncio.run(
        discover_docs(
            base_url=resolved_base,
            candidates=DOC_ENDPOINTS,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            request_config=request_config,
        )
    )
    advance("Doc discovery")
    sections.append(
        (
            "Doc Discovery",
            ["Path", "Status", "Length", "Content-Type"],
            [
                [
                    hit.path,
                    str(hit.status) if hit.status is not None else "-",
                    str(hit.length) if hit.length is not None else "-",
                    hit.content_type or "-",
                ]
                for hit in doc_hits
            ],
        )
    )

    dir_hits = asyncio.run(
        fuzz_paths(
            base_url=resolved_base,
            paths=dir_words,
            method="GET",
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            interesting_status={200, 201, 202, 203, 204, 301, 302, 307, 308, 401, 403, 405},
            keep_all=False,
            request_config=request_config,
        )
    )
    advance("Directory fuzz")
    sections.append(
        (
            "Directory Fuzz",
            ["Path", "Status", "Length", "Location"],
            [
                [
                    hit.path,
                    str(hit.status) if hit.status is not None else "-",
                    str(hit.length) if hit.length is not None else "-",
                    hit.location or "-",
                ]
                for hit in dir_hits
            ],
        )
    )

    wayback_paths = asyncio.run(
        fetch_wayback_paths(
            target=resolved_base, limit=50, timeout=timeout, request_config=request_config
        )
    )
    advance("Wayback")
    sections.append(
        (
            "Wayback Paths",
            ["#",
             "Path"],
            [[str(idx), path] for idx, path in enumerate(wayback_paths, start=1)],
        )
    )

    spec_url = openapi_url or (cfg.get("openapi") or {}).get("url")
    spec_file = openapi_file or (
        Path(cfg.get("openapi", {}).get("file")) if cfg.get("openapi", {}).get("file") else None
    )
    openapi_base = None
    openapi_endpoints: List[ApiEndpoint] = []
    openapi_requests: List[GeneratedRequest] = []
    if spec_url or spec_file:
        spec = load_openapi_spec(spec_file=spec_file, spec_url=spec_url, timeout=timeout, verify=verify)
        openapi_base, openapi_endpoints = parse_openapi(
            spec, server_override=cfg.get("openapi", {}).get("server")
        )
        _, openapi_requests = generate_requests(
            spec,
            include_optional=bool((cfg.get("openapi") or {}).get("include_optional", False)),
            server_override=cfg.get("openapi", {}).get("server"),
        )
        sections.append(
            (
                "OpenAPI Endpoints",
                ["Path", "Methods", "Query Params"],
                [
                    [ep.path, ",".join(ep.methods), ",".join(ep.query_params) or "-"]
                    for ep in openapi_endpoints
                ],
            )
        )
        if openapi_base:
            notes.append(f"OpenAPI base URL: {openapi_base}")
    else:
        notes.append("OpenAPI skipped: no spec provided.")
    advance("OpenAPI parse")

    method_rows = []
    if openapi_endpoints:
        for ep in openapi_endpoints[:method_limit]:
            hits = asyncio.run(
                probe_methods(
                    base_url=resolved_base,
                    endpoint=ep.path,
                    methods=ep.methods or ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
                    headers=headers,
                    verify=verify,
                    timeout=timeout,
                    concurrency=min(4, concurrency),
                    request_config=request_config,
                )
            )
            for hit in hits:
                method_rows.append(
                    [
                        ep.path,
                        hit.method,
                        str(hit.status) if hit.status is not None else "-",
                        str(hit.length) if hit.length is not None else "-",
                        hit.allow or "-",
                    ]
                )
        sections.append(("Method Probe", ["Path", "Method", "Status", "Length", "Allow"], method_rows))
    else:
        notes.append("Method probe skipped: no OpenAPI endpoints.")
    advance("Method probe")

    if openapi_endpoints and (param_endpoint or param_limit > 0):
        request_targets: List[GeneratedRequest] = []
        if param_endpoint:
            request_targets = [
                GeneratedRequest(
                    method="GET", path=param_endpoint, params={}, body=None, operation_id=None
                )
            ]
        else:
            for req in openapi_requests:
                if req.params:
                    request_targets.append(req)
                if len(request_targets) >= param_limit:
                    break
        for req in request_targets:
            hits = asyncio.run(
                fuzz_params(
                    base_url=resolved_base,
                    endpoint=req.path,
                    params=param_words,
                    method=req.method or "GET",
                    headers=headers,
                    verify=verify,
                    timeout=timeout,
                    concurrency=min(10, concurrency),
                    baseline_params={k: str(v) for k, v in req.params.items()},
                    value="1",
                    length_threshold=120,
                    request_config=request_config,
                )
            )
            sections.append(
                (
                    f"Param Fuzz ({req.path})",
                    ["Param", "Status", "Length", "Δ", "Note"],
                    [
                        [
                            hit.name,
                            str(hit.status) if hit.status is not None else "-",
                            str(hit.length) if hit.length is not None else "-",
                            str(hit.delta) if hit.delta is not None else "-",
                            hit.note or hit.error or "-",
                        ]
                        for hit in hits
                    ],
                )
            )
    else:
        notes.append("Param fuzz skipped: no OpenAPI endpoints.")
    advance("Param fuzz")

    chaos_domain_final = chaos_domain or (cfg.get("chaos") or {}).get("domain")
    chaos_key_final = chaos_key or os.getenv(chaos_key_env) or (cfg.get("chaos") or {}).get("api_key")
    if chaos_domain_final and chaos_key_final:
        subdomains = asyncio.run(
            fetch_chaos_subdomains(
                domain=chaos_domain_final,
                api_key=chaos_key_final,
                timeout=timeout,
                request_config=request_config,
            )
        )
        sections.append(
            (
                "Chaos Subdomains",
                ["#",
                 "Subdomain"],
                [[str(idx), sub] for idx, sub in enumerate(subdomains, start=1)],
            )
        )
        advance("Chaos")

    if include_matrix:
        if not i_am_authorized:
            raise typer.BadParameter("Refusing to run auth matrix without --i-am-authorized")
        endpoints_cfg = cfg.get("endpoints") or []
        if not identities_cfg or not endpoints_cfg:
            notes.append("Auth matrix skipped: config.identities and config.endpoints required.")
            advance("Auth matrix")
        else:
            rows = asyncio.run(
                run_matrix(
                    base_url=resolved_base,
                    endpoints=endpoints_cfg,
                    identities=identities_cfg,
                    verify=verify,
                    timeout=timeout,
                    concurrency=concurrency,
                    request_config=request_config,
                )
            )
            headers_row = ["Endpoint", "Method", "ID"] + [
                str(ident.get("name", "id")) for ident in identities_cfg
            ]
            rows_out = []
            for row in rows:
                values = []
                for entry in row.entries:
                    values.append(str(entry.status) if entry.status is not None else "-")
                rows_out.append([row.endpoint, row.method, row.object_id or "-", *values])
            sections.append(("Auth Matrix", headers_row, rows_out))

            sensitive_paths = {
                str(entry.get("path"))
                for entry in endpoints_cfg
                if entry.get("sensitive") or entry.get("sensitive", False)
            }
            findings_rows = []
            if sensitive_paths:
                min_rank = min(_identity_rank(i) for i in identities_cfg)
                for row in rows:
                    if row.endpoint not in sensitive_paths:
                        continue
                    for idx, entry in enumerate(row.entries):
                        ident = identities_cfg[idx]
                        if _identity_rank(ident) == min_rank and entry.status and 200 <= entry.status < 300:
                            findings_rows.append(
                                [row.endpoint, row.method, str(entry.status), str(ident.get("name", "id"))]
                            )
                            break
            if findings_rows:
                sections.append(
                    ("Auth Matrix Findings", ["Endpoint", "Method", "Status", "Lowest Role"], findings_rows)
                )
            advance("Auth matrix")

    if include_body_fuzz:
        if not i_am_authorized:
            raise typer.BadParameter("Refusing to run body fuzz without --i-am-authorized")
        if not openapi_requests:
            notes.append("Body fuzz skipped: no OpenAPI requests available.")
        else:
            auth_headers = headers
            if identities_cfg:
                chosen = None
                if auth_identity:
                    for ident in identities_cfg:
                        if ident.get("name") == auth_identity:
                            chosen = ident
                            break
                if not chosen:
                    chosen = identities_cfg[0]
                auth_headers = {**headers, **(chosen.get("headers") or {})}

            body_requests = [req for req in openapi_requests if req.body]
            body_requests = body_requests[:body_fuzz_limit]
            for req in body_requests:
                hits = asyncio.run(
                    fuzz_json_fields(
                        base_url=resolved_base,
                        endpoint=req.path,
                        fields=ASSIGN_FIELDS,
                        method=req.method,
                        headers=auth_headers,
                        verify=verify,
                        timeout=timeout,
                        concurrency=min(6, concurrency),
                        baseline_body=req.body or {},
                        value=1,
                        length_threshold=120,
                        request_config=request_config,
                    )
                )
                sections.append(
                    (
                        f"Body Fuzz ({req.path})",
                        ["Field", "Status", "Length", "Δ", "Note"],
                        [
                            [
                                hit.field,
                                str(hit.status) if hit.status is not None else "-",
                                str(hit.length) if hit.length is not None else "-",
                                str(hit.delta) if hit.delta is not None else "-",
                                hit.note or hit.error or "-",
                            ]
                            for hit in hits
                        ],
                    )
                )
        advance("Body fuzz")

    if include_js_scan:
        cfg_js = cfg.get("js_scan") or {}
        scan_paths_list = js_path or [Path(p) for p in cfg_js.get("paths", [])]
        scan_urls_list = js_url or cfg_js.get("urls", [])
        exts = [ext.strip() if ext.startswith(".") else f".{ext.strip()}" for ext in js_extensions.split(",")]

        findings = []
        if scan_paths_list:
            findings.extend(
                scan_paths(scan_paths_list, exts, js_endpoints, js_secrets, js_graphql, js_websocket)
            )
        if scan_urls_list:
            import httpx

            with httpx.Client(timeout=timeout, verify=verify, follow_redirects=True) as client:
                for target in scan_urls_list:
                    resp = client.get(target)
                    resp.raise_for_status()
                    findings.extend(
                        scan_text(
                            resp.text,
                            label=target,
                            endpoints=js_endpoints,
                            secrets=js_secrets,
                            graphql=js_graphql,
                            websocket=js_websocket,
                        )
                    )

        if findings:
            sections.append(
                (
                    "JS Scan",
                    ["Kind", "Value", "File", "Line"],
                    [[f.kind, f.value, f.file, str(f.line)] for f in findings],
                )
            )
        else:
            if not scan_paths_list and not scan_urls_list:
                notes.append("JS scan skipped: no paths or URLs provided.")
            else:
                notes.append("JS scan ran with no findings.")
        advance("JS scan")

    section_counts = [(section[0], len(section[2])) for section in sections]
    summary = build_summary(section_counts)

    plugin_paths = list(plugin)
    for plugin_entry in cfg.get("plugins") or []:
        plugin_paths.append(Path(plugin_entry))
    if plugin_paths:
        context = {
            "base_url": resolved_base,
            "config": cfg,
            "sections": sections,
            "notes": notes,
            "summary": summary,
            "report": report,
        }
        messages = run_plugins(plugin_paths, context)
        notes.extend(messages)

    if json_out:
        console.print(
            pretty_json({"report": str(report), "sections": [s[0] for s in sections], "summary": summary})
        )

    format_lower = report_format.lower()
    if format_lower == "md":
        write_report(report, "API Recon Report", sections, notes=notes, summary=summary)
    elif format_lower == "json":
        write_report_json(report, "API Recon Report", sections, notes=notes, summary=summary)
    elif format_lower == "html":
        write_report_html(report, "API Recon Report", sections, notes=notes, summary=summary)
    else:
        raise typer.BadParameter("--report-format must be md, json, or html")

    if progress_bar and task_id is not None:
        progress_bar.update(task_id, description="Done", completed=step_count)
        progress_bar.stop()

    console.print(f"Wrote report to {report}")

    if telegram:
        token = telegram_token or os.getenv("TELEGRAM_BOT_TOKEN") or (cfg.get("telegram") or {}).get("token")
        chat_id = (
            telegram_chat_id
            or os.getenv("TELEGRAM_CHAT_ID")
            or (cfg.get("telegram") or {}).get("chat_id")
        )
        if not token or not chat_id:
            raise typer.BadParameter("Telegram enabled but token/chat_id missing")
        summary_msg = format_summary(
            "Demon's Fruit Report",
            [(section[0], len(section[2])) for section in sections],
        )
        summary_msg += f"\n\nReport: `{report}`"
        send_telegram(token=token, chat_id=chat_id, message=summary_msg)


@app.command()
def dual(
    base_url: str = typer.Option(..., "--base-url", help="Base URL, e.g. https://api.example.com"),
    config: Path | None = typer.Option(None, "--config", help="Config file (YAML/JSON)"),
    openapi_url: str | None = typer.Option(None, "--openapi-url", help="OpenAPI/Swagger spec URL"),
    openapi_file: Path | None = typer.Option(None, "--openapi-file", help="OpenAPI/Swagger spec file"),
    report_public: Path = typer.Option(Path("report-public.md"), "--report-public", help="Public report"),
    report_auth: Path = typer.Option(Path("report-auth.md"), "--report-auth", help="Auth report"),
    include_matrix: bool = typer.Option(True, "--include-matrix/--no-include-matrix", help="Auth matrix"),
    include_body_fuzz: bool = typer.Option(
        True, "--include-body-fuzz/--no-include-body-fuzz", help="OpenAPI body fuzzing"
    ),
    include_js_scan: bool = typer.Option(
        False, "--include-js-scan/--no-include-js-scan", help="Include JavaScript scan"
    ),
    use_seclists: bool = typer.Option(
        False, "--use-seclists", help="Use SecLists API wordlists for dir/param fuzzing"
    ),
    seclists_cache: Path = typer.Option(
        DEFAULT_CACHE, "--seclists-cache", help="Cache directory for downloaded SecLists files"
    ),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm you are authorized to test the target"
    ),
    telegram: bool = typer.Option(False, "--telegram", help="Send auth report summary to Telegram"),
    profile: str | None = typer.Option(None, "--profile", help="Rate profile: polite|normal|aggressive"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    concurrency: int = typer.Option(15, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
) -> None:
    """Run public (unauth) then authenticated full scans and write two reports."""
    if not i_am_authorized:
        raise typer.BadParameter("dual requires --i-am-authorized for the authenticated run")

    console.rule("[bold]Public (unauthenticated)")
    full(
        base_url=base_url,
        config=config,
        use_identities=False,
        openapi_url=openapi_url,
        openapi_file=openapi_file,
        chaos_domain=None,
        chaos_key=None,
        chaos_key_env="PDCP_API_KEY",
        report=report_public,
        report_format="md",
        include_matrix=False,
        include_body_fuzz=False,
        progress=True,
        include_js_scan=include_js_scan,
        use_seclists=use_seclists,
        seclists_cache=seclists_cache,
        i_am_authorized=False,
        telegram=False,
        profile=profile,
        rate=rate,
        jitter=jitter,
        retries=retries,
        backoff=backoff,
        max_backoff=max_backoff,
        honor_retry_after=honor_retry_after,
        concurrency=concurrency,
        timeout=timeout,
        verify=verify,
        header=header,
        json_out=False,
    )

    console.rule("[bold]Authenticated")
    full(
        base_url=base_url,
        config=config,
        use_identities=True,
        openapi_url=openapi_url,
        openapi_file=openapi_file,
        chaos_domain=None,
        chaos_key=None,
        chaos_key_env="PDCP_API_KEY",
        report=report_auth,
        report_format="md",
        include_matrix=include_matrix,
        include_body_fuzz=include_body_fuzz,
        progress=True,
        include_js_scan=include_js_scan,
        use_seclists=use_seclists,
        seclists_cache=seclists_cache,
        i_am_authorized=True,
        telegram=telegram,
        profile=profile,
        rate=rate,
        jitter=jitter,
        retries=retries,
        backoff=backoff,
        max_backoff=max_backoff,
        honor_retry_after=honor_retry_after,
        concurrency=concurrency,
        timeout=timeout,
        verify=verify,
        header=header,
        json_out=False,
    )


@app.command("ai-review")
def ai_review(
    report: Path = typer.Option(Path("report.md"), "--report", help="Report file to analyze"),
    base_url: str | None = typer.Option(None, "--base-url", help="Base URL for context (optional)"),
    model: str | None = typer.Option(None, "--model", help="OpenAI model (defaults to OPENAI_MODEL)"),
    api_key: str | None = typer.Option(None, "--api-key", help="OpenAI API key (defaults to OPENAI_API_KEY)"),
    max_chars: int = typer.Option(20000, "--max-chars", help="Max report chars to send"),
    max_output_tokens: int = typer.Option(800, "--max-output-tokens", help="Max tokens in AI response"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write AI summary to file"),
) -> None:
    """Use OpenAI to summarize a report with safe, authorized-only guidance."""
    if not report.exists():
        raise typer.BadParameter(f"Report not found: {report}")
    api_key = api_key or os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise typer.BadParameter("Missing OpenAI API key (set OPENAI_API_KEY or --api-key)")
    model = model or os.getenv("OPENAI_MODEL") or "gpt-4.1-mini"

    text = report.read_text(encoding="utf-8", errors="ignore")
    if len(text) > max_chars:
        text = text[:max_chars]

    result = ai_review_report(
        report_text=text,
        model=model,
        api_key=api_key,
        base_url=base_url,
        max_output_tokens=max_output_tokens,
    )
    if output:
        output.write_text(result.text, encoding="utf-8")
        console.print(f"Wrote AI review to {output}")
    else:
        console.print(result.text)

@app.command("seclists-sync")
def seclists_sync(
    cache_dir: Path = typer.Option(DEFAULT_CACHE, "--cache-dir", help="Where to store SecLists files"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Download the small SecLists files referenced by this tool."""
    paths = sync_all(cache_dir=cache_dir)
    payload = {k: str(v) for k, v in paths.items()}
    if json_out:
        console.print(pretty_json(payload))
        return
    table = Table(title="SecLists cache", show_lines=False)
    table.add_column("Key")
    table.add_column("Local path")
    for key, local in payload.items():
        table.add_row(key, local)
    console.print(table)


@app.command()
def jwt(
    token: str | None = typer.Option(None, "--token", "-t", help="JWT string to analyze"),
    token_file: Path | None = typer.Option(None, "--token-file", help="Path to a file containing a JWT"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Decode and sanity-check a JWT (no signature verification)."""
    if not token and token_file is None:
        raise typer.BadParameter("Provide --token or --token-file")
    if token_file is not None:
        token = token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise typer.BadParameter("Empty token")

    try:
        header, payload = decode_jwt(token)
    except Exception as exc:  # noqa: BLE001
        raise typer.BadParameter(f"Failed to decode JWT: {exc}") from exc

    findings = analyze_jwt(header, payload)
    if json_out:
        console.print(
            pretty_json(
                {
                    "header": header,
                    "payload": payload,
                    "findings": [f.__dict__ for f in findings],
                }
            )
        )
        return

    console.print("Header:")
    console.print(pretty_json(header))
    console.print("\nPayload:")
    console.print(pretty_json(payload))
    if not findings:
        console.print("\nNo obvious JWT issues detected.")
        return
    table = Table(title="JWT findings", show_lines=False)
    table.add_column("Severity")
    table.add_column("Finding")
    for finding in findings:
        table.add_row(finding.severity, finding.message)
    console.print(table)


@app.command()
def login(
    url: str = typer.Option(..., "--url", help="Login URL"),
    method: str = typer.Option("POST", "--method", "-X", help="HTTP method"),
    body: str | None = typer.Option(None, "--body", help="JSON body as a string"),
    body_file: Path | None = typer.Option(None, "--body-file", help="Path to JSON body file"),
    form: List[str] = typer.Option([], "--form", help="Form field key=value", metavar="K=V"),
    header: List[str] = typer.Option([], "--header", "-H", help="Header key:value", metavar="K:V"),
    token_field: str | None = typer.Option(None, "--token-field", help="JSON path to token (e.g. data.token)"),
    token_header: str = typer.Option("Authorization", "--token-header", help="Header name for token"),
    token_prefix: str = typer.Option("Bearer", "--token-prefix", help="Prefix for token header"),
    cookie: List[str] = typer.Option([], "--cookie", help="Cookie name to extract (repeatable)"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write JSON output to file"),
    json_out: bool = typer.Option(True, "--json", help="Print JSON output"),
) -> None:
    """Perform a login flow and extract token/cookies for automation."""
    if body or body_file:
        login_body = _load_json_body(body, body_file)
    else:
        login_body = None

    form_map = {}
    for item in form:
        if "=" not in item:
            raise typer.BadParameter("Form values must look like key=value")
        key, value = item.split("=", 1)
        form_map[key] = value

    if login_body and form_map:
        raise typer.BadParameter("Use either --body/--body-file or --form, not both")

    login_cfg = {
        "url": url,
        "method": method,
        "headers": _coerce_headers(header),
        "body": login_body,
        "form": form_map or None,
        "token_field": token_field,
        "token_header": token_header,
        "token_prefix": token_prefix,
        "cookie_names": cookie,
    }

    result = perform_login(login_cfg, base_url=None, timeout=timeout, verify=verify)
    payload = {
        "token": result.token,
        "token_header": result.token_header,
        "token_prefix": result.token_prefix,
        "cookies": result.cookies,
    }

    if output:
        output.write_text(pretty_json(payload), encoding="utf-8")
    if json_out or output:
        console.print(pretty_json(payload))
        return

    console.print(payload)


@app.command()
def idor(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    endpoint: str = typer.Argument(..., help="Endpoint path, e.g. /v1/items/{id}"),
    method: str = typer.Option("GET", "--method", "-X", help="HTTP method"),
    obj_id: List[str] = typer.Option([], "--id", "-i", help="Object ID (repeatable)"),
    id_file: Path | None = typer.Option(None, "--id-file", help="File with object IDs"),
    param: str | None = typer.Option(None, "--param", help="Query param to receive object id"),
    base_param: List[str] = typer.Option(
        [], "--base-param", "-p", metavar="K=V", help="Baseline query param(s)"
    ),
    body: str | None = typer.Option(None, "--body", help="JSON body as a string"),
    body_file: Path | None = typer.Option(None, "--body-file", help="Path to JSON body file"),
    body_field: str | None = typer.Option(
        None, "--body-field", help="JSON field to receive object id"
    ),
    token_a: str | None = typer.Option(None, "--token-a", help="Bearer token for user A"),
    token_b: str | None = typer.Option(None, "--token-b", help="Bearer token for user B"),
    header: List[str] = typer.Option([], "--header", "-H", help="Common header key:value", metavar="K:V"),
    header_a: List[str] = typer.Option([], "--header-a", help="Header for user A", metavar="K:V"),
    header_b: List[str] = typer.Option([], "--header-b", help="Header for user B", metavar="K:V"),
    length_threshold: int = typer.Option(
        120, "--len-threshold", help="Min body length delta to flag as similar"
    ),
    concurrency: int = typer.Option(6, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm you are authorized to test the target"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Compare object access across two identities to spot IDOR risks (authorized only)."""
    if not i_am_authorized:
        raise typer.BadParameter("Refusing to send without --i-am-authorized")

    ids = load_wordlist(id_file, obj_id)
    if not ids:
        raise typer.BadParameter("Provide at least one --id or --id-file")

    if "{id}" not in endpoint and not param and not body_field:
        raise typer.BadParameter("Use {id} in endpoint or provide --param or --body-field")

    params_base = _coerce_params(base_param)
    headers_common = _coerce_headers(header)
    headers_a = _coerce_headers(header_a)
    headers_b = _coerce_headers(header_b)

    if token_a:
        headers_a.setdefault("Authorization", f"Bearer {token_a}")
    if token_b:
        headers_b.setdefault("Authorization", f"Bearer {token_b}")

    body_base = None
    if body or body_file:
        body_base = _load_json_body(body, body_file)
    elif body_field:
        body_base = {}

    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    hits = asyncio.run(
        compare_idor(
            base_url=base_url,
            endpoint=endpoint,
            ids=ids,
            method=method,
            headers_common=headers_common,
            headers_a=headers_a,
            headers_b=headers_b,
            params_base=params_base,
            param_name=param,
            body_base=body_base,
            body_field=body_field,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            length_threshold=length_threshold,
            request_config=request_config,
        )
    )

    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return

    table = Table(title="IDOR compare", show_lines=False)
    table.add_column("ID")
    table.add_column("A", justify="right")
    table.add_column("B", justify="right")
    table.add_column("Δ", justify="right")
    table.add_column("Note")
    for hit in hits:
        status_a = str(hit.status_a) if hit.status_a is not None else "-"
        status_b = str(hit.status_b) if hit.status_b is not None else "-"
        delta = str(hit.delta) if hit.delta is not None else "-"
        note = hit.note or hit.error_a or hit.error_b or "-"
        table.add_row(hit.object_id, status_a, status_b, delta, note)
    console.print(table)


@app.command("mass-assign")
def mass_assign(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    endpoint: str = typer.Argument(..., help="Endpoint path, e.g. /v1/users/123"),
    body: str | None = typer.Option(None, "--body", help="JSON body as a string"),
    body_file: Path | None = typer.Option(None, "--body-file", help="Path to JSON body file"),
    wordlist: Path | None = typer.Option(None, "--wordlist", "-w", help="Custom field names"),
    value: str = typer.Option("1", "--value", "-v", help="Value to send for injected fields"),
    value_json: bool = typer.Option(False, "--value-json", help="Parse --value as JSON"),
    method: str = typer.Option("POST", "--method", "-X", help="HTTP method"),
    length_threshold: int = typer.Option(
        120, "--len-threshold", help="Min body length delta to flag as interesting"
    ),
    diff_mode: str = typer.Option(
        "length", "--diff-mode", help="Diff mode: length, hash, or both"
    ),
    diff_profile: str | None = typer.Option(
        None, "--diff-profile", help="Diff profile: default, api, strict"
    ),
    strip_key: List[str] = typer.Option(
        [], "--strip-key", help="JSON key to ignore during hash diff (repeatable)"
    ),
    strip_key_defaults: bool = typer.Option(
        False, "--strip-key-defaults/--no-strip-key-defaults", help="Ignore common dynamic JSON keys"
    ),
    concurrency: int = typer.Option(10, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    dry_run: bool = typer.Option(
        True, "--dry-run/--send", help="Preview payloads only (no requests sent)"
    ),
    limit: int = typer.Option(25, "--limit", help="Max preview payloads in dry-run mode"),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm you are authorized to test the target"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Probe for mass assignment by injecting extra JSON fields (authorized use only)."""
    baseline_body = _load_json_body(body, body_file)
    fields = load_wordlist(wordlist, ASSIGN_FIELDS)
    value_obj = _coerce_json_value(value, value_json)
    headers = _coerce_headers(header)

    if dry_run:
        preview = []
        for field in fields[:limit]:
            mutated = dict(baseline_body)
            mutated[field] = value_obj
            preview.append({"field": field, "body": mutated})
        console.print(pretty_json(preview))
        return

    if not i_am_authorized:
        raise typer.BadParameter("Refusing to send without --i-am-authorized")

    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    diff_config = _build_diff_config(diff_mode, strip_key, strip_key_defaults, diff_profile)
    hits = asyncio.run(
        fuzz_json_fields(
            base_url=base_url,
            endpoint=endpoint,
            fields=fields,
            method=method,
            headers=headers,
            verify=verify,
            timeout=timeout,
            concurrency=concurrency,
            baseline_body=baseline_body,
            value=value_obj,
            length_threshold=length_threshold,
            request_config=request_config,
            diff_config=diff_config,
        )
    )

    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return
    table = Table(title="Mass assignment probe", show_lines=False)
    table.add_column("Field")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    table.add_column("Δ", justify="right")
    table.add_column("Note")
    for hit in hits:
        table.add_row(
            hit.field,
            str(hit.status) if hit.status is not None else "-",
            str(hit.length) if hit.length is not None else "-",
            str(hit.delta) if hit.delta is not None else "-",
            hit.note or hit.error or "-",
        )
    console.print(table)


@app.command()
def ssti(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    endpoint: str = typer.Argument(..., help="Endpoint path, e.g. /v1/render"),
    mode: str = typer.Option("query", "--mode", help="Injection mode: query or json"),
    param: str | None = typer.Option(None, "--param", help="Query parameter name"),
    field: str | None = typer.Option(None, "--field", help="JSON field name"),
    body: str | None = typer.Option(None, "--body", help="JSON body as a string (json mode)"),
    body_file: Path | None = typer.Option(None, "--body-file", help="Path to JSON body file (json mode)"),
    method: str = typer.Option("POST", "--method", "-X", help="HTTP method (json mode)"),
    base_param: List[str] = typer.Option(
        [], "--base-param", "-p", metavar="K=V", help="Baseline query param(s)"
    ),
    length_threshold: int = typer.Option(
        120, "--len-threshold", help="Min body length delta to flag as interesting"
    ),
    diff_mode: str = typer.Option(
        "length", "--diff-mode", help="Diff mode: length, hash, or both"
    ),
    diff_profile: str | None = typer.Option(
        None, "--diff-profile", help="Diff profile: default, api, strict"
    ),
    strip_key: List[str] = typer.Option(
        [], "--strip-key", help="JSON key to ignore during hash diff (repeatable)"
    ),
    strip_key_defaults: bool = typer.Option(
        False, "--strip-key-defaults/--no-strip-key-defaults", help="Ignore common dynamic JSON keys"
    ),
    concurrency: int = typer.Option(8, "--concurrency", "-c", help="Concurrent requests"),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm you are authorized to test the target"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of table"),
) -> None:
    """Probe for server-side template injection using safe test payloads (authorized only)."""
    if not i_am_authorized:
        raise typer.BadParameter("Refusing to send without --i-am-authorized")
    headers = _coerce_headers(header)
    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)
    diff_config = _build_diff_config(diff_mode, strip_key, strip_key_defaults, diff_profile)

    if mode.lower() == "query":
        if not param:
            raise typer.BadParameter("--param is required for query mode")
        base_params = _coerce_params(base_param)
        hits = asyncio.run(
            test_ssti_query(
                base_url=base_url,
                endpoint=endpoint,
                param=param,
                base_params=base_params,
                headers=headers,
                verify=verify,
                timeout=timeout,
                concurrency=concurrency,
                length_threshold=length_threshold,
                request_config=request_config,
                diff_config=diff_config,
            )
        )
    elif mode.lower() == "json":
        if not field:
            raise typer.BadParameter("--field is required for json mode")
        base_body = _load_json_body(body, body_file)
        hits = asyncio.run(
            test_ssti_json(
                base_url=base_url,
                endpoint=endpoint,
                field=field,
                base_body=base_body,
                headers=headers,
                verify=verify,
                timeout=timeout,
                concurrency=concurrency,
                length_threshold=length_threshold,
                method=method,
                request_config=request_config,
                diff_config=diff_config,
            )
        )
    else:
        raise typer.BadParameter("--mode must be 'query' or 'json'")

    if json_out:
        console.print(pretty_json([hit.__dict__ for hit in hits]))
        return

    table = Table(title="SSTI probe", show_lines=False)
    table.add_column("Payload")
    table.add_column("Status", justify="right")
    table.add_column("Length", justify="right")
    table.add_column("Δ", justify="right")
    table.add_column("Note")
    for hit in hits:
        table.add_row(
            hit.payload,
            str(hit.status) if hit.status is not None else "-",
            str(hit.length) if hit.length is not None else "-",
            str(hit.delta) if hit.delta is not None else "-",
            hit.note or hit.error or "-",
        )
    console.print(table)


@app.command()
def combo(
    base_url: str = typer.Argument(..., help="Base URL, e.g. https://api.example.com"),
    docs_first: bool = typer.Option(True, "--docs-first/--no-docs-first", help="Try docs before dirs"),
    wordlist_dirs: Path | None = typer.Option(
        None, "--dir-wordlist", help="Custom paths for dir fuzzing"
    ),
    wordlist_params: Path | None = typer.Option(
        None, "--param-wordlist", help="Custom params for param fuzzing"
    ),
    use_seclists: bool = typer.Option(
        False,
        "--use-seclists",
        help="Use SecLists API wordlists when custom wordlists are not provided",
    ),
    seclists_cache: Path = typer.Option(
        DEFAULT_CACHE, "--seclists-cache", help="Cache directory for downloaded SecLists files"
    ),
    full_run: bool = typer.Option(False, "--full", help="Run full workflow and write report"),
    report: Path = typer.Option(Path("report.md"), "--report", help="Report output (full mode)"),
    config: Path | None = typer.Option(None, "--config", help="Config file (full mode)"),
    endpoint: str = typer.Option("/api", "--endpoint", "-e", help="Endpoint for param/method probing"),
    rate: float | None = typer.Option(None, "--rate", help="Max requests per second"),
    jitter: float = typer.Option(0.0, "--jitter", help="Random jitter seconds added to delays"),
    retries: int = typer.Option(2, "--retries", help="Retries for 429/5xx/timeouts"),
    backoff: float = typer.Option(1.0, "--backoff", help="Initial backoff seconds"),
    max_backoff: float = typer.Option(8.0, "--max-backoff", help="Max backoff seconds"),
    honor_retry_after: bool = typer.Option(
        True, "--honor-retry-after/--no-honor-retry-after", help="Respect Retry-After header"
    ),
    header: List[str] = typer.Option([], "--header", "-H", help="Extra header key:value", metavar="K:V"),
    verify: bool = typer.Option(True, "--verify/--no-verify", help="Verify TLS certs"),
) -> None:
    """Opinionated recon flow: docs discovery -> dir fuzz -> method probe -> param fuzz."""
    if full_run:
        full(
            base_url=base_url,
            config=config,
            report=report,
            profile=None,
            use_seclists=use_seclists,
            seclists_cache=seclists_cache,
            rate=rate,
            jitter=jitter,
            retries=retries,
            backoff=backoff,
            max_backoff=max_backoff,
            honor_retry_after=honor_retry_after,
            concurrency=concurrency,
            timeout=8.0,
            verify=verify,
            header=header,
            param_endpoint=endpoint,
            json_out=False,
        )
        return
    headers = _coerce_headers(header)
    base = normalize_base(base_url)
    console.rule("[bold]API Recon Combo")

    request_config = _build_request_config(rate, jitter, retries, backoff, max_backoff, honor_retry_after)

    if docs_first:
        console.print("[cyan]Step 1: docs discovery")
        doc_hits = asyncio.run(
            discover_docs(
                base_url=base,
                candidates=DOC_ENDPOINTS,
                headers=headers,
                verify=verify,
                timeout=8.0,
                concurrency=10,
                request_config=request_config,
            )
        )
        if doc_hits:
            console.print(f"[green]Found {len(doc_hits)} doc candidates")
        else:
            console.print("[yellow]No doc endpoints found (publicly).")

    console.print("\n[cyan]Step 2: dir fuzz")
    dir_wordlist = wordlist_dirs
    if use_seclists and dir_wordlist is None:
        dir_words = _load_seclists_words(["dirs", *SECLISTS_API_DIR_KEYS], seclists_cache)
    else:
        dir_words = load_wordlist(dir_wordlist, DIR_WORDS)
    dir_hits = asyncio.run(
        fuzz_paths(
            base_url=base,
            paths=dir_words,
            method="GET",
            headers=headers,
            verify=verify,
            timeout=8.0,
            concurrency=25,
            interesting_status={200, 201, 202, 203, 204, 301, 302, 307, 308, 401, 403, 405},
            keep_all=False,
            request_config=request_config,
        )
    )
    console.print(f"Interesting dirs: {len(dir_hits)}")

    console.print("\n[cyan]Step 3: method probe")
    method_hits = asyncio.run(
        probe_methods(
            base_url=base,
            endpoint=endpoint,
            methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
            headers=headers,
            verify=verify,
            timeout=8.0,
            concurrency=4,
            request_config=request_config,
        )
    )
    for hit in method_hits:
        console.print(f"{hit.method}: {hit.status} allow={hit.allow or '-'}")

    console.print("\n[cyan]Step 4: param fuzz")
    param_wordlist = wordlist_params
    if use_seclists and param_wordlist is None:
        param_wordlist = ensure_seclists_file("params", cache_dir=seclists_cache)
    param_hits = asyncio.run(
        fuzz_params(
            base_url=base,
            endpoint=endpoint,
            params=load_wordlist(param_wordlist, PARAM_WORDS),
            method="GET",
            headers=headers,
            verify=verify,
            timeout=8.0,
            concurrency=12,
            baseline_params={},
            value="1",
            length_threshold=120,
            request_config=request_config,
        )
    )
    console.print(f"Interesting params: {len(param_hits)}")
    if param_hits:
        table = Table(title="Param hits", show_lines=False)
        table.add_column("Param")
        table.add_column("Status", justify="right")
        table.add_column("Δ", justify="right")
        table.add_column("Note")
        for hit in param_hits:
            table.add_row(
                hit.name,
                str(hit.status) if hit.status is not None else "-",
                str(hit.delta) if hit.delta is not None else "-",
                hit.note or hit.error or "-",
            )
        console.print(table)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
