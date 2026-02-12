from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.response_diff import DiffConfig, hash_body
from .core.utils import join_url, normalize_base


SSTI_ERROR_KEYWORDS = [
    "templatesyntaxerror",
    "undefinederror",
    "jinja2",
    "twig_error",
    "freemarker",
    "velocity",
    "handlebars",
    "mustache",
    "liquid error",
    "mako",
    "spel",
]


def build_ssti_payloads() -> List[tuple[str, str]]:
    # payload, expected_result
    a, b = 17, 7
    result = str(a * b)
    return [
        (f"{{{{{a}*{b}}}}}", result),
        (f"${{{a}*{b}}}", result),
        (f"<%={a}*{b}%>", result),
        (f"#{{{a}*{b}}}", result),
    ]


@dataclass
class SstiHit:
    payload: str
    status: int | None
    length: int | None
    delta: int | None
    note: str | None = None
    error: str | None = None


def _is_interesting(
    status: int | None,
    length: int | None,
    baseline_status: int,
    baseline_length: int,
    length_threshold: int,
    body: str,
    expected: str,
    baseline_body: str,
    baseline_hash: str | None,
    current_hash: str | None,
    diff_mode: str,
) -> tuple[bool, str | None]:
    if status is None or length is None:
        return True, "request failed"
    if status != baseline_status:
        return True, f"status {status} vs {baseline_status}"
    if diff_mode in {"length", "both"}:
        if abs(length - baseline_length) >= length_threshold:
            return True, f"length diff {length - baseline_length}"
    if diff_mode in {"hash", "both"} and baseline_hash and current_hash:
        if baseline_hash != current_hash:
            return True, "content hash differs"
    lowered = body.lower()
    for keyword in SSTI_ERROR_KEYWORDS:
        if keyword in lowered:
            return True, f"keyword '{keyword}'"
    if expected in body and expected not in baseline_body:
        return True, f"evaluated to {expected}"
    return False, None


async def test_ssti_query(
    base_url: str,
    endpoint: str,
    param: str,
    base_params: Mapping[str, str],
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    length_threshold: int,
    request_config: RequestConfig | None = None,
    diff_config: DiffConfig | None = None,
) -> List[SstiHit]:
    base = normalize_base(base_url)
    target = join_url(base, endpoint)
    sem = asyncio.Semaphore(concurrency)
    results: List[SstiHit] = []
    if request_config is None:
        request_config = RequestConfig()
    if diff_config is None:
        diff_config = DiffConfig()
    throttler = build_throttler(request_config)
    payloads = build_ssti_payloads()

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True, headers=headers
    ) as client:
        baseline_params = dict(base_params)
        baseline_params[param] = "ssti-baseline"
        try:
            baseline_resp = await request_with_retries(
                client,
                "GET",
                target,
                request_config,
                throttler=throttler,
                params=baseline_params,
            )
            baseline_status = baseline_resp.status_code
            baseline_len = len(baseline_resp.content)
            baseline_body = baseline_resp.text
            baseline_hash = None
            if diff_config.mode in {"hash", "both"}:
                baseline_hash = hash_body(
                    baseline_resp.text,
                    baseline_resp.headers.get("content-type"),
                    diff_config.strip_keys,
                )
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"Baseline request failed: {exc}") from exc

        async def probe(payload: str, expected: str) -> None:
            params = dict(base_params)
            params[param] = payload
            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        "GET",
                        target,
                        request_config,
                        throttler=throttler,
                        params=params,
                    )
                    current_hash = None
                    if diff_config.mode in {"hash", "both"}:
                        current_hash = hash_body(
                            resp.text,
                            resp.headers.get("content-type"),
                            diff_config.strip_keys,
                        )
                    interesting, note = _is_interesting(
                        resp.status_code,
                        len(resp.content),
                        baseline_status,
                        baseline_len,
                        length_threshold,
                        resp.text,
                        expected,
                        baseline_body,
                        baseline_hash,
                        current_hash,
                        diff_config.mode,
                    )
                    if interesting:
                        results.append(
                            SstiHit(
                                payload=payload,
                                status=resp.status_code,
                                length=len(resp.content),
                                delta=len(resp.content) - baseline_len,
                                note=note,
                            )
                        )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        SstiHit(payload=payload, status=None, length=None, delta=None, error=str(exc))
                    )

        await asyncio.gather(*(probe(p, expected) for p, expected in payloads))
    return results


async def test_ssti_json(
    base_url: str,
    endpoint: str,
    field: str,
    base_body: Mapping[str, object],
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    length_threshold: int,
    method: str,
    request_config: RequestConfig | None = None,
    diff_config: DiffConfig | None = None,
) -> List[SstiHit]:
    base = normalize_base(base_url)
    target = join_url(base, endpoint)
    sem = asyncio.Semaphore(concurrency)
    results: List[SstiHit] = []
    if request_config is None:
        request_config = RequestConfig()
    if diff_config is None:
        diff_config = DiffConfig()
    throttler = build_throttler(request_config)
    payloads = build_ssti_payloads()

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True, headers=headers
    ) as client:
        baseline_body_map = dict(base_body)
        baseline_body_map[field] = "ssti-baseline"
        try:
            baseline_resp = await request_with_retries(
                client,
                method.upper(),
                target,
                request_config,
                throttler=throttler,
                json=baseline_body_map,
            )
            baseline_status = baseline_resp.status_code
            baseline_len = len(baseline_resp.content)
            baseline_body = baseline_resp.text
            baseline_hash = None
            if diff_config.mode in {"hash", "both"}:
                baseline_hash = hash_body(
                    baseline_resp.text,
                    baseline_resp.headers.get("content-type"),
                    diff_config.strip_keys,
                )
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"Baseline request failed: {exc}") from exc

        async def probe(payload: str, expected: str) -> None:
            body = dict(base_body)
            body[field] = payload
            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        method.upper(),
                        target,
                        request_config,
                        throttler=throttler,
                        json=body,
                    )
                    current_hash = None
                    if diff_config.mode in {"hash", "both"}:
                        current_hash = hash_body(
                            resp.text,
                            resp.headers.get("content-type"),
                            diff_config.strip_keys,
                        )
                    interesting, note = _is_interesting(
                        resp.status_code,
                        len(resp.content),
                        baseline_status,
                        baseline_len,
                        length_threshold,
                        resp.text,
                        expected,
                        baseline_body,
                        baseline_hash,
                        current_hash,
                        diff_config.mode,
                    )
                    if interesting:
                        results.append(
                            SstiHit(
                                payload=payload,
                                status=resp.status_code,
                                length=len(resp.content),
                                delta=len(resp.content) - baseline_len,
                                note=note,
                            )
                        )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        SstiHit(payload=payload, status=None, length=None, delta=None, error=str(exc))
                    )

        await asyncio.gather(*(probe(p, expected) for p, expected in payloads))
    return results
