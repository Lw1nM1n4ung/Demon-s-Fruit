from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.response_diff import DiffConfig, hash_body
from .core.utils import join_url, normalize_base


@dataclass
class ParamHit:
    name: str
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
    for keyword in ("invalid", "unknown", "not allowed", "deprecated", "missing"):
        if keyword in lowered:
            return True, f"keyword '{keyword}'"
    return False, None


async def fuzz_params(
    base_url: str,
    endpoint: str,
    params: Iterable[str],
    method: str,
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    baseline_params: Mapping[str, str],
    value: str,
    length_threshold: int,
    request_config: RequestConfig | None = None,
    diff_config: DiffConfig | None = None,
) -> List[ParamHit]:
    base = normalize_base(base_url)
    target = join_url(base, endpoint)
    sem = asyncio.Semaphore(concurrency)
    results: List[ParamHit] = []
    if request_config is None:
        request_config = RequestConfig()
    if diff_config is None:
        diff_config = DiffConfig()
    throttler = build_throttler(request_config)

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True, headers=headers
    ) as client:
        try:
            baseline_resp = await request_with_retries(
                client,
                method.upper(),
                target,
                request_config,
                throttler=throttler,
                params=baseline_params,
            )
            baseline_status = baseline_resp.status_code
            baseline_len = len(baseline_resp.content)
            baseline_hash = None
            if diff_config.mode in {"hash", "both"}:
                baseline_hash = hash_body(
                    baseline_resp.text,
                    baseline_resp.headers.get("content-type"),
                    diff_config.strip_keys,
                )
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"Baseline request failed: {exc}") from exc

        async def probe(name: str) -> None:
            merged_params = dict(baseline_params)
            merged_params[name] = value
            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        method.upper(),
                        target,
                        request_config,
                        throttler=throttler,
                        params=merged_params,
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
                        baseline_hash,
                        current_hash,
                        diff_config.mode,
                    )
                    if interesting:
                        results.append(
                            ParamHit(
                                name=name,
                                status=resp.status_code,
                                length=len(resp.content),
                                delta=len(resp.content) - baseline_len,
                                note=note,
                            )
                        )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        ParamHit(name=name, status=None, length=None, delta=None, error=str(exc))
                    )

        await asyncio.gather(*(probe(p) for p in params))
    return results
