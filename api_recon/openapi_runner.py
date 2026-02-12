from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import httpx

from .core.capture import redact_headers, write_capture
from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .openapi import GeneratedRequest
from .core.response_diff import DiffConfig, hash_body
from .core.utils import join_url, normalize_base


@dataclass
class RunResult:
    method: str
    path: str
    url: str
    status: int | None
    length: int | None
    body_hash: str | None
    error: str | None = None


async def run_openapi_requests(
    base_url: str,
    requests: Iterable[GeneratedRequest],
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    request_config: RequestConfig | None = None,
    diff_config: DiffConfig | None = None,
    capture_dir: Optional[Path] = None,
) -> List[RunResult]:
    base = normalize_base(base_url)
    sem = asyncio.Semaphore(concurrency)
    results: List[RunResult] = []
    if request_config is None:
        request_config = RequestConfig()
    if diff_config is None:
        diff_config = DiffConfig()
    throttler = build_throttler(request_config)

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True, headers=headers
    ) as client:

        async def probe(req: GeneratedRequest) -> None:
            url = join_url(base, req.path)
            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        req.method,
                        url,
                        request_config,
                        throttler=throttler,
                        params=req.params if req.params else None,
                        json=req.body,
                    )
                    body_hash = None
                    if diff_config.mode in {"hash", "both"}:
                        body_hash = hash_body(
                            resp.text,
                            resp.headers.get("content-type"),
                            diff_config.strip_keys,
                        )
                    results.append(
                        RunResult(
                            method=req.method,
                            path=req.path,
                            url=url,
                            status=resp.status_code,
                            length=len(resp.content),
                            body_hash=body_hash,
                        )
                    )
                    if capture_dir is not None:
                        request_data = {
                            "method": req.method,
                            "url": url,
                            "headers": redact_headers(headers),
                            "params": req.params,
                            "body": req.body,
                        }
                        response_data = {
                            "status": resp.status_code,
                            "headers": redact_headers(dict(resp.headers)),
                            "body": resp.text,
                        }
                        write_capture(capture_dir, f"{req.method}_{req.path}", request_data, response_data)
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        RunResult(
                            method=req.method,
                            path=req.path,
                            url=url,
                            status=None,
                            length=None,
                            body_hash=None,
                            error=str(exc),
                        )
                    )

        await asyncio.gather(*(probe(req) for req in requests))
    return results
