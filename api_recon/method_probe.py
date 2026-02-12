from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.utils import join_url, normalize_base


@dataclass
class MethodHit:
    method: str
    status: int | None
    length: int | None
    allow: str | None
    error: str | None = None


async def probe_methods(
    base_url: str,
    endpoint: str,
    methods: Iterable[str],
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    request_config: RequestConfig | None = None,
) -> List[MethodHit]:
    base = normalize_base(base_url)
    target = join_url(base, endpoint)
    sem = asyncio.Semaphore(concurrency)
    results: List[MethodHit] = []
    if request_config is None:
        request_config = RequestConfig()
    throttler = build_throttler(request_config)

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True, headers=headers
    ) as client:

        async def probe(method: str) -> None:
            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        method.upper(),
                        target,
                        request_config,
                        throttler=throttler,
                    )
                    results.append(
                        MethodHit(
                            method=method.upper(),
                            status=resp.status_code,
                            length=len(resp.content),
                            allow=resp.headers.get("allow"),
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        MethodHit(method=method.upper(), status=None, length=None, allow=None, error=str(exc))
                    )

        await asyncio.gather(*(probe(m) for m in methods))
    return results
