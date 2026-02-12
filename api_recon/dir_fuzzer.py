from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List, Set

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.utils import join_url, normalize_base


@dataclass
class PathHit:
    path: str
    status: int | None
    length: int | None
    location: str | None
    error: str | None = None


async def fuzz_paths(
    base_url: str,
    paths: Iterable[str],
    method: str,
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    interesting_status: Set[int],
    keep_all: bool = False,
    request_config: RequestConfig | None = None,
) -> List[PathHit]:
    base = normalize_base(base_url)
    sem = asyncio.Semaphore(concurrency)
    results: List[PathHit] = []
    if request_config is None:
        request_config = RequestConfig()
    throttler = build_throttler(request_config)

    async with httpx.AsyncClient(
        timeout=timeout,
        verify=verify,
        follow_redirects=True,
        headers=headers,
    ) as client:

        async def probe(path: str) -> None:
            url = join_url(base, path)
            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        method.upper(),
                        url,
                        request_config,
                        throttler=throttler,
                    )
                    results.append(
                        PathHit(
                            path=path,
                            status=resp.status_code,
                            length=len(resp.content),
                            location=resp.headers.get("location"),
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        PathHit(path=path, status=None, length=None, location=None, error=str(exc))
                    )

        await asyncio.gather(*(probe(path) for path in paths))

    if keep_all:
        return results
    return [
        r
        for r in results
        if r.error
        or (r.status is not None and (r.status in interesting_status or r.status >= 500))
    ]
