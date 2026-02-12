from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List
from urllib.parse import urlparse

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.utils import join_url, normalize_base


@dataclass
class DocHit:
    path: str
    status: int | None
    length: int | None
    content_type: str | None
    error: str | None = None


async def discover_docs(
    base_url: str,
    candidates: Iterable[str],
    headers: Dict[str, str],
    verify: bool,
    timeout: float,
    concurrency: int,
    request_config: RequestConfig,
    include_base: bool = True,
) -> List[DocHit]:
    base = normalize_base(base_url)
    base_path = urlparse(base).path or "/"
    sem = asyncio.Semaphore(concurrency)
    results: List[DocHit] = []
    throttler = build_throttler(request_config)

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True, headers=headers
    ) as client:

        async def probe(url: str, label: str) -> None:
            async with sem:
                try:
                    resp = await request_with_retries(
                        client, "GET", url, request_config, throttler=throttler
                    )
                    results.append(
                        DocHit(
                            path=label,
                            status=resp.status_code,
                            length=len(resp.content),
                            content_type=resp.headers.get("content-type"),
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        DocHit(path=label, status=None, length=None, content_type=None, error=str(exc))
                    )

        tasks = []
        if include_base:
            tasks.append(probe(base, base_path))
        tasks.extend(probe(join_url(base, path), path) for path in candidates)

        await asyncio.gather(*tasks)

    interesting = [
        r for r in results if r.error or (r.status is not None and r.status not in {400, 404})
    ]
    return interesting
