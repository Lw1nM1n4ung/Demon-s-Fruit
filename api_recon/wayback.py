from __future__ import annotations

import asyncio
from typing import List
from urllib.parse import urlparse

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries

async def fetch_wayback_paths(
    target: str, limit: int, timeout: float, request_config: RequestConfig | None = None
) -> List[str]:
    """Grab historical paths from the Wayback Machine."""
    parsed = urlparse(target)
    domain = parsed.netloc or parsed.path  # allow bare domain
    query_url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={domain}/*&output=json&collapse=urlkey&filter=statuscode:200&limit={limit}"
    )
    if request_config is None:
        request_config = RequestConfig()
    throttler = build_throttler(request_config)
    async with httpx.AsyncClient(timeout=timeout, verify=True, follow_redirects=True) as client:
        resp = await request_with_retries(
            client, "GET", query_url, request_config, throttler=throttler
        )
        resp.raise_for_status()
        data = resp.json()

    # First row is header, following rows contain: original, timestamp, statuscode, digest, length
    paths: List[str] = []
    for row in data[1:]:
        original = row[2] if len(row) > 2 else row[0]
        parsed_url = urlparse(original)
        path = parsed_url.path
        if path and path not in paths:
            paths.append(path)
    return paths[:limit]
