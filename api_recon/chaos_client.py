from __future__ import annotations

from typing import List

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries


CHAOS_BASE = "https://dns.projectdiscovery.io/dns"


async def fetch_chaos_subdomains(
    domain: str,
    api_key: str,
    timeout: float,
    request_config: RequestConfig | None = None,
) -> List[str]:
    if request_config is None:
        request_config = RequestConfig()
    throttler = build_throttler(request_config)
    url = f"{CHAOS_BASE}/{domain}/subdomains"
    headers = {"Authorization": api_key}

    async with httpx.AsyncClient(timeout=timeout, verify=True, follow_redirects=True) as client:
        resp = await request_with_retries(
            client, "GET", url, request_config, throttler=throttler, headers=headers
        )
        resp.raise_for_status()
        data = resp.json()
    subdomains = data.get("subdomains") or []
    if not isinstance(subdomains, list):
        return []
    return [str(s).strip() for s in subdomains if str(s).strip()]
