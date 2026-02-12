from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional, Set

import httpx


RETRY_STATUSES_DEFAULT: Set[int] = {429, 500, 502, 503, 504}


@dataclass(slots=True)
class RequestConfig:
    rate: float | None = None
    jitter: float = 0.0
    max_retries: int = 2
    backoff: float = 1.0
    max_backoff: float = 8.0
    honor_retry_after: bool = True
    retry_statuses: Set[int] = field(default_factory=lambda: set(RETRY_STATUSES_DEFAULT))
    verbose: bool = False


class Throttler:
    def __init__(self, rate: float, jitter: float = 0.0) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self._interval = 1.0 / rate
        self._jitter = max(0.0, jitter)
        self._lock = asyncio.Lock()
        self._next_at = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = asyncio.get_running_loop().time()
            if self._next_at <= now:
                self._next_at = now + self._interval
                delay = 0.0
            else:
                delay = self._next_at - now
                self._next_at += self._interval
        if self._jitter:
            delay += random.uniform(0.0, self._jitter)
        if delay > 0:
            await asyncio.sleep(delay)


def build_throttler(config: RequestConfig) -> Optional[Throttler]:
    if config.rate is None:
        return None
    if config.rate <= 0:
        return None
    return Throttler(rate=config.rate, jitter=config.jitter)


def _parse_retry_after(value: str) -> Optional[float]:
    value = value.strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    delta = (parsed - now).total_seconds()
    return max(delta, 0.0)


async def request_with_retries(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    config: RequestConfig,
    throttler: Optional[Throttler] = None,
    **kwargs,
) -> httpx.Response:
    attempt = 0
    delay = max(config.backoff, 0.0)
    while True:
        if throttler is not None:
            await throttler.wait()
        try:
            if config.verbose:
                print(f"{method} {url}")
            resp = await client.request(method, url, **kwargs)
        except httpx.RequestError:
            if config.verbose:
                print(f"{method} {url} -> request error (retrying)")
            if attempt >= config.max_retries:
                raise
            sleep_for = delay + random.uniform(0.0, config.jitter)
            await asyncio.sleep(sleep_for)
            delay = min(delay * 2, config.max_backoff)
            attempt += 1
            continue

        if config.verbose:
            print(f"{method} {url} -> {resp.status_code}")
        if resp.status_code in config.retry_statuses and attempt < config.max_retries:
            if config.verbose:
                print(f"{method} {url} -> retrying after {delay:.2f}s")
            retry_delay = delay
            if config.honor_retry_after:
                header = resp.headers.get("retry-after")
                parsed = _parse_retry_after(header) if header else None
                if parsed is not None:
                    retry_delay = parsed
            retry_delay += random.uniform(0.0, config.jitter)
            await asyncio.sleep(retry_delay)
            delay = min(delay * 2, config.max_backoff)
            attempt += 1
            continue
        return resp
