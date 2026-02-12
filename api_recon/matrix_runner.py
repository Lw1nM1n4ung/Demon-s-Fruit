from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.utils import join_url, normalize_base


@dataclass
class MatrixEntry:
    identity: str
    status: int | None
    length: int | None
    error: str | None = None


@dataclass
class MatrixRow:
    endpoint: str
    method: str
    object_id: Optional[str]
    entries: List[MatrixEntry]


async def run_matrix(
    base_url: str,
    endpoints: Iterable[Mapping[str, object]],
    identities: Iterable[Mapping[str, object]],
    verify: bool,
    timeout: float,
    concurrency: int,
    request_config: RequestConfig | None = None,
) -> List[MatrixRow]:
    base = normalize_base(base_url)
    sem = asyncio.Semaphore(concurrency)
    rows: List[MatrixRow] = []
    if request_config is None:
        request_config = RequestConfig()
    throttler = build_throttler(request_config)

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True
    ) as client:

        async def probe(endpoint_cfg: Mapping[str, object], identity_cfg: Mapping[str, object], obj_id: Optional[str]) -> MatrixEntry:
            method = str(endpoint_cfg.get("method", "GET")).upper()
            path = str(endpoint_cfg.get("path"))
            if obj_id and "{id}" in path:
                path = path.replace("{id}", obj_id)
            url = join_url(base, path)
            params = endpoint_cfg.get("params") or {}
            if obj_id and endpoint_cfg.get("param"):
                params = dict(params)
                params[str(endpoint_cfg.get("param"))] = obj_id

            headers = {}
            headers.update(identity_cfg.get("headers") or {})
            token = identity_cfg.get("token")
            if token:
                headers.setdefault("Authorization", f"Bearer {token}")

            async with sem:
                try:
                    resp = await request_with_retries(
                        client,
                        method,
                        url,
                        request_config,
                        throttler=throttler,
                        headers=headers,
                        params=params if params else None,
                        json=endpoint_cfg.get("body"),
                    )
                    return MatrixEntry(
                        identity=str(identity_cfg.get("name", "id")),
                        status=resp.status_code,
                        length=len(resp.content),
                    )
                except Exception as exc:  # noqa: BLE001
                    return MatrixEntry(
                        identity=str(identity_cfg.get("name", "id")),
                        status=None,
                        length=None,
                        error=str(exc),
                    )

        async def probe_endpoint(endpoint_cfg: Mapping[str, object], obj_id: Optional[str]) -> None:
            tasks = [probe(endpoint_cfg, identity_cfg, obj_id) for identity_cfg in identities]
            entries = await asyncio.gather(*tasks)
            rows.append(
                MatrixRow(
                    endpoint=str(endpoint_cfg.get("path")),
                    method=str(endpoint_cfg.get("method", "GET")).upper(),
                    object_id=obj_id,
                    entries=entries,
                )
            )

        endpoint_list = list(endpoints)
        for endpoint_cfg in endpoint_list:
            ids = endpoint_cfg.get("ids") or []
            if "{id}" in str(endpoint_cfg.get("path")) and ids:
                for obj_id in ids:
                    await probe_endpoint(endpoint_cfg, str(obj_id))
            else:
                await probe_endpoint(endpoint_cfg, None)

    return rows
