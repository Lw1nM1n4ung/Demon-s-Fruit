from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional

import httpx

from .core.http_utils import RequestConfig, build_throttler, request_with_retries
from .core.utils import join_url, normalize_base


@dataclass
class IdorHit:
    object_id: str
    status_a: int | None
    status_b: int | None
    length_a: int | None
    length_b: int | None
    delta: int | None
    note: str | None = None
    error_a: str | None = None
    error_b: str | None = None


async def compare_idor(
    base_url: str,
    endpoint: str,
    ids: Iterable[str],
    method: str,
    headers_common: Dict[str, str],
    headers_a: Dict[str, str],
    headers_b: Dict[str, str],
    params_base: Mapping[str, str],
    param_name: Optional[str],
    body_base: Optional[Mapping[str, object]],
    body_field: Optional[str],
    verify: bool,
    timeout: float,
    concurrency: int,
    length_threshold: int,
    request_config: RequestConfig | None = None,
) -> List[IdorHit]:
    base = normalize_base(base_url)
    sem = asyncio.Semaphore(concurrency)
    results: List[IdorHit] = []
    if request_config is None:
        request_config = RequestConfig()
    throttler = build_throttler(request_config)

    def build_url(obj_id: str) -> str:
        if "{id}" in endpoint:
            path = endpoint.replace("{id}", obj_id)
        else:
            path = endpoint
        return join_url(base, path)

    def build_params(obj_id: str) -> Dict[str, str]:
        params = dict(params_base)
        if param_name:
            params[param_name] = obj_id
        return params

    def build_body(obj_id: str) -> Optional[Dict[str, object]]:
        if body_base is None:
            return None
        body = dict(body_base)
        if body_field:
            body[body_field] = obj_id
        return body

    async with httpx.AsyncClient(
        timeout=timeout, verify=verify, follow_redirects=True
    ) as client:

        async def probe(obj_id: str) -> None:
            url = build_url(obj_id)
            params = build_params(obj_id)
            body = build_body(obj_id)
            headers_a_final = {**headers_common, **headers_a}
            headers_b_final = {**headers_common, **headers_b}

            async with sem:
                status_a = status_b = None
                len_a = len_b = None
                error_a = error_b = None

                try:
                    resp_a = await request_with_retries(
                        client,
                        method.upper(),
                        url,
                        request_config,
                        throttler=throttler,
                        headers=headers_a_final,
                        params=params if params else None,
                        json=body,
                    )
                    status_a = resp_a.status_code
                    len_a = len(resp_a.content)
                except Exception as exc:  # noqa: BLE001
                    error_a = str(exc)

                try:
                    resp_b = await request_with_retries(
                        client,
                        method.upper(),
                        url,
                        request_config,
                        throttler=throttler,
                        headers=headers_b_final,
                        params=params if params else None,
                        json=body,
                    )
                    status_b = resp_b.status_code
                    len_b = len(resp_b.content)
                except Exception as exc:  # noqa: BLE001
                    error_b = str(exc)

                delta = None
                note = None
                if len_a is not None and len_b is not None:
                    delta = len_a - len_b
                    if abs(delta) < length_threshold and status_a == status_b:
                        note = "similar response"
                    elif status_a == status_b:
                        note = "same status"
                elif status_a == status_b and status_a is not None:
                    note = "same status"

                results.append(
                    IdorHit(
                        object_id=obj_id,
                        status_a=status_a,
                        status_b=status_b,
                        length_a=len_a,
                        length_b=len_b,
                        delta=delta,
                        note=note,
                        error_a=error_a,
                        error_b=error_b,
                    )
                )

        await asyncio.gather(*(probe(obj_id) for obj_id in ids))
    return results
