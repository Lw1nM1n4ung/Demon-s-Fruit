from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib.parse import urljoin

import httpx


@dataclass
class AuthResult:
    token: Optional[str]
    token_header: Optional[str]
    token_prefix: Optional[str]
    cookies: Dict[str, str]
    raw_json: Optional[dict]


def _extract_path(data: Any, path: str) -> Optional[Any]:
    current = data
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _resolve_url(base_url: Optional[str], url: str) -> str:
    if "://" in url:
        return url
    if not base_url:
        return url
    return urljoin(base_url.rstrip("/") + "/", url.lstrip("/"))


def perform_login(
    login_cfg: Dict[str, Any],
    base_url: Optional[str],
    timeout: float,
    verify: bool,
) -> AuthResult:
    url = login_cfg.get("url")
    if not url:
        raise ValueError("login.url is required")
    method = str(login_cfg.get("method", "POST")).upper()
    headers = login_cfg.get("headers") or {}
    params = login_cfg.get("params") or {}
    json_body = login_cfg.get("body")
    form_body = login_cfg.get("form")

    request_url = _resolve_url(base_url, url)

    with httpx.Client(timeout=timeout, verify=verify, follow_redirects=True) as client:
        resp = client.request(
            method,
            request_url,
            headers=headers,
            params=params or None,
            json=json_body,
            data=form_body,
        )
        resp.raise_for_status()

    token_field = login_cfg.get("token_field")
    token_header = login_cfg.get("token_header", "Authorization")
    token_prefix = login_cfg.get("token_prefix", "Bearer")
    token = None
    raw_json = None
    if token_field:
        try:
            raw_json = resp.json()
            token_value = _extract_path(raw_json, token_field)
            if token_value is not None:
                token = str(token_value)
        except ValueError:
            raw_json = None

    cookie_names = login_cfg.get("cookie_names") or []
    cookie_all = bool(login_cfg.get("cookie_all"))
    cookies: Dict[str, str] = {}
    if cookie_all:
        for name, value in resp.cookies.items():
            cookies[name] = value
    elif cookie_names:
        for name in cookie_names:
            if name in resp.cookies:
                cookies[name] = resp.cookies.get(name)

    return AuthResult(
        token=token,
        token_header=token_header,
        token_prefix=token_prefix,
        cookies=cookies,
        raw_json=raw_json,
    )
