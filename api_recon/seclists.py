from __future__ import annotations

from pathlib import Path
from typing import Dict

import httpx

DEFAULT_CACHE = Path("~/.cache/api-recon/seclists").expanduser()

BASE_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"

SECLISTS_MAP: Dict[str, str] = {
    # API-specific routes
    "dirs": "Discovery/Web-Content/common-api-endpoints-mazen160.txt",
    "api_routes": "Discovery/Web-Content/api/api-endpoints-res.txt",
    "graphql": "Discovery/Web-Content/graphql.txt",
    # Common param names (Param Miner list)
    "params": "Discovery/Web-Content/burp-parameter-names.txt",
    # HTTP verbs (if needed)
    "methods": "Fuzzing/http-request-methods.txt",
}


def ensure_seclists_file(key: str, cache_dir: Path | None = None) -> Path:
    """
    Download a single SecLists file to cache_dir and return its path.

    If cache_dir is not provided, uses ~/.cache/api-recon/seclists.
    """
    cache = (cache_dir or DEFAULT_CACHE).expanduser()
    cache.mkdir(parents=True, exist_ok=True)

    if key not in SECLISTS_MAP:
        raise KeyError(f"Unknown SecLists key '{key}'")

    rel_path = SECLISTS_MAP[key]
    dest = cache / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)

    if dest.exists():
        return dest

    url = BASE_URL + rel_path
    with httpx.stream("GET", url, follow_redirects=True, timeout=20.0) as resp:
        resp.raise_for_status()
        dest.write_bytes(resp.read())
    return dest


def sync_all(cache_dir: Path | None = None) -> dict[str, Path]:
    """Download all mapped SecLists files; return mapping of key->local path."""
    paths: dict[str, Path] = {}
    for key in SECLISTS_MAP:
        paths[key] = ensure_seclists_file(key, cache_dir=cache_dir)
    return paths
