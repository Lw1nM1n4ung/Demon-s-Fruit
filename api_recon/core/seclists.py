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
    "api_endpoints": "Discovery/Web-Content/api/api-endpoints.txt",
    "api_seen_in_wild": "Discovery/Web-Content/api/api-seen-in-wild.txt",
    "api_actions": "Discovery/Web-Content/api/actions.txt",
    "api_actions_lc": "Discovery/Web-Content/api/actions-lowercase.txt",
    "api_actions_uc": "Discovery/Web-Content/api/actions-uppercase.txt",
    "api_objects": "Discovery/Web-Content/api/objects.txt",
    "api_objects_lc": "Discovery/Web-Content/api/objects-lowercase.txt",
    "api_objects_uc": "Discovery/Web-Content/api/objects-uppercase.txt",
    "api_salesforce_aura_objects": "Discovery/Web-Content/api/salesforce-aura-objects.txt",
    "api_ispsystem_billmanager": "Discovery/Web-Content/api/ispsystem_billmanager_api.txt",
    "graphql": "Discovery/Web-Content/graphql.txt",
    # Common param names (Param Miner list)
    "params": "Discovery/Web-Content/burp-parameter-names.txt",
    # HTTP verbs (if needed)
    "methods": "Fuzzing/http-request-methods.txt",
}

SECLISTS_API_DIR_KEYS = [
    "api_routes",
    "api_endpoints",
    "api_seen_in_wild",
    "api_actions",
    "api_actions_lc",
    "api_actions_uc",
    "api_objects",
    "api_objects_lc",
    "api_objects_uc",
    "api_salesforce_aura_objects",
    "api_ispsystem_billmanager",
]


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
