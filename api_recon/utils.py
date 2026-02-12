from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, List
from urllib.parse import urljoin, urlparse


def normalize_base(url: str) -> str:
    """Ensure the base URL has a scheme and ends with a slash for safe joining."""
    if "://" not in url:
        url = f"https://{url}"
    if not url.endswith("/"):
        url += "/"
    return url


def join_url(base: str, path: str) -> str:
    """Join a base URL and relative path safely."""
    return urljoin(base, path.lstrip("/"))


def parse_headers(headers: Iterable[str]) -> Dict[str, str]:
    """Parse repeated --header key:value pairs into a dict."""
    parsed: Dict[str, str] = {}
    for header in headers:
        if ":" not in header:
            raise ValueError(f"Header must look like Key: Value (got {header})")
        key, value = header.split(":", 1)
        parsed[key.strip()] = value.strip()
    return parsed


def load_wordlist(path: Path | None, fallback: List[str]) -> List[str]:
    """Load wordlist from file or return default list; ignores blanks and comments."""
    if path is None:
        return list(dict.fromkeys(fallback))  # preserve order, remove dups
    if not path.exists():
        raise FileNotFoundError(path)
    words: List[str] = []
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            words.append(stripped)
    return list(dict.fromkeys(words))


def pretty_json(data: object) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)

