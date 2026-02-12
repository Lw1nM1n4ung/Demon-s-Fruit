from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Iterable, Optional


@dataclass(frozen=True)
class DiffConfig:
    mode: str = "length"  # length | hash | both
    strip_keys: Iterable[str] = ()
    strip_defaults: bool = False


def _is_json_like(content_type: Optional[str], text: str) -> bool:
    if content_type and "json" in content_type.lower():
        return True
    stripped = text.lstrip()
    return stripped.startswith("{") or stripped.startswith("[")


def _normalize_json(obj, strip_keys: set[str]):
    if isinstance(obj, dict):
        normalized = {}
        for key, value in obj.items():
            if key in strip_keys:
                continue
            normalized[key] = _normalize_json(value, strip_keys)
        return normalized
    if isinstance(obj, list):
        return [_normalize_json(item, strip_keys) for item in obj]
    return obj


def normalize_body(text: str, content_type: Optional[str], strip_keys: Iterable[str]) -> str:
    keys = set(strip_keys)
    if _is_json_like(content_type, text):
        try:
            parsed = json.loads(text)
            normalized = _normalize_json(parsed, keys)
            return json.dumps(normalized, sort_keys=True, separators=(",", ":"))
        except json.JSONDecodeError:
            pass
    return text


def hash_body(text: str, content_type: Optional[str], strip_keys: Iterable[str]) -> str:
    normalized = normalize_body(text, content_type, strip_keys)
    return hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()
