from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable


DEFAULT_REDACT = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
}


def sanitize_filename(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", text)
    return cleaned.strip("_") or "capture"


def redact_headers(headers: Dict[str, str], extra: Iterable[str] | None = None) -> Dict[str, str]:
    redacted = {}
    redact = set(DEFAULT_REDACT)
    if extra:
        redact.update(h.lower() for h in extra)
    for key, value in headers.items():
        if key.lower() in redact:
            redacted[key] = "[redacted]"
        else:
            redacted[key] = value
    return redacted


def write_capture(
    capture_dir: Path,
    label: str,
    request_data: Dict[str, Any],
    response_data: Dict[str, Any],
) -> Path:
    capture_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = capture_dir / f"{timestamp}_{sanitize_filename(label)}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "request.json").write_text(json.dumps(request_data, indent=2), encoding="utf-8")
    (folder / "response.json").write_text(json.dumps(response_data, indent=2), encoding="utf-8")
    return folder
