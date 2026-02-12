from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

import yaml


def _interpolate_env(value: Any) -> Any:
    if isinstance(value, str):
        out = value
        for key in os.environ:
            token = f"${{{key}}}"
            if token in out:
                out = out.replace(token, os.environ.get(key, ""))
        return out
    if isinstance(value, list):
        return [_interpolate_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _interpolate_env(v) for k, v in value.items()}
    return value


def load_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(path)
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        data = yaml.safe_load(raw) or {}
    else:
        data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Config must be a JSON/YAML object")
    return _interpolate_env(data)
