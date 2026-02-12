from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Dict, Iterable, List


def load_plugin(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load plugin: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[attr-defined]
    return module


def run_plugins(plugin_paths: Iterable[Path], context: Dict[str, Any]) -> List[str]:
    messages: List[str] = []
    for path in plugin_paths:
        module = load_plugin(path)
        if hasattr(module, "register"):
            module.register(context)  # type: ignore[attr-defined]
            messages.append(f"registered {path}")
        elif hasattr(module, "run"):
            module.run(context)  # type: ignore[attr-defined]
            messages.append(f"ran {path}")
        else:
            messages.append(f"skipped {path} (no register/run)")
    return messages
