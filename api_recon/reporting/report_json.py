from __future__ import annotations

import json
from pathlib import Path
from typing import List, Sequence


def write_report_json(
    path: Path,
    title: str,
    sections: List[tuple[str, Sequence[str], List[Sequence[str]]]],
    notes: List[str] | None = None,
    summary: List[dict] | None = None,
) -> None:
    payload = {
        "title": title,
        "sections": [
            {"title": name, "headers": list(headers), "rows": [list(row) for row in rows]}
            for name, headers, rows in sections
        ],
        "notes": notes or [],
        "summary": summary or [],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
