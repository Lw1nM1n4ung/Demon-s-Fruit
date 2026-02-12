from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Sequence


def _table(headers: Sequence[str], rows: List[Sequence[str]]) -> str:
    thead = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body_rows = []
    for row in rows:
        cols = "".join(f"<td>{html.escape(str(col))}</td>" for col in row)
        body_rows.append(f"<tr>{cols}</tr>")
    tbody = "".join(body_rows) if body_rows else "<tr><td colspan='99'>No findings.</td></tr>"
    return f"<table><thead><tr>{thead}</tr></thead><tbody>{tbody}</tbody></table>"


def write_report_html(
    path: Path,
    title: str,
    sections: List[tuple[str, Sequence[str], List[Sequence[str]]]],
    notes: List[str] | None = None,
    summary: List[dict] | None = None,
) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    parts = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        f"<title>{html.escape(title)}</title>",
        "<style>body{font-family:Arial,sans-serif;padding:24px}table{border-collapse:collapse;width:100%;margin-bottom:24px}th,td{border:1px solid #ddd;padding:6px}th{background:#f2f2f2}</style>",
        "</head><body>",
        f"<h1>{html.escape(title)}</h1>",
        f"<p><em>Generated: {now}</em></p>",
    ]

    if summary:
        parts.append("<h2>Summary</h2>")
        parts.append(_table(["Section", "Severity", "Count"], [[s["section"], s["severity"], s["count"]] for s in summary]))

    for section_title, headers, rows in sections:
        parts.append(f"<h2>{html.escape(section_title)}</h2>")
        parts.append(_table(headers, rows))

    if notes:
        parts.append("<h2>Notes</h2><ul>")
        for note in notes:
            parts.append(f"<li>{html.escape(note)}</li>")
        parts.append("</ul>")

    parts.append("</body></html>")
    path.write_text("\n".join(parts), encoding="utf-8")
