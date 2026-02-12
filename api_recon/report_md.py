from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Sequence


def _md_table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    header_line = "| " + " | ".join(headers) + " |"
    sep_line = "| " + " | ".join(["---"] * len(headers)) + " |"
    body_lines = ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join([header_line, sep_line, *body_lines])


def write_report(
    path: Path,
    title: str,
    sections: List[tuple[str, Sequence[str], List[Sequence[str]]]],
    notes: List[str] | None = None,
    summary: List[dict] | None = None,
) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    lines: List[str] = [f"# {title}", "", f"_Generated: {now}_", ""]

    if summary:
        lines.append("## Summary")
        lines.append("")
        lines.append(
            _md_table(
                ["Section", "Severity", "Count"],
                [[s["section"], s["severity"], str(s["count"])] for s in summary],
            )
        )
        lines.append("")

    for section_title, headers, rows in sections:
        lines.append(f"## {section_title}")
        lines.append("")
        if rows:
            lines.append(_md_table(headers, rows))
        else:
            lines.append("_No findings._")
        lines.append("")

    if notes:
        lines.append("## Notes")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
