from __future__ import annotations

from typing import List, Tuple


def severity_for_section(name: str, count: int) -> str:
    if count <= 0:
        return "info"
    lower = name.lower()
    if "ssti" in lower:
        return "high"
    if "mass assignment" in lower or "body fuzz" in lower:
        return "medium"
    if "auth matrix" in lower or "idor" in lower:
        return "medium"
    if "param fuzz" in lower:
        return "low"
    if "baseline diff" in lower:
        return "low"
    return "info"


def build_summary(section_counts: List[Tuple[str, int]]) -> List[dict]:
    summary = []
    for name, count in section_counts:
        summary.append({"section": name, "severity": severity_for_section(name, count), "count": count})
    return summary
