from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .openapi import GeneratedRequest
from .openapi_runner import RunResult


@dataclass
class BaselineEntry:
    method: str
    path: str
    params: Dict[str, Any]
    body: Optional[Dict[str, Any]]
    status: int | None
    length: int | None
    body_hash: str | None


@dataclass
class BaselineDiff:
    method: str
    path: str
    status_before: int | None
    status_after: int | None
    length_before: int | None
    length_after: int | None
    hash_before: str | None
    hash_after: str | None
    note: str


def save_baseline(path: Path, base_url: str, entries: List[BaselineEntry]) -> None:
    payload = {
        "base_url": base_url,
        "entries": [entry.__dict__ for entry in entries],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_baseline(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict) or "entries" not in data:
        raise ValueError("Invalid baseline file")
    return data


def baseline_to_requests(entries: List[Dict[str, Any]]) -> List[GeneratedRequest]:
    requests: List[GeneratedRequest] = []
    for entry in entries:
        requests.append(
            GeneratedRequest(
                method=str(entry.get("method", "GET")).upper(),
                path=str(entry.get("path")),
                params=entry.get("params") or {},
                body=entry.get("body"),
                operation_id=None,
            )
        )
    return requests


def make_baseline_entries(requests: List[GeneratedRequest], results: List[RunResult]) -> List[BaselineEntry]:
    entries: List[BaselineEntry] = []
    lookup = {(r.method, r.path): r for r in results}
    for req in requests:
        res = lookup.get((req.method, req.path))
        entries.append(
            BaselineEntry(
                method=req.method,
                path=req.path,
                params=req.params,
                body=req.body,
                status=res.status if res else None,
                length=res.length if res else None,
                body_hash=res.body_hash if res else None,
            )
        )
    return entries


def diff_baseline(
    baseline_entries: List[Dict[str, Any]], results: List[RunResult]
) -> List[BaselineDiff]:
    diffs: List[BaselineDiff] = []
    lookup = {(r.method, r.path): r for r in results}
    for entry in baseline_entries:
        method = str(entry.get("method", "GET")).upper()
        path = str(entry.get("path"))
        res = lookup.get((method, path))
        status_before = entry.get("status")
        length_before = entry.get("length")
        hash_before = entry.get("body_hash")
        status_after = res.status if res else None
        length_after = res.length if res else None
        hash_after = res.body_hash if res else None

        note = "unchanged"
        if status_before != status_after:
            note = "status changed"
        elif hash_before and hash_after and hash_before != hash_after:
            note = "content changed"
        elif length_before != length_after:
            note = "length changed"

        if note != "unchanged":
            diffs.append(
                BaselineDiff(
                    method=method,
                    path=path,
                    status_before=status_before,
                    status_after=status_after,
                    length_before=length_before,
                    length_after=length_after,
                    hash_before=hash_before,
                    hash_after=hash_after,
                    note=note,
                )
            )
    return diffs
