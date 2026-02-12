from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional


ENDPOINT_PATTERNS = [
    re.compile(r"fetch\(\s*(['\"])(?P<url>[^'\"]+)\1", re.IGNORECASE),
    re.compile(
        r"axios\.(get|post|put|delete|patch|request)\(\s*(['\"])(?P<url>[^'\"]+)\2",
        re.IGNORECASE,
    ),
    re.compile(
        r"open\(\s*(['\"])(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\1\s*,\s*(['\"])(?P<url>[^'\"]+)\3",
        re.IGNORECASE,
    ),
]

SECRET_PATTERNS = [
    re.compile(r"(api[_-]?key|apikey|secret|token)\s*[:=]\s*['\"](?P<val>[^'\"]{8,})['\"]", re.IGNORECASE),
    re.compile(r"Bearer\s+(?P<val>[A-Za-z0-9\-_=\.]{8,})"),
]

GRAPHQL_PATTERNS = [
    re.compile(r"\bquery\b", re.IGNORECASE),
    re.compile(r"\bmutation\b", re.IGNORECASE),
    re.compile(r"\bsubscription\b", re.IGNORECASE),
    re.compile(r"graphql", re.IGNORECASE),
]

WEBSOCKET_PATTERN = re.compile(r"wss?://[^\s'\"`]+", re.IGNORECASE)


@dataclass
class JsFinding:
    kind: str
    value: str
    file: str
    line: int


def _scan_text(
    text: str,
    file_label: str,
    endpoints: bool,
    secrets: bool,
    graphql: bool,
    websocket: bool,
) -> List[JsFinding]:
    findings: List[JsFinding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if endpoints:
            for pattern in ENDPOINT_PATTERNS:
                match = pattern.search(line)
                if match:
                    url = match.group("url")
                    findings.append(JsFinding("endpoint", url, file_label, idx))
        if secrets:
            for pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    val = match.group("val")
                    findings.append(JsFinding("secret", val, file_label, idx))
        if graphql:
            for pattern in GRAPHQL_PATTERNS:
                if pattern.search(line):
                    findings.append(JsFinding("graphql", line.strip()[:200], file_label, idx))
                    break
        if websocket:
            match = WEBSOCKET_PATTERN.search(line)
            if match:
                findings.append(JsFinding("websocket", match.group(0), file_label, idx))
    return findings


def scan_paths(
    paths: Iterable[Path],
    extensions: Iterable[str],
    endpoints: bool,
    secrets: bool,
    graphql: bool,
    websocket: bool,
) -> List[JsFinding]:
    findings: List[JsFinding] = []
    exts = {ext.lower() for ext in extensions}

    def should_scan(path: Path) -> bool:
        return path.suffix.lower() in exts

    for path in paths:
        if path.is_dir():
            for file in path.rglob("*"):
                if file.is_file() and should_scan(file):
                    text = file.read_text(encoding="utf-8", errors="ignore")
                    findings.extend(
                        _scan_text(text, str(file), endpoints, secrets, graphql, websocket)
                    )
        elif path.is_file() and should_scan(path):
            text = path.read_text(encoding="utf-8", errors="ignore")
            findings.extend(_scan_text(text, str(path), endpoints, secrets, graphql, websocket))
    return findings


def scan_text(
    text: str,
    label: str = "<inline>",
    endpoints: bool = True,
    secrets: bool = True,
    graphql: bool = True,
    websocket: bool = True,
) -> List[JsFinding]:
    return _scan_text(text, label, endpoints, secrets, graphql, websocket)
