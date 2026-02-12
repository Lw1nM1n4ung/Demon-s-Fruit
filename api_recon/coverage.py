from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Set

from .openapi import ApiEndpoint
from .openapi_runner import RunResult


@dataclass
class CoverageResult:
    total: int
    covered: int
    missing: int
    covered_keys: Set[str]
    missing_keys: Set[str]


def _key(method: str, path: str) -> str:
    return f"{method.upper()} {path}"


def coverage_from_spec(endpoints: Iterable[ApiEndpoint], results: Iterable[RunResult]) -> CoverageResult:
    total_keys: Set[str] = set()
    for ep in endpoints:
        for method in ep.methods:
            total_keys.add(_key(method, ep.path))

    covered_keys: Set[str] = set()
    for res in results:
        covered_keys.add(_key(res.method, res.path))

    missing_keys = total_keys - covered_keys
    return CoverageResult(
        total=len(total_keys),
        covered=len(covered_keys),
        missing=len(missing_keys),
        covered_keys=covered_keys,
        missing_keys=missing_keys,
    )
