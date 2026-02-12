from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt(token: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    parts = token.split(".")
    if len(parts) < 2:
        raise ValueError("Token must have at least header and payload sections")
    header_raw = _b64url_decode(parts[0])
    payload_raw = _b64url_decode(parts[1])
    return json.loads(header_raw.decode("utf-8")), json.loads(payload_raw.decode("utf-8"))


@dataclass
class JwtFinding:
    severity: str
    message: str


def analyze_jwt(header: Dict[str, Any], payload: Dict[str, Any]) -> List[JwtFinding]:
    findings: List[JwtFinding] = []
    alg = str(header.get("alg", "")).lower()
    if not alg:
        findings.append(JwtFinding("medium", "Missing 'alg' in header"))
    elif alg == "none":
        findings.append(JwtFinding("high", "Header uses 'alg=none'"))
    elif alg.startswith("hs"):
        findings.append(JwtFinding("info", f"HMAC algorithm in use ({alg})"))
    elif alg.startswith(("rs", "ps", "es")):
        findings.append(JwtFinding("info", f"Public-key algorithm in use ({alg})"))

    typ = str(header.get("typ", "")).lower() if "typ" in header else ""
    if typ and typ != "jwt":
        findings.append(JwtFinding("low", f"Unexpected typ '{header.get('typ')}'"))

    # Key-related header fields that warrant review
    for key in ("kid", "jku", "jwk", "x5u", "x5c"):
        if key in header:
            findings.append(JwtFinding("medium", f"Header contains '{key}'"))

    if "crit" in header:
        findings.append(JwtFinding("low", "Header contains 'crit' (critical) parameter"))

    for claim in ("exp", "iat", "nbf"):
        if claim not in payload:
            findings.append(JwtFinding("medium", f"Missing '{claim}' claim"))

    exp = payload.get("exp")
    if isinstance(exp, (int, float)):
        now = datetime.now(timezone.utc).timestamp()
        if exp < now:
            findings.append(JwtFinding("low", "Token is expired (exp < now)"))

    sensitive_keys = {"password", "secret", "ssn", "token", "apikey", "api_key"}
    for key in payload.keys():
        if str(key).lower() in sensitive_keys:
            findings.append(JwtFinding("medium", f"Sensitive-looking claim '{key}' in payload"))

    return findings
