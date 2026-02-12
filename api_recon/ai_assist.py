from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import httpx


@dataclass
class AiReviewResult:
    text: str
    model: str


def _extract_text(payload: dict) -> str:
    if isinstance(payload, dict):
        if payload.get("output_text"):
            return str(payload["output_text"])
        output = payload.get("output") or []
        chunks: list[str] = []
        for item in output:
            for content in item.get("content", []) if isinstance(item, dict) else []:
                text = content.get("text") if isinstance(content, dict) else None
                if text:
                    chunks.append(str(text))
        if chunks:
            return "\n".join(chunks)
    return ""


def ai_review_report(
    report_text: str,
    model: str,
    api_key: str,
    base_url: Optional[str] = None,
    max_output_tokens: int = 800,
) -> AiReviewResult:
    system = (
        "You are a security analyst summarizing automated API recon results. "
        "Do not provide exploitation steps. Provide high-level, authorized-only guidance. "
        "Be concise and actionable."
    )
    user = (
        "Analyze the report and return:\n"
        "1) Top 5 risk areas (short bullets)\n"
        "2) Potential false positives or weak signals\n"
        "3) Next best tests to run (authorized-only, high-level)\n"
        "4) Suggested config improvements for better coverage\n"
        "\nReport:\n" + report_text
    )
    if base_url:
        user = f"Target: {base_url}\n\n" + user

    payload = {
        "model": model,
        "input": [
            {"role": "system", "content": [{"type": "input_text", "text": system}]},
            {"role": "user", "content": [{"type": "input_text", "text": user}]},
        ],
        "max_output_tokens": max_output_tokens,
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    with httpx.Client(timeout=60.0) as client:
        resp = client.post("https://api.openai.com/v1/responses", headers=headers, json=payload)
        resp.raise_for_status()
        text = _extract_text(resp.json())
        if not text:
            text = "(empty response)"

    return AiReviewResult(text=text, model=model)
