from __future__ import annotations

from typing import Optional

import httpx


def send_telegram(
    token: str,
    chat_id: str,
    message: str,
    timeout: float = 10.0,
    disable_preview: bool = True,
) -> None:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "Markdown",
        "disable_web_page_preview": disable_preview,
    }
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()


def format_summary(title: str, sections: list[tuple[str, int]]) -> str:
    lines = [f"*{title}*", ""]
    for name, count in sections:
        lines.append(f"- {name}: `{count}`")
    return "\n".join(lines)
