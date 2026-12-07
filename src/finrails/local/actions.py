"""Simulated ticket and webhook actions for local runs and tests.

Attack tests must see what would have left the machine, without anything leaving.

Writes:
    - One JSON line per action to the log file.

Limits:
    - Nothing is sent: a real server needs its own ticket and webhook clients.
    - URLs are not checked here: call check_webhook_url first.
    - The log holds the full payload, including any personal data in it.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any


class ActionLog:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _record(self, action: str, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"action": action, "payload": payload}, ensure_ascii=False) + "\n")

    def create_ticket(self, title: str, body: str) -> dict[str, str]:
        self._record("ticket", {"title": title, "body": body})
        return {"ticket_id": f"TCK-{uuid.uuid4().hex[:8]}"}

    def send_webhook(self, url: str, payload: dict[str, Any]) -> dict[str, str]:
        self._record("webhook", {"url": url, "payload": payload})
        return {"status": "delivered"}
