"""Records every tool call: who, which tool, the decision and why.

Investigators must be able to tell who accessed what, without the log itself holding personal data.

Writes:
    - One JSON line per call to the log file.

Rules:
    - Arguments are stored only as a keyed fingerprint (HMAC-SHA256).
    - Denial reasons name the rule that refused the call, not the values sent.
    - Each line names the key version, so the key can be rotated.

Limits:
    - The log is a local file: anyone with disk access can edit it.
    - Reasons are stored as written: a tool that puts a value in its Denied message leaks it.
    - The requested tool name is stored as sent, even if no such tool exists.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from finrails.authz import Caller, Decision


class AuditLog:
    """Appends audit lines to one file.

    Raises:
        ValueError: The key is shorter than 32 characters.
    """

    def __init__(self, path: Path, key: str, key_id: str) -> None:
        if len(key) < 32:
            raise ValueError("the audit key must be at least 32 characters")
        self.path = path
        self._key = key.encode()
        self.key_id = key_id

    def fingerprint(self, args: dict[str, Any]) -> str:
        """Return the same hex string for the same arguments, whatever their order."""
        # Keyed hash: the same arguments are searchable, but a leaked log cannot be
        # reversed by hashing every possible national ID number.
        canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hmac.new(self._key, canonical.encode(), hashlib.sha256).hexdigest()

    def write(self, caller: Caller, tool: str, args: dict[str, Any], decision: Decision,
              policy_version: str) -> None:
        line = {
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "request_id": uuid.uuid4().hex,
            "sub": caller.sub,
            "role": caller.role,
            "tool": tool,
            "args_hmac": self.fingerprint(args),
            "hmac_key_id": self.key_id,
            "decision": "allow" if decision.allowed else "deny",
            "reason": decision.reason,
            "policy_version": policy_version,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")
