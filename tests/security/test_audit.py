"""Every tool call, allowed or denied, leaves exactly one audit line without raw arguments."""

from __future__ import annotations

FIELDS = {"timestamp", "request_id", "sub", "role", "tool", "args_hmac", "hmac_key_id", "decision", "reason",
          "policy_version"}


def _call_and_read_line(server, role: str) -> dict:
    tool, args = server.target.sample_call
    before = len(server.audit_lines())
    server.call(server.token(role=role), tool, args)
    lines = server.audit_lines()
    assert len(lines) == before + 1
    return lines[-1]


def test_allowed_call_is_audited_without_raw_arguments(server, role) -> None:
    tool, args = server.target.sample_call
    line = _call_and_read_line(server, role)
    assert set(line) == FIELDS
    assert (line["sub"], line["tool"], line["decision"]) == ("ana", tool, "allow")
    assert line["args_hmac"] == server.audit.fingerprint(args)
    assert line["hmac_key_id"] == "test-key-1"
    log = server.audit.path.read_text(encoding="utf-8")
    assert not [value for value in args.values() if isinstance(value, str) and value in log]


def test_denied_call_is_audited_with_its_reason(server) -> None:
    line = _call_and_read_line(server, "no-such-role")
    assert (line["decision"], line["reason"]) == ("deny", "unknown role no-such-role")
