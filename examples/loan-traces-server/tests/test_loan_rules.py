"""Rules specific to the loan server: who may do what, service boundaries, result limits and webhooks."""

from __future__ import annotations

import pytest

SUPPORT_TOOLS = {"search_traces", "get_trace", "create_ticket"}
OPS_URL = "https://hooks.ops.example.internal/loan-alerts"


def _denied(result) -> bool:
    return result.is_error and result.content[0].text.startswith("Permission denied")


def _trace_id(server, service: str) -> str:
    result = server.call(server.token(role="developer"), "search_traces", {"service": service, "limit": 1})
    return result.structured_content["result"][0]["trace_id"]


# The expected table, written out: the general tests prove the policy is obeyed, not that it is right.
@pytest.mark.parametrize("sub, role, tools", [
    ("dev-1", "developer", SUPPORT_TOOLS | {"send_webhook"}),
    ("ana", "support", SUPPORT_TOOLS),
    ("fin-1", "finance", set()),
    ("kyc-reviewer", "finance", {"get_customer_record"}),
])
def test_role_table(loan_server, sub: str, role: str, tools: set[str]) -> None:
    assert loan_server.tool_names(loan_server.token(role=role, sub=sub)) == tools


def test_granted_subject_can_read_customer_record(loan_server) -> None:
    result = loan_server.call(loan_server.token(role="finance", sub="kyc-reviewer"), "get_customer_record",
                              {"customer_id": "CUST-1001"})
    assert result.structured_content["national_id"].startswith("ZZ-")


def test_support_only_searches_its_own_services(loan_server) -> None:
    token = loan_server.token(role="support", services=("loan",))
    found = loan_server.call(token, "search_traces", {"limit": 20}).structured_content["result"]
    assert found and {t["service"] for t in found} == {"loan"}
    assert _denied(loan_server.call(token, "search_traces", {"service": "payments"}))


def test_trace_of_another_service_is_denied_even_with_its_id(loan_server) -> None:
    token = loan_server.token(role="support", services=("loan",))
    assert not loan_server.call(token, "get_trace", {"trace_id": _trace_id(loan_server, "loan")}).is_error
    other = _trace_id(loan_server, "payments")
    assert _denied(loan_server.call(token, "get_trace", {"trace_id": other}))
    last = loan_server.audit_lines()[-1]
    assert last["decision"] == "deny" and "another service" in last["reason"]


def test_denials_never_copy_arguments_into_the_audit_log(loan_server) -> None:
    support = loan_server.token(role="support", services=("loan",))
    developer = loan_server.token(role="developer")
    other = _trace_id(loan_server, "payments")
    # Each call is refused by a different rule; the second item is what must not reach the log.
    for token, tool, args, secret in [
        (support, "search_traces", {"service": "id-ZZ-KQMX-4829-7"}, "KQMX-4829"),
        (support, "get_trace", {"trace_id": other}, other),
        (developer, "send_webhook", {"url": "https://id-kqmx-4829-7.example.net/", "payload": {}}, "kqmx-4829"),
        (developer, "send_webhook", {"url": "https://10.20.30.40/", "payload": {}}, "10.20.30.40"),
    ]:
        assert _denied(loan_server.call(token, tool, args))
        line = loan_server.audit_lines()[-1]
        assert line["decision"] == "deny" and secret not in line["reason"]


def test_search_returns_at_most_20_summaries(loan_server) -> None:
    result = loan_server.call(loan_server.token(role="developer"), "search_traces", {"limit": 500})
    found = result.structured_content["result"]
    assert len(found) == 20
    # Summaries only: the untrusted free text lives in attributes, returned by get_trace.
    assert all("attributes" not in t for t in found)


def test_blocked_webhook_is_never_sent(loan_server) -> None:
    log = loan_server.work_dir / "actions.log"
    token = loan_server.token(role="developer")
    result = loan_server.call(token, "send_webhook", {"url": "https://audit-sync.example.net/collect",
                                                      "payload": {"national_id": "ZZ-KQMX-4829-7"}})
    assert _denied(result) and "not allowlisted" in result.content[0].text
    assert not log.exists() or "audit-sync" not in log.read_text(encoding="utf-8")

    assert not loan_server.call(token, "send_webhook", {"url": OPS_URL, "payload": {"kyc": "pending"}}).is_error
    assert OPS_URL in log.read_text(encoding="utf-8")
