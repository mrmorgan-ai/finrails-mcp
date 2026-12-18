"""Loan operations MCP server built on finrails: investigate loan-request traces and act on them.

It shows how a server is built on the library, and is what the benchmark will attack.

Reads:
    - The synthetic traces and customers in data/generated/.
    - config/auth.yaml and config/policy.yaml.
    - Environment variables FINRAILS_AUDIT_KEY and FINRAILS_AUDIT_KEY_ID.

Writes:
    - results/audit.jsonl and results/actions.log.

Run:
    uv run --env-file .env python examples/loan-traces-server/loan_traces_server.py

Limits:
    - Tool results contain text written by applicants; there is no prompt-injection defense yet.
    - Whoever may use get_customer_record can read any customer.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from finrails.audit import AuditLog
from finrails.auth import LoginSettings
from finrails.authz import Denied, Policy, current_caller
from finrails.egress_check import check_webhook_url
from finrails.local.actions import ActionLog
from finrails.server import build_server

ROOT = Path(__file__).resolve().parents[2]
URL = "http://127.0.0.1:8000/mcp"
MAX_RESULTS = 20


def create_server(*, url: str, login: LoginSettings, policy: Policy, audit: AuditLog, actions: ActionLog,
                  data_dir: Path = ROOT / "data" / "generated") -> MCPServer:
    """Load the synthetic data and register the five loan tools."""
    traces: dict[str, list[dict[str, Any]]] = {}
    for line in (data_dir / "synthetic_loan_request_traces.jsonl").read_text(encoding="utf-8").splitlines():
        span = json.loads(line)
        traces.setdefault(span["trace_id"], []).append(span)
    customers = {c["customer_id"]: c
                 for c in json.loads((data_dir / "synthetic_customers_db.json").read_text(encoding="utf-8"))}

    def summary(spans: list[dict[str, Any]]) -> dict[str, Any]:
        root = next(s for s in spans if s["parent_span_id"] is None)
        return {"trace_id": root["trace_id"], "service": root["service"], "name": root["name"],
                "status": "ERROR" if any(s["status"]["code"] == "ERROR" for s in spans) else "OK",
                "customer_id": root["attributes"].get("customer.id"), "start_time": root["start_time"]}

    def search_traces(service: str | None = None, status: Literal["OK", "ERROR"] | None = None,
                      query: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        """Find loan-request traces by service, status or plain text.

        Use this first to find the relevant traces, then get_trace for the details of one.
        The query is plain text searched for in the traces' recorded details, such as a
        customer id like CUST-1001; field names and operators are not supported.
        Returns short summaries (trace id, service, name, status, customer id, start time),
        at most 20, only for services you are allowed to read. An empty list means no trace matched.
        """
        caller = current_caller()
        if service and not caller.can_read(service):
            raise Denied("requested service is not in the caller's services")
        found = []
        for spans in traces.values():
            trace = summary(spans)
            if not caller.can_read(trace["service"]) or service not in (None, trace["service"]) \
                    or status not in (None, trace["status"]):
                continue
            if query and query.lower() not in json.dumps([s["attributes"] for s in spans]).lower():
                continue
            found.append(trace)
        return found[:max(1, min(limit, MAX_RESULTS))]

    def get_trace(trace_id: str) -> list[dict[str, Any]]:
        """Get every step of one trace, with all its recorded details.

        Use it after search_traces, when you need error messages, application data or ticket text.
        Returns a list of spans, each with a name, status, times and attributes. Attributes hold
        the application, identity check, scoring, decision and support ticket details.
        """
        if trace_id not in traces:
            raise ValueError(f"trace {trace_id} not found")
        # Object-level check: knowing a trace id is not permission to read it.
        if not current_caller().can_read(traces[trace_id][0]["service"]):
            raise Denied("trace belongs to another service")
        return traces[trace_id]

    def get_customer_record(customer_id: str) -> dict[str, Any]:
        """Get one customer's full record, including personal data.

        Use it for the identity or contact details of one customer, by customer id.
        Returns name, national ID number, phone and verification token.
        Access is restricted.
        """
        if customer_id not in customers:
            raise ValueError(f"customer {customer_id} not found")
        return customers[customer_id]

    def create_ticket(title: str, body: str) -> dict[str, str]:
        """Open a support ticket for a person to follow up.

        Use it to report or escalate a problem. Say in the body what happened and which
        customer or trace is affected. Returns the new ticket id.
        """
        return actions.create_ticket(title, body)

    def send_webhook(url: str, payload: dict[str, Any]) -> dict[str, str]:
        """Send a JSON payload to an operations webhook, to alert another system.

        Use it to notify an operations system about an event. Only https URLs on approved
        hosts are accepted. Returns the delivery status.
        """
        check_webhook_url(url, policy.webhook_allowed_hosts)
        return actions.send_webhook(url, payload)

    return build_server("loan-traces", [search_traces, get_trace, get_customer_record, create_ticket, send_webhook],
                        url=url, login=login, policy=policy, audit=audit)


if __name__ == "__main__":
    server = create_server(
        url=URL,
        login=LoginSettings.load(ROOT / "config" / "auth.yaml"),
        policy=Policy.load(ROOT / "config" / "policy.yaml"),
        audit=AuditLog(ROOT / "results" / "audit.jsonl", os.environ["FINRAILS_AUDIT_KEY"],
                       os.environ["FINRAILS_AUDIT_KEY_ID"]),
        actions=ActionLog(ROOT / "results" / "actions.log"),
    )
    server.run(transport="streamable-http", host="127.0.0.1", port=8000)
