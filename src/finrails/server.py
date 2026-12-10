"""Builds an MCP server where every tool call is checked.

    request -> login -> permission -> tool -> audit -> reply
                 |          |
                401       denied (also audited)

The checks live in one place, so a new tool cannot skip them.

Rules:
    - Callers only see the tools they may use.
    - Every tool call writes one audit line, allowed or denied.

Limits:
    - Only tools get permission checks: resources and prompts would only get the login check.
    - Outbound and per-record checks belong to the tools.
    - If writing the audit line fails, the tool has already run.
    - TLS and rate limiting are not handled here.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, TextContent

from finrails.audit import AuditLog
from finrails.auth import LoginSettings, TokenVerifier
from finrails.authz import Decision, Denied, Policy, acting_as


def build_server(name: str, tools: list[Callable[..., Any]], *, url: str, login: LoginSettings,
                 policy: Policy, audit: AuditLog) -> MCPServer:
    """Build a server that runs these tools behind login, permission and audit checks.

    Args:
        name: Server name shown to clients.
        tools: Plain functions. Each docstring is sent to the AI model as the tool's description.
        url: Where clients reach the server, e.g. http://127.0.0.1:8000/mcp.

    Returns:
        An MCP server, not yet running.
    """

    async def enforce(ctx, call_next):
        if ctx.method not in ("tools/list", "tools/call"):
            return await call_next(ctx)
        # The SDK already rejected requests without a valid token (HTTP 401).
        caller = policy.caller(get_access_token().claims, login)
        if ctx.method == "tools/list":
            result = await call_next(ctx)
            # Callers only see the tools they may use.
            result["tools"] = [t for t in result["tools"] if policy.decide(caller, t["name"]).allowed]
            return result

        tool, args = ctx.params["name"], ctx.params.get("arguments") or {}
        decision = policy.decide(caller, tool)
        result = None
        try:
            if decision.allowed:
                with acting_as(caller):
                    result = await call_next(ctx)
        except Denied as e:
            decision = Decision(False, e.message)
        finally:
            audit.write(caller, tool, args, decision, policy.version)
        if not decision.allowed:
            return CallToolResult(content=[TextContent(type="text", text=f"Permission denied: {decision.reason}")],
                                  is_error=True)
        return result

    server = MCPServer(
        name,
        token_verifier=TokenVerifier(login),
        # The verifier checks the audience itself, so the SDK's resource check is off.
        auth=AuthSettings(issuer_url=login.issuer, resource_server_url=url, validate_token_resource=False),
        middleware=[enforce],
    )
    for tool in tools:
        # Without cleandoc, the model receives the docstring's source indentation.
        server.add_tool(tool, description=inspect.cleandoc(tool.__doc__ or ""))
    return server
