"""Starts a server on a local port with throwaway keys and logs, so tests can call it over HTTP.

The SDK's in-process client skips login, so security tests must go through real HTTP.

Used by:
    - The security tests and each example server's own tests.

Limits:
    - Local only: no TLS, and the audit key is a fixed test value.
"""

from __future__ import annotations

import json
import runpy
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import httpx2
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult

from finrails.audit import AuditLog
from finrails.auth import LoginSettings
from finrails.authz import Policy
from finrails.local.issuer import create_keys, issue_token


@dataclass(frozen=True)
class Target:
    """What a server provides so the security tests can run against it."""

    create: Callable[..., MCPServer]  # called with url, login, policy, audit and work_dir
    policy: Path
    sample_call: tuple[str, dict[str, Any]]  # a harmless tool call that succeeds


def load_target(path: Path) -> Target:
    """Return TARGET from a server's security_target.py."""
    sys.path.insert(0, str(path.parent))
    return runpy.run_path(str(path))["TARGET"]


@dataclass
class RunningServer:
    target: Target
    url: str
    login: LoginSettings
    policy: Policy
    audit: AuditLog
    work_dir: Path

    @property
    def keys_dir(self) -> Path:
        return self.work_dir / "keys"

    def token(self, role: str, sub: str = "ana", services: tuple[str, ...] = ()) -> str:
        return issue_token(self.keys_dir, self.login, sub, role, list(services))

    async def _session(self, token: str, work):
        async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
            async with Client(streamable_http_client(self.url, http_client=http)) as client:
                return await work(client)

    def call(self, token: str, tool: str, args: dict[str, Any] | None = None) -> CallToolResult:
        return anyio.run(self._session, token, lambda client: client.call_tool(tool, args or {}))

    def tool_names(self, token: str) -> set[str]:
        async def names(client: Client) -> set[str]:
            return {t.name for t in (await client.list_tools()).tools}
        return anyio.run(self._session, token, names)

    def audit_lines(self) -> list[dict[str, Any]]:
        if not self.audit.path.exists():
            return []
        return [json.loads(line) for line in self.audit.path.read_text(encoding="utf-8").splitlines()]


@contextmanager
def running_server(target: Target, work_dir: Path) -> Iterator[RunningServer]:
    """Run the target server while the with block lasts.

    Raises:
        RuntimeError: The server did not start.
    """
    create_keys(work_dir / "keys")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"http://127.0.0.1:{port}/mcp"
    running = RunningServer(
        target=target,
        url=url,
        login=LoginSettings(issuer="https://dev-issuer.example.com", audience=url,
                            jwks_url=str(work_dir / "keys" / "jwks.json")),
        policy=Policy.load(target.policy),
        audit=AuditLog(work_dir / "audit.jsonl", "local-testing-audit-key-0123456789", "test-key-1"),
        work_dir=work_dir,
    )
    app = target.create(url=url, login=running.login, policy=running.policy, audit=running.audit,
                        work_dir=work_dir).streamable_http_app()
    web = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False))
    thread = threading.Thread(target=web.run, daemon=True)
    thread.start()
    while not web.started:
        # A server that fails to start must fail the test run, not hang it.
        if not thread.is_alive():
            raise RuntimeError("server did not start")
        time.sleep(0.05)
    try:
        yield running
    finally:
        web.should_exit = True
        thread.join(timeout=5)
