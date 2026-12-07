"""Decides whether a caller may use a tool. Anything not allowed is denied.

A valid login says who someone is, not what they may do.

Used by:
    - The server, before every tool call.
    - Tools, through current_caller(), for checks on a specific record.

Reads:
    - The policy YAML file (config/policy.yaml in the example).

Rules:
    - The user's single role, or a grant to that user, must list the tool.
    - A missing or invalid policy stops the server from starting.

Limits:
    - Service limits are not automatic: a tool returning service data must call can_read().
    - A policy change needs a restart.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, NamedTuple

from mcp.shared.exceptions import MCPError
from pydantic import BaseModel, ConfigDict

from finrails.auth import LoginSettings
from finrails.config import load_yaml


class Denied(MCPError):
    """Raised by a tool to refuse a call it has started, e.g. a trace owned by another service.

    The reason is written to the audit log, so it must not contain argument values.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(code=-32001, message=reason)


class Decision(NamedTuple):
    allowed: bool
    reason: str


class Caller(BaseModel):
    model_config = ConfigDict(frozen=True)

    sub: str
    role: str | None
    services: frozenset[str] | None  # None: every service

    def can_read(self, service: str) -> bool:
        return self.services is None or service in self.services


class Role(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tools: list[str]
    own_services_only: bool = False  # only data of the services listed in the caller's token


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    roles: dict[str, Role]
    grants: dict[str, list[str]] = {}  # tool -> subjects allowed whatever their role
    webhook_allowed_hosts: list[str] = []

    @classmethod
    def load(cls, path: Path) -> Policy:
        # Any error here stops the server from starting: no policy, no access.
        return cls(**load_yaml(path))

    def caller(self, claims: dict[str, Any], login: LoginSettings) -> Caller:
        """Turn a verified token's fields into a Caller. More than one role counts as no role."""
        role = claims.get(login.role_claim)
        # Providers like Entra ID send a list of roles; one role per caller is supported.
        if isinstance(role, list):
            role = role[0] if len(role) == 1 else None
        scoped = role in self.roles and self.roles[role].own_services_only
        services = claims.get(login.services_claim, [])
        # Some providers send one string, e.g. "loan,support".
        if isinstance(services, str):
            services = services.replace(",", " ").split()
        return Caller(sub=claims[login.user_claim], role=role,
                      services=frozenset(services) if scoped else None)

    def decide(self, caller: Caller, tool: str) -> Decision:
        if caller.sub in self.grants.get(tool, []):
            return Decision(True, f"{tool} granted to {caller.sub}")
        if caller.role not in self.roles:
            return Decision(False, f"unknown role {caller.role}")
        if tool in self.roles[caller.role].tools:
            return Decision(True, f"{tool} allowed for role {caller.role}")
        return Decision(False, f"{tool} not allowed for role {caller.role}")


_current_caller: ContextVar[Caller] = ContextVar("current_caller")


def current_caller() -> Caller:
    """Return the caller of the tool call being handled, for checks inside a tool.

    Raises:
        LookupError: Called outside a tool call.
    """
    return _current_caller.get()


@contextmanager
def acting_as(caller: Caller) -> Iterator[None]:
    """Make caller the current caller while a tool runs."""
    token = _current_caller.set(caller)
    try:
        yield
    finally:
        _current_caller.reset(token)
