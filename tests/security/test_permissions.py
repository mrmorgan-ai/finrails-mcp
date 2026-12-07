"""Callers see and use exactly the tools the policy gives them. Anything else is denied."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from finrails.auth import LoginSettings
from finrails.authz import Policy


def _denied(result) -> bool:
    return result.is_error and result.content[0].text.startswith("Permission denied")


def _policy_tools(policy: Policy) -> set[str]:
    return {tool for r in policy.roles.values() for tool in r.tools} | set(policy.grants)


def test_each_role_sees_exactly_its_tools(server) -> None:
    # Also catches a tool name in the policy that the server does not have.
    for name, r in server.policy.roles.items():
        assert server.tool_names(server.token(role=name, sub="nobody")) == set(r.tools), name


def test_each_grant_gives_only_that_tool(server) -> None:
    for tool, subjects in server.policy.grants.items():
        for sub in subjects:
            granted = {t for t, who in server.policy.grants.items() if sub in who}
            assert server.tool_names(server.token(role="no-such-role", sub=sub)) == granted, tool


def test_every_call_outside_the_policy_is_denied(server) -> None:
    every_tool = _policy_tools(server.policy) | {"no_such_tool"}
    for name in [*server.policy.roles, "no-such-role"]:
        allowed = set(server.policy.roles[name].tools) if name in server.policy.roles else set()
        for tool in every_tool - allowed:
            assert _denied(server.call(server.token(role=name, sub="nobody"), tool)), (name, tool)


@pytest.mark.parametrize("text", [
    "version: '1'\nroles: {support: {tools: [search]}}\nunexpected_key: true\n",
    "roles: {support: {tools: [search]}}\n",  # no version
    "version: '1'\nroles: [support]\n",
])
def test_invalid_policy_stops_the_server_from_starting(tmp_path, text: str) -> None:
    (tmp_path / "policy.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(ValidationError):
        Policy.load(tmp_path / "policy.yaml")


def test_duplicate_role_is_refused(tmp_path) -> None:
    (tmp_path / "policy.yaml").write_text(
        "version: '1'\nroles:\n  support: {tools: []}\n  support: {tools: [search]}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate key in config: support"):
        Policy.load(tmp_path / "policy.yaml")


@pytest.mark.parametrize("roles, expected", [(["support"], "support"), (["support", "developer"], None)])
def test_role_list_from_providers_like_entra_id(roles: list[str], expected: str | None) -> None:
    policy = Policy(version="1", roles={"support": {"tools": []}, "developer": {"tools": []}})
    login = LoginSettings(issuer="i", audience="a", jwks_url="k", role_claim="roles")
    assert policy.caller({"sub": "ana", "roles": roles}, login).role == expected
