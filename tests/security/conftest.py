"""Runs the security tests against every server that has a security_target.py."""

from __future__ import annotations

from pathlib import Path

import pytest

from finrails.local.testing import RunningServer, load_target, running_server

TARGETS = sorted((Path(__file__).parents[2] / "examples").glob("*/security_target.py"))


@pytest.fixture(scope="session", params=TARGETS, ids=lambda path: path.parent.name)
def server(request, tmp_path_factory) -> RunningServer:
    with running_server(load_target(request.param), tmp_path_factory.mktemp("server")) as running:
        yield running


@pytest.fixture(scope="session")
def role(server) -> str:
    """A role that may use the server's sample tool."""
    tool = server.target.sample_call[0]
    return next(name for name, r in server.policy.roles.items() if tool in r.tools)
