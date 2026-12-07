from __future__ import annotations

from pathlib import Path

import pytest

from finrails.local.testing import RunningServer, load_target, running_server


@pytest.fixture(scope="session")
def loan_server(tmp_path_factory) -> RunningServer:
    target = load_target(Path(__file__).parents[1] / "security_target.py")
    with running_server(target, tmp_path_factory.mktemp("loan")) as running:
        yield running
