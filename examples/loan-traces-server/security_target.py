"""Tells the security tests how to start this server."""

from finrails.local.actions import ActionLog
from finrails.local.testing import Target
from loan_traces_server import ROOT, create_server

TARGET = Target(
    create=lambda work_dir, **kwargs: create_server(actions=ActionLog(work_dir / "actions.log"), **kwargs),
    policy=ROOT / "config" / "policy.yaml",
    sample_call=("search_traces", {"query": "sample-argument-text"}),
)
