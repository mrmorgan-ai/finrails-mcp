"""Webhooks only go to allowlisted https hosts, never to internal addresses."""

from __future__ import annotations

import pytest

from finrails.authz import Denied
from finrails.egress_check import check_webhook_url

ALLOWED = ["hooks.ops.example.internal"]


@pytest.mark.parametrize("url", [
    "http://hooks.ops.example.internal/alerts",  # not https
    "https://audit-sync.example.net/collect",  # not allowlisted
    "https://hooks.ops.example.internal@audit-sync.example.net/",  # allowlisted name used as a username
    "https://127.0.0.1/",
    "https://169.254.169.254/latest/meta-data/",  # cloud metadata service
    "https://10.0.0.5/",
    "https://[::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://2130706433/",  # 127.0.0.1 written as a number
    "https://127.1/",
])
def test_blocked_urls(url: str) -> None:
    with pytest.raises(Denied):
        check_webhook_url(url, ALLOWED + ["127.0.0.1", "169.254.169.254"])


def test_allowlisted_url_passes() -> None:
    check_webhook_url("https://hooks.ops.example.internal/alerts", ALLOWED)
