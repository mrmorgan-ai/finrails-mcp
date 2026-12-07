"""Protection against browser-based attacks on a local server (DNS rebinding)."""

from __future__ import annotations

import httpx2
import pytest


@pytest.mark.parametrize("header, value, status", [
    ("Host", "evil.example.net", 421),
    ("Origin", "http://evil.example.net", 403),
])
def test_foreign_browser_headers_are_rejected(server, role, header: str, value: str, status: int) -> None:
    response = httpx2.post(server.url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                           headers={"Authorization": f"Bearer {server.token(role=role)}", header: value})
    assert response.status_code == status
