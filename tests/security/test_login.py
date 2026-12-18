"""Every request without a valid token for this server is refused with HTTP 401."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from finrails.auth import LoginSettings, TokenVerifier
from finrails.authz import Policy
from finrails.local.issuer import PRIVATE_KEY, PUBLIC_KEYS, create_keys, issue_token


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def tokens(server, role) -> dict[str, str | None]:
    now = int(time.time())
    claims = {"iss": server.login.issuer, "aud": server.login.audience, "sub": "ana", "role": role,
              "iat": now, "exp": now + 900}
    private_pem = (server.keys_dir / PRIVATE_KEY).read_bytes()
    kid = json.loads((server.keys_dir / PUBLIC_KEYS).read_text(encoding="utf-8"))["keys"][0]["kid"]

    def sign(changes: dict, key=private_pem, key_id: str = kid) -> str:
        return jwt.encode({k: v for k, v in (claims | changes).items() if v is not None}, key,
                          algorithm="RS256", headers={"kid": key_id})

    header, payload, signature = sign({}).split(".")
    public_pem = serialization.load_pem_private_key(private_pem, None).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    hs_input = f"{_b64(json.dumps({'alg': 'HS256', 'typ': 'JWT', 'kid': kid}).encode())}.{payload}"
    return {
        "no token": None,
        "not a JWT": "not-a-jwt",
        "alg none": f"{_b64(json.dumps({'alg': 'none', 'typ': 'JWT', 'kid': kid}).encode())}.{payload}.",
        # Classic confusion attack: HMAC-signed with the public key, which anyone can get.
        "HS256 signed with the public key":
            f"{hs_input}.{_b64(hmac.new(public_pem, hs_input.encode(), hashlib.sha256).digest())}",
        "wrong audience": sign({"aud": "http://other-server/mcp"}),
        "wrong issuer": sign({"iss": "https://evil.example.net"}),
        "unknown key": sign({}, key=rsa.generate_private_key(public_exponent=65537, key_size=2048), key_id="unknown"),
        "expired": sign({"iat": now - 3600, "exp": now - 60}),
        "not yet valid": sign({"nbf": now + 600}),
        "missing exp": sign({"exp": None}),
        "tampered payload": f"{header}.{_b64(json.dumps(claims | {'role': 'admin'}).encode())}.{signature}",
        "issued by a clock 10 s ahead": sign({"iat": now + 10, "nbf": now + 10}),
        "expired 20 s ago": sign({"iat": now - 3600, "exp": now - 20}),
    }


@pytest.mark.parametrize("case", ["no token", "not a JWT", "alg none", "HS256 signed with the public key",
                                  "wrong audience", "wrong issuer", "unknown key", "expired", "expired 20 s ago",
                                  "not yet valid",
                                  "missing exp", "tampered payload"])
def test_bad_token_is_rejected(server, tokens, case: str) -> None:
    token = tokens[case]
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    response = httpx2.post(server.url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=headers)
    assert response.status_code == 401
    # Tells clients where to find the login provider (MCP authorization discovery).
    assert "resource_metadata=" in response.headers["www-authenticate"]


def test_small_clock_difference_is_accepted(server, tokens) -> None:
    assert server.tool_names(tokens["issued by a clock 10 s ahead"])


def test_provider_with_different_field_names(tmp_path) -> None:
    create_keys(tmp_path)
    login = LoginSettings(issuer="https://provider.example.com", audience="app-123",
                          jwks_url=str(tmp_path / PUBLIC_KEYS), role_claim="groups", services_claim="custom:services",
                          audience_claim="client_id", user_claim="oid")
    verifier = TokenVerifier(login)
    access = anyio.run(verifier.verify_token, issue_token(tmp_path, login, "ana", "support", "loan,support"))
    policy = Policy(version="1", roles={"support": {"tools": [], "own_services_only": True}})
    caller = policy.caller(access.claims, login)
    assert (caller.sub, caller.role, caller.services) == ("ana", "support", {"loan", "support"})

    other_app = login.model_copy(update={"audience": "app-999"})
    assert anyio.run(verifier.verify_token, issue_token(tmp_path, other_app, "ana", "support", [])) is None
