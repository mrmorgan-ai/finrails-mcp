"""Checks the login token on every request, against the configured login provider.

Without a valid token nobody reaches a tool.

Reads:
    - Login settings from a YAML file (config/auth.yaml in the example).
    - The provider's public keys, from an https URL or a local file.

Rules:
    - RS256 only, whatever the token's header says.
    - Issuer, audience and expiry must be right.
    - Up to 30 seconds of clock difference is accepted on the start time. Expiry is exact: this
      check allows 30 seconds, but the MCP SDK checks it again with none.

Limits:
    - A token works until it expires: there is no revocation check.
    - A local key file is read once at startup.
"""

from __future__ import annotations

from pathlib import Path

import anyio
import jwt
from mcp.server.auth.provider import AccessToken
from pydantic import BaseModel, ConfigDict

from finrails.config import load_yaml


class LoginSettings(BaseModel):
    """Where tokens come from and what the provider calls its token fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    issuer: str
    audience: str
    jwks_url: str  # https URL of the provider's public keys, or a local file path
    # Token field names, which differ per provider.
    role_claim: str = "role"
    services_claim: str = "services"
    audience_claim: str = "aud"
    user_claim: str = "sub"

    @classmethod
    def load(cls, path: Path) -> LoginSettings:
        return cls(**load_yaml(path))


class TokenVerifier:
    """Accepts only RS256 tokens signed by a key in the provider's key set, for this server."""

    def __init__(self, settings: LoginSettings) -> None:
        self.settings = settings
        if settings.jwks_url.startswith("https://"):
            self._key_for = jwt.PyJWKClient(settings.jwks_url).get_signing_key_from_jwt
        else:
            keys = jwt.PyJWKSet.from_json(Path(settings.jwks_url).read_text(encoding="utf-8"))
            self._key_for = lambda token: keys[jwt.get_unverified_header(token)["kid"]]

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return who the token belongs to, or None if it must be refused."""
        try:
            # Fetching the provider's key set can block, so it runs off the event loop.
            key = await anyio.to_thread.run_sync(self._key_for, token)
            # The algorithm is pinned: never trust the token's own "alg" header.
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=self.settings.issuer, leeway=30,
                                options={"require": ["exp", "iat", "iss", self.settings.audience_claim,
                                                     self.settings.user_claim], "verify_aud": False})
        except (jwt.PyJWTError, KeyError):  # KeyError: unknown key id
            return None
        # The audience is checked here because some providers put it in another field.
        audience = claims[self.settings.audience_claim]
        if self.settings.audience not in (audience if isinstance(audience, list) else [audience]):
            return None
        user = claims[self.settings.user_claim]
        return AccessToken(token=token, client_id=claims.get("azp", user), scopes=[],
                           expires_at=claims["exp"], subject=user, claims=claims)
