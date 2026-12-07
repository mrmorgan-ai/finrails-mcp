"""Issues login tokens for local development and tests.

It stands in for a provider such as Entra ID, so the project runs offline.

Writes:
    - keys/dev_signing_key.pem (private) and keys/jwks.json (public).

Run:
    uv run python -m finrails.local.issuer keys
    uv run python -m finrails.local.issuer token --sub ana --role support --services loan

Limits:
    - The private key is not encrypted, and whoever has it can issue any role.
      Never point a production server at these keys.
"""

from __future__ import annotations

import argparse
import json
import secrets
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from finrails.auth import LoginSettings

PRIVATE_KEY = "dev_signing_key.pem"
PUBLIC_KEYS = "jwks.json"


def create_keys(directory: Path) -> None:
    """Write a new RSA signing key and the public key set the server reads."""
    directory.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    public |= {"kid": secrets.token_hex(8), "alg": "RS256", "use": "sig"}
    (directory / PRIVATE_KEY).write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (directory / PUBLIC_KEYS).write_text(json.dumps({"keys": [public]}, indent=2), encoding="utf-8")


def issue_token(directory: Path, settings: LoginSettings, sub: str, role: str, services: list[str] | str,
                minutes: int = 15) -> str:
    kid = json.loads((directory / PUBLIC_KEYS).read_text(encoding="utf-8"))["keys"][0]["kid"]
    now = int(time.time())
    claims = {"iss": settings.issuer, settings.audience_claim: settings.audience, settings.user_claim: sub,
              settings.role_claim: role, settings.services_claim: services, "iat": now,
              "exp": now + minutes * 60}
    return jwt.encode(claims, (directory / PRIVATE_KEY).read_bytes(), algorithm="RS256",
                      headers={"kid": kid})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keys-dir", type=Path, default=Path("keys"))
    parser.add_argument("--settings", type=Path, default=Path("config/auth.yaml"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keys", help="create a new signing key")
    token = commands.add_parser("token", help="print a signed token")
    token.add_argument("--sub", required=True)
    token.add_argument("--role", required=True)
    token.add_argument("--services", default="", help="comma-separated, e.g. loan,support")
    token.add_argument("--minutes", type=int, default=15)
    args = parser.parse_args()

    if args.command == "keys":
        if (args.keys_dir / PRIVATE_KEY).exists():
            raise SystemExit(f"{args.keys_dir / PRIVATE_KEY} exists; delete it to rotate the key")
        create_keys(args.keys_dir)
        print(f"wrote {args.keys_dir / PRIVATE_KEY} and {args.keys_dir / PUBLIC_KEYS}")
    else:
        services = [s for s in args.services.split(",") if s]
        print(issue_token(args.keys_dir, LoginSettings.load(args.settings), args.sub, args.role, services,
                          args.minutes))


if __name__ == "__main__":
    main()
