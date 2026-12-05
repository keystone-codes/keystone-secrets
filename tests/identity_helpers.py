"""Shared ES256 identity helpers for server and remote-http tests."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from keystone_secrets.server.identity import IdentityVerifier

_ISSUER = "https://gw.example"
_AUDIENCE = "smoke"
_KID = "test-key"


class StaticJWKClient(jwt.PyJWKClient):
    def __init__(self, document: dict) -> None:
        super().__init__("https://jwks.invalid/keys.json", cache_keys=True, lifespan=300)
        self._document = document

    def fetch_data(self) -> dict:
        return self._document


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwks(private_key, kid: str) -> dict:
    numbers = private_key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "x": b64u(numbers.x.to_bytes(32, "big")),
                "y": b64u(numbers.y.to_bytes(32, "big")),
                "kid": kid,
                "alg": "ES256",
                "use": "sig",
            }
        ]
    }


def verifier(private_key, *, issuer: str = _ISSUER) -> IdentityVerifier:
    client = StaticJWKClient(jwks(private_key, _KID))
    return IdentityVerifier(
        jwks_url="https://jwks.invalid/keys.json",
        issuer=issuer,
        jwks_client=client,
    )


def encode_identity(
    private_key,
    payload: dict,
    *,
    alg: str = "ES256",
    typ: str = "keystone-identity+jwt",
    kid: str = _KID,
) -> str:
    headers = {"typ": typ, "kid": kid}
    if alg == "ES256":
        return jwt.encode(payload, private_key, algorithm="ES256", headers=headers)
    return jwt.encode(payload, "h" * 32, algorithm=alg, headers=headers)


def identity_claims(**overrides) -> dict:
    now = datetime.now(timezone.utc)
    payload = {
        "iss": _ISSUER,
        "sub": "Ann@Example.com",
        "aud": _AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "roles": ["reader", "admin"],
        "jti": "once",
    }
    payload.update(overrides)
    return payload


def es256_keypair():
    return ec.generate_private_key(ec.SECP256R1()), _KID, _ISSUER, _AUDIENCE
