import base64
import json
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from keystone_secrets.server.identity import IdentityRejected, IdentityVerifier

_ISSUER = "https://gw.example"
_AUDIENCE = "smoke"
_KID = "test-key"


class _StaticJWKClient(jwt.PyJWKClient):
    def __init__(self, document: dict) -> None:
        super().__init__("https://jwks.invalid/keys.json", cache_keys=True, lifespan=300)
        self._document = document

    def fetch_data(self) -> dict:
        return self._document


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwks(private_key, kid: str) -> dict:
    numbers = private_key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "x": _b64u(numbers.x.to_bytes(32, "big")),
                "y": _b64u(numbers.y.to_bytes(32, "big")),
                "kid": kid,
                "alg": "ES256",
                "use": "sig",
            }
        ]
    }


def _verifier(private_key, *, issuer: str = _ISSUER) -> IdentityVerifier:
    client = _StaticJWKClient(_jwks(private_key, _KID))
    return IdentityVerifier(
        jwks_url="https://jwks.invalid/keys.json",
        issuer=issuer,
        jwks_client=client,
    )


def _encode(
    private_key,
    payload: dict,
    *,
    alg: str = "ES256",
    typ: str = "keystone-identity+jwt",
    kid: str = _KID,
):
    headers = {"typ": typ, "kid": kid}
    if alg == "ES256":
        return jwt.encode(payload, private_key, algorithm="ES256", headers=headers)
    return jwt.encode(payload, "h" * 32, algorithm=alg, headers=headers)


def _claims(**overrides) -> dict:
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


def _unsigned(payload: dict) -> str:
    header = {"alg": "none", "typ": "keystone-identity+jwt", "kid": _KID}
    return (
        _b64u(json.dumps(header).encode())
        + "."
        + _b64u(json.dumps(payload, default=str).encode())
        + "."
    )


@pytest.fixture
def private_key():
    return ec.generate_private_key(ec.SECP256R1())


async def test_es256_ok(private_key) -> None:
    verifier = _verifier(private_key)
    token = _encode(private_key, _claims())
    first = await verifier.verify(token, audiences=["smoke"])
    second = await verifier.verify(token, audiences=["smoke"])
    assert first == second
    assert first.sub == "ann@example.com"
    assert first.roles == ("reader", "admin")


async def test_hs256_refused(private_key) -> None:
    verifier = _verifier(private_key)
    token = _encode(private_key, _claims(), alg="HS256")
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_alg_none_refused(private_key) -> None:
    verifier = _verifier(private_key)
    token = _unsigned(_claims())
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_wrong_typ_refused(private_key) -> None:
    verifier = _verifier(private_key)
    token = _encode(private_key, _claims(), typ="JWT")
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_foreign_audience_refused(private_key) -> None:
    verifier = _verifier(private_key)
    token = _encode(private_key, _claims(aud="other"))
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_foreign_issuer_refused(private_key) -> None:
    verifier = _verifier(private_key)
    token = _encode(private_key, _claims(iss="https://evil.example"))
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_expired_refused(private_key) -> None:
    verifier = _verifier(private_key)
    now = datetime.now(timezone.utc)
    token = _encode(
        private_key,
        _claims(iat=now - timedelta(minutes=10), exp=now - timedelta(minutes=5)),
    )
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_unknown_kid_refused(private_key) -> None:
    verifier = _verifier(private_key)
    token = _encode(private_key, _claims(), kid="missing")
    with pytest.raises(IdentityRejected):
        await verifier.verify(token, audiences=["smoke"])


async def test_issuer_trailing_slash(private_key) -> None:
    with_slash = _verifier(private_key, issuer="https://gw.example/")
    without_slash = _verifier(private_key, issuer="https://gw.example")
    plain = _encode(private_key, _claims(iss="https://gw.example"))
    slashed = _encode(private_key, _claims(iss="https://gw.example/"))
    for verifier in (with_slash, without_slash):
        for token in (plain, slashed):
            person = await verifier.verify(token, audiences=["smoke"])
            assert person.sub == "ann@example.com"


async def test_rotated_kid_rejected_after_jwks_refresh(private_key, monkeypatch) -> None:
    other = ec.generate_private_key(ec.SECP256R1())
    token = _encode(private_key, _claims())

    class _RecordingJWKClient(jwt.PyJWKClient):
        def __init__(self, uri: str, **kwargs) -> None:
            self.kwargs = kwargs
            super().__init__(uri, **kwargs)
            self.document: dict = {"keys": []}

        def fetch_data(self) -> dict:
            return self.document

    monkeypatch.setattr(
        "keystone_secrets.server.identity.jwt.PyJWKClient",
        _RecordingJWKClient,
    )

    for nxt in (_jwks(other, "other-kid"), _jwks(other, _KID)):
        verifier = IdentityVerifier(
            jwks_url="https://jwks.invalid/keys.json",
            issuer=_ISSUER,
        )
        client = verifier._client
        assert isinstance(client, _RecordingJWKClient)
        assert client.kwargs.get("cache_keys") is False
        assert client.kwargs.get("cache_jwk_set") is True
        assert client.kwargs.get("lifespan") == 300
        client.document = _jwks(private_key, _KID)
        person = await verifier.verify(token, audiences=["smoke"])
        assert person.sub == "ann@example.com"
        client.document = nxt
        cached = client.jwk_set_cache.jwk_set_with_timestamp
        assert cached is not None
        cached.timestamp = time.monotonic() - client.jwk_set_cache.lifespan - 1
        with pytest.raises(IdentityRejected):
            await verifier.verify(token, audiences=["smoke"])
