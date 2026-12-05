import logging
import sqlite3
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from tests.test_server_identity import _jwks, _StaticJWKClient

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.crypto import INFO_AUDIT_SUB, derive, sub_hash
from keystone_secrets.protocol import (
    PROTOCOL_V1_ROUTES,
    Actor,
    AuditFilter,
    Permission,
    Scope,
    SecretRef,
    Subject,
)
from keystone_secrets.server.app import create_app
from keystone_secrets.server.core import ProtocolCore
from keystone_secrets.server.identity import IdentityVerifier
from keystone_secrets.server.tokens import SqliteTokenRegistry

_ISSUER = "https://gw.example"
_NS = "box"
_SECRET = "do-not-leak-value"


def _absent(blob: str, *needles: str) -> None:
    for needle in needles:
        if needle and needle in blob:
            raise AssertionError("secret material appeared in output")


class World:
    def __init__(self, client, store, tokens, key, path, private_key, kid: str) -> None:
        self.client = client
        self.store = store
        self.tokens = tokens
        self.key = key
        self.path = path
        self.private_key = private_key
        self.kid = kid
        self.issuer = _ISSUER
        self.audience = "smoke"

    async def issue(
        self, perms, *, name="smoke", require_identity=True, audiences=None, namespace=_NS
    ):
        grants = {} if not perms else {namespace: list(perms)}
        token, raw = await self.tokens.issue(
            name,
            grants,
            created_by="test",
            require_identity=require_identity,
            identity_audiences=audiences,
        )
        return token, raw

    def sign(
        self,
        *,
        sub="Ann@Example.com",
        roles=("reader",),
        aud=None,
        iss=None,
        exp=None,
        iat=None,
        alg="ES256",
        typ="keystone-identity+jwt",
        kid=None,
    ):
        now = datetime.now(timezone.utc)
        payload = {
            "iss": self.issuer if iss is None else iss,
            "sub": sub,
            "aud": self.audience if aud is None else aud,
            "iat": now if iat is None else iat,
            "exp": now + timedelta(minutes=5) if exp is None else exp,
            "roles": list(roles),
            "jti": "case",
        }
        headers = {"typ": typ, "kid": self.kid if kid is None else kid}
        if alg == "ES256":
            return jwt.encode(payload, self.private_key, algorithm="ES256", headers=headers)
        return jwt.encode(payload, "h" * 32, algorithm="HS256", headers=headers)

    def auth(self, raw: str, identity: str | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {raw}"}
        if identity is not None:
            headers["X-Keystone-Identity"] = identity
        return headers

    def audit_key(self) -> bytes:
        conn = sqlite3.connect(self.path)
        try:
            row = conn.execute("SELECT value FROM secret_meta WHERE key = 'store_salt'").fetchone()
        finally:
            conn.close()
        assert row is not None
        return derive(self.key, bytes.fromhex(row[0]), INFO_AUDIT_SUB)


@pytest.fixture
async def world(tmp_path):
    key = __import__("secrets").token_urlsafe(32)
    path = tmp_path / "secrets.sqlite3"
    private_key = ec.generate_private_key(ec.SECP256R1())
    kid = "test-key"
    store = await LocalSqliteStore.open(master_key=key, path=path)
    tokens = SqliteTokenRegistry.open(path)
    verifier = IdentityVerifier(
        jwks_url="https://jwks.invalid/keys.json",
        issuer=_ISSUER,
        jwks_client=_StaticJWKClient(_jwks(private_key, kid)),
    )
    core = ProtocolCore(store, tokens, identity=verifier)
    transport = httpx.ASGITransport(app=create_app(core))
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://secrets.test") as client:
            yield World(client, store, tokens, key, path, private_key, kid)
    finally:
        tokens.close()
        await store.close()


def _ref(name: str = "main", namespace: str = _NS) -> dict[str, str]:
    return {
        "namespace": namespace,
        "scope": "client",
        "scope_id": "c1",
        "name": name,
    }


def _ref_obj(name: str = "main") -> SecretRef:
    return SecretRef(_NS, Scope.CLIENT, "c1", name)


async def test_no_token_401(world: World) -> None:
    response = await world.client.get(f"/v1/secrets/{_NS}")
    assert response.status_code == 401
    assert response.json()["code"] == "no_token"
    denied = await world.store.audit(AuditFilter(namespace=_NS, event="denied"))
    assert denied == []


async def test_revoked_token_401(world: World) -> None:
    token, raw = await world.issue([Permission.READ_META])
    assert await world.tokens.revoke(token.id, by="test") is True
    response = await world.client.get(f"/v1/secrets/{_NS}", headers=world.auth(raw))
    assert response.status_code == 401
    assert response.json()["code"] == "no_token"
    _absent(response.text, raw)
    denied = await world.store.audit(AuditFilter(namespace=_NS, event="denied"))
    assert denied == []


async def test_permission_denied_403_and_event(world: World) -> None:
    _token, raw = await world.issue([Permission.READ_META])
    response = await world.client.put(
        f"/v1/secrets/{_NS}/client/c1/main",
        headers=world.auth(raw),
        json={"fields": {"value": _SECRET}},
    )
    assert response.status_code == 403
    assert response.json()["code"] == "permission"
    _absent(response.text, raw, _SECRET)
    denied = await world.store.audit(AuditFilter(namespace=_NS, event="denied"))
    assert any(event.code == "permission" and event.service == "smoke" for event in denied)


async def test_ref_namespace_must_match_path(world: World) -> None:
    _token, raw = await world.issue([Permission.USE])
    response = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw),
        json={"ref": _ref(namespace="other"), "purpose": "read"},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "invalid"


async def test_percent_encoded_namespace_and_scope_id(world: World) -> None:
    ref = SecretRef("stdio-box/atlassian", Scope.PROJECT, "A/p1", "demo")
    _token, raw = await world.issue(
        [Permission.WRITE, Permission.READ_META],
        namespace="stdio-box/atlassian",
    )
    path = "/v1/secrets/" + ref.key()
    url = httpx.URL("http://secrets.test/", raw_path=path.encode("ascii"))
    stored = "encoded-value"
    put = await world.client.put(url, headers=world.auth(raw), json={"fields": {"value": stored}})
    assert put.status_code == 200, put.status_code
    body = put.json()
    assert body["ref"]["namespace"] == "stdio-box/atlassian"
    assert body["ref"]["scope_id"] == "A/p1"
    got = await world.client.get(url, headers=world.auth(raw))
    assert got.status_code == 200
    assert got.json()["ref"] == body["ref"]
    _absent(put.text + got.text, raw)


async def test_strict_token_rejects_unverified_person(world: World) -> None:
    await world.store.put(_ref_obj(), {"value": _SECRET}, actor=Actor(service="setup"))
    _token, raw = await world.issue([Permission.USE])
    now = datetime.now(timezone.utc)
    cases = [
        None,
        world.sign(alg="HS256"),
        world.sign(aud="other"),
        world.sign(exp=now - timedelta(minutes=5), iat=now - timedelta(minutes=10)),
        world.sign(iss="https://evil.example"),
    ]
    for identity in cases:
        response = await world.client.post(
            f"/v1/use/{_NS}",
            headers=world.auth(raw, identity),
            json={"ref": _ref(), "purpose": "read", "on_behalf_of": "ann@example.com"},
        )
        assert response.status_code == 403
        assert response.json()["code"] == "identity_unverified"
        _absent(response.text, _SECRET, raw)
        if identity:
            _absent(response.text, identity)
    used = await world.store.audit(AuditFilter(namespace=_NS, event="use"))
    assert used == []
    denied = await world.store.audit(AuditFilter(namespace=_NS, event="denied"))
    assert len(denied) == len(cases)
    assert all(event.code == "identity_unverified" for event in denied)


async def test_strict_token_without_person_ok(world: World) -> None:
    await world.store.put(_ref_obj(), {"value": _SECRET}, actor=Actor(service="setup"))
    _token, raw = await world.issue([Permission.USE])
    response = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw),
        json={"ref": _ref(), "purpose": "read"},
    )
    assert response.status_code == 200
    used = await world.store.audit(AuditFilter(namespace=_NS, event="use"))
    assert len(used) == 1
    assert used[0].person_hash in (None, "")
    assert used[0].person_verified is False


async def test_verified_person_written(world: World) -> None:
    await world.store.put(_ref_obj(), {"value": _SECRET}, actor=Actor(service="setup"))
    _token, raw = await world.issue([Permission.USE])
    identity = world.sign(sub="Ann@Example.com", roles=("reader",))
    response = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw, identity),
        json={"ref": _ref(), "purpose": "read", "on_behalf_of": "ann@example.com"},
    )
    assert response.status_code == 200
    _absent(response.text, raw, identity)
    used = await world.store.audit(AuditFilter(namespace=_NS, event="use"))
    assert len(used) == 1
    assert used[0].person_verified is True
    assert used[0].person_hash == sub_hash(world.audit_key(), "ann@example.com")


async def test_unverified_fallback_token(world: World) -> None:
    await world.store.put(_ref_obj(), {"value": _SECRET}, actor=Actor(service="setup"))
    _token, raw = await world.issue([Permission.USE], require_identity=False)
    identity = world.sign(alg="HS256", sub="other@example.com")
    response = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw, identity),
        json={"ref": _ref(), "purpose": "read", "on_behalf_of": "ann@example.com"},
    )
    assert response.status_code == 200
    _absent(response.text, raw, identity)
    used = await world.store.audit(AuditFilter(namespace=_NS, event="use"))
    assert len(used) == 1
    assert used[0].person_verified is False
    assert used[0].person_hash == sub_hash(world.audit_key(), "ann@example.com")


async def test_use_by_subject_mismatch(world: World) -> None:
    await world.store.put(_ref_obj(), {"value": _SECRET}, actor=Actor(service="setup"))
    _token, raw = await world.issue([Permission.USE])
    identity = world.sign(sub="ann@example.com", roles=("reader",))
    wrong_sub = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw, identity),
        json={"sub": "other@example.com", "roles": ["reader"], "purpose": "read"},
    )
    assert wrong_sub.status_code == 403
    assert wrong_sub.json()["code"] == "identity_mismatch"
    wrong_role = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw, identity),
        json={"sub": "ann@example.com", "roles": ["admin"], "purpose": "read"},
    )
    assert wrong_role.status_code == 403
    assert wrong_role.json()["code"] == "identity_mismatch"
    _absent(wrong_sub.text + wrong_role.text, _SECRET, raw, identity)
    used = await world.store.audit(AuditFilter(namespace=_NS, event="use"))
    assert used == []


async def test_use_by_subject_resolves(world: World) -> None:
    user_ref = SecretRef(_NS, Scope.CLIENT, "c1", "user-secret")
    role_ref = SecretRef(_NS, Scope.CLIENT, "c1", "role-secret")
    actor = Actor(service="setup")
    await world.store.put(user_ref, {"value": "from-user"}, actor=actor)
    await world.store.put(role_ref, {"value": "from-role"}, actor=actor)
    await world.store.bind(_NS, Subject.parse("user:ann@example.com"), user_ref, actor=actor)
    await world.store.bind_roles(_NS, [("role:reader", role_ref)], actor=actor)
    _token, raw = await world.issue([Permission.USE])
    identity = world.sign(sub="ann@example.com", roles=("reader",))
    response = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw, identity),
        json={"sub": "ann@example.com", "roles": ["reader"], "purpose": "read"},
    )
    assert response.status_code == 200
    assert response.json()["fields"]["value"] == "from-user"
    assert response.json()["ref"]["name"] == "user-secret"
    _absent(response.text, raw, identity)


async def test_on_behalf_verified_from_client_rejected(world: World) -> None:
    _token, raw = await world.issue([Permission.USE])
    response = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw),
        json={"ref": _ref(), "purpose": "read", "on_behalf_verified": True},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "invalid"


async def test_body_too_large(tmp_path) -> None:
    key = __import__("secrets").token_urlsafe(32)
    path = tmp_path / "secrets.sqlite3"
    store = await LocalSqliteStore.open(master_key=key, path=path)
    tokens = SqliteTokenRegistry.open(path)
    try:
        core = ProtocolCore(store, tokens, identity=None, max_body=32)
        transport = httpx.ASGITransport(app=create_app(core))
        async with httpx.AsyncClient(transport=transport, base_url="http://secrets.test") as client:
            response = await client.post(f"/v1/use/{_NS}", content=b"y" * 64)
        assert response.status_code == 413
        assert response.json()["code"] == "too_large"
    finally:
        tokens.close()
        await store.close()


async def test_in_use_hides_subjects(world: World) -> None:
    ref = _ref_obj("bound")
    actor = Actor(service="setup")
    await world.store.put(ref, {"value": _SECRET}, actor=actor)
    await world.store.bind(_NS, Subject.parse("user:person@example.com"), ref, actor=actor)
    _token, raw = await world.issue([Permission.WRITE])
    response = await world.client.delete(
        f"/v1/secrets/{_NS}/client/c1/bound",
        headers=world.auth(raw),
    )
    assert response.status_code == 409
    assert response.json()["code"] == "in_use"
    _absent(response.text, "person@example.com", raw)


async def test_health_any_token_and_healthz_without_token(world: World) -> None:
    _token, raw = await world.issue([], name="probe", namespace="other")
    health = await world.client.get("/v1/health", headers=world.auth(raw))
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    bare = await world.client.get("/v1/health")
    assert bare.status_code == 401
    probe = await world.client.get("/healthz")
    assert probe.status_code == 200
    body = probe.json()
    assert body == {"status": "ok"}
    assert "key" not in body
    assert "backend" not in body


async def test_token_never_logged_or_returned(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    await world.store.put(_ref_obj(), {"value": _SECRET}, actor=Actor(service="setup"))
    _token, raw = await world.issue([Permission.USE, Permission.READ_META])
    identity = world.sign()
    ok = await world.client.post(
        f"/v1/use/{_NS}",
        headers=world.auth(raw, identity),
        json={"ref": _ref(), "purpose": "read", "on_behalf_of": "ann@example.com"},
    )
    missing = await world.client.get(
        f"/v1/secrets/{_NS}", headers=world.auth("sst_" + "ab" * 6 + "_not-a-real-secret")
    )
    denied = await world.client.put(
        f"/v1/secrets/{_NS}/client/c1/main",
        headers=world.auth(raw),
        json={"fields": {"value": "x"}},
    )
    blob = caplog.text + ok.text + missing.text + denied.text
    _absent(blob, raw, identity, "sst_" + "ab" * 6 + "_not-a-real-secret")


async def test_routes_cover_protocol_table(world: World) -> None:
    _token, raw = await world.issue(list(Permission))
    headers = world.auth(raw)
    identity = world.sign(sub="ann@example.com", roles=("reader",))
    ref = _ref()
    secret = f"/v1/secrets/{_NS}/client/c1/main"
    put = await world.client.put(secret, headers=headers, json={"fields": {"value": "v"}})
    assert put.status_code == 200
    patched = await world.client.patch(secret, headers=headers, json={"public": {"label": "x"}})
    assert patched.status_code == 200
    got = await world.client.get(secret, headers=headers)
    assert got.status_code == 200
    listed = await world.client.get(f"/v1/secrets/{_NS}", headers=headers)
    assert listed.status_code == 200
    bound = await world.client.put(
        f"/v1/bindings/{_NS}",
        headers=headers,
        json={"subject": "user:ann@example.com", "ref": ref},
    )
    assert bound.status_code == 200
    bindings = await world.client.get(f"/v1/bindings/{_NS}", headers=headers)
    assert bindings.status_code == 200
    roles = await world.client.put(
        f"/v1/bindings/{_NS}/roles",
        headers=headers,
        json={"roles": [{"role": "role:reader", "ref": ref}]},
    )
    assert roles.status_code == 200
    resolved = await world.client.post(
        f"/v1/resolve/{_NS}",
        headers=world.auth(raw, identity),
        json={"sub": "ann@example.com", "roles": ["reader"]},
    )
    assert resolved.status_code == 200
    used = await world.client.post(
        f"/v1/use/{_NS}",
        headers=headers,
        json={"ref": ref, "purpose": "read"},
    )
    assert used.status_code == 200
    audit = await world.client.get(f"/v1/audit?ns={_NS}", headers=headers)
    assert audit.status_code == 200
    health = await world.client.get("/v1/health", headers=headers)
    assert health.status_code == 200
    unbound_user = await world.client.delete(
        f"/v1/bindings/{_NS}",
        headers=headers,
        params={"subject": "user:ann@example.com"},
    )
    assert unbound_user.status_code == 204
    unbound_role = await world.client.delete(
        f"/v1/bindings/{_NS}",
        headers=headers,
        params={"subject": "role:reader"},
    )
    assert unbound_role.status_code == 204
    deleted = await world.client.delete(secret, headers=headers)
    assert deleted.status_code == 204
    assert len(PROTOCOL_V1_ROUTES) == 13
    _absent(used.text + resolved.text, raw, identity)
