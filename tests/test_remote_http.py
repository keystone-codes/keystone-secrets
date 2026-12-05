import json
import logging
import secrets
from dataclasses import replace

import httpx
import pytest
from tests.identity_helpers import encode_identity, es256_keypair, identity_claims, verifier

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.backends.remote_http import RemoteHttpStore
from keystone_secrets.protocol import (
    Actor,
    AuditFilter,
    Caller,
    InvalidFields,
    Permission,
    PermissionDenied,
    Scope,
    SecretInUse,
    SecretRef,
    SecretUnreadable,
    StoreUnavailable,
    Subject,
)
from keystone_secrets.server.app import create_app
from keystone_secrets.server.core import ProtocolCore
from keystone_secrets.server.tokens import SqliteTokenRegistry
from keystone_secrets.wire import ERROR_STATUS

_NS = "keystone"


class _CountingTransport(httpx.MockTransport):
    def __init__(self, handler) -> None:
        super().__init__(handler)
        self.calls = 0

    async def handle_async_request(self, request):
        self.calls += 1
        return await super().handle_async_request(request)


async def _strict_stack(tmp_path, *, library_version: str | None = None):
    key = secrets.token_urlsafe(32)
    path = tmp_path / "secrets.sqlite3"
    private_key, kid, issuer, audience = es256_keypair()
    store = await LocalSqliteStore.open(master_key=key, path=path)
    if library_version is not None:
        real_health = store.health

        async def patched_health():
            health = await real_health()
            return replace(health, library_version=library_version)

        store.health = patched_health  # type: ignore[method-assign]
    tokens = SqliteTokenRegistry.open(path)
    id_verifier = verifier(private_key)
    core = ProtocolCore(store, tokens, identity=id_verifier)
    transport = httpx.ASGITransport(app=create_app(core))
    _token, raw = await tokens.issue(
        "strict-svc",
        {
            _NS: [
                Permission.USE.value,
                Permission.WRITE.value,
                Permission.READ_META.value,
                Permission.BIND.value,
                Permission.AUDIT.value,
            ]
        },
        created_by="test",
        require_identity=True,
        identity_audiences=[audience],
    )
    caller = Caller("strict-svc", {_NS: frozenset({Permission.USE})})
    remote = RemoteHttpStore("http://test", raw, transport=transport)
    return {
        "store": store,
        "tokens": tokens,
        "remote": remote,
        "private_key": private_key,
        "issuer": issuer,
        "audience": audience,
        "kid": kid,
        "caller": caller,
        "path": path,
    }


async def test_strict_token_with_identity(tmp_path) -> None:
    ctx = await _strict_stack(tmp_path)
    try:
        ref = SecretRef(_NS, Scope.CLIENT, "id", "sec")
        actor = Actor(service="strict-svc")
        await ctx["remote"].put(ref, {"v": "secret"}, actor=actor)
        identity = encode_identity(
            ctx["private_key"],
            identity_claims(sub="ann@example.com", aud=ctx["audience"]),
            kid=ctx["kid"],
        )
        got = await ctx["remote"].use(
            ref,
            purpose="sync",
            caller=ctx["caller"],
            on_behalf_of="ann@example.com",
            identity=identity,
        )
        assert got["v"] == "secret"
        events = await ctx["remote"].audit(AuditFilter(namespace=_NS, event="use"))
        ok = [event for event in events if event.outcome == "ok"]
        assert ok[-1].person_verified is True
    finally:
        await ctx["remote"].close()
        ctx["tokens"].close()
        await ctx["store"].close()


async def test_strict_token_without_identity_refused(tmp_path) -> None:
    ctx = await _strict_stack(tmp_path)
    try:
        ref = SecretRef(_NS, Scope.CLIENT, "id2", "sec")
        await ctx["remote"].put(
            ref,
            {"v": "secret"},
            actor=Actor(service="strict-svc"),
        )
        with pytest.raises(PermissionDenied) as exc:
            await ctx["remote"].use(
                ref,
                purpose="sync",
                caller=ctx["caller"],
                on_behalf_of="ann@example.com",
            )
        assert exc.value.code == "identity_unverified"
    finally:
        await ctx["remote"].close()
        ctx["tokens"].close()
        await ctx["store"].close()


async def test_resolve_then_use_with_one_identity(tmp_path) -> None:
    ctx = await _strict_stack(tmp_path)
    try:
        ref = SecretRef(_NS, Scope.CLIENT, "rs", "sec")
        await ctx["remote"].put(ref, {"v": "x"}, actor=Actor(service="strict-svc"))
        await ctx["remote"].bind(
            _NS,
            Subject.parse("user:ann@example.com"),
            ref,
            actor=Actor(service="strict-svc"),
        )
        identity = encode_identity(
            ctx["private_key"],
            identity_claims(sub="ann@example.com", aud=ctx["audience"], jti="shared"),
            kid=ctx["kid"],
        )
        resolved = await ctx["remote"].resolve(
            _NS, sub="ann@example.com", roles=[], identity=identity
        )
        assert resolved == ref
        got = await ctx["remote"].use(
            ref,
            purpose="sync",
            caller=ctx["caller"],
            on_behalf_of="ann@example.com",
            identity=identity,
        )
        assert got["v"] == "x"
    finally:
        await ctx["remote"].close()
        ctx["tokens"].close()
        await ctx["store"].close()


async def test_verified_flag_not_sent(tmp_path) -> None:
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/use/keystone"):
            seen.append(json.loads(request.content.decode()))
            return httpx.Response(403, json={"code": "permission", "detail": "denied"})
        return httpx.Response(404, json={"code": "not_found", "detail": "missing"})

    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    remote = RemoteHttpStore("http://test", token, transport=httpx.MockTransport(handler))
    ref = SecretRef(_NS, Scope.CLIENT, "vf", "s")
    with pytest.raises(PermissionDenied):
        await remote.use(
            ref,
            purpose="sync",
            caller=Caller("x", {_NS: frozenset({Permission.USE})}),
            on_behalf_of="ann",
            on_behalf_verified=True,
        )
    await remote.close()
    assert seen and "on_behalf_verified" not in seen[0]


@pytest.mark.parametrize("code", list(ERROR_STATUS))
async def test_error_mapping(code: str) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(ERROR_STATUS[code], json={"code": code, "detail": f"msg-{code}"})

    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    remote = RemoteHttpStore("http://test", token, transport=httpx.MockTransport(handler))
    ref = SecretRef(_NS, Scope.CLIENT, "e", "s")

    async def call():
        await remote.meta(ref)

    if code == "invalid":
        with pytest.raises(InvalidFields):
            await call()
    elif code in ("no_token", "permission", "identity_unverified", "identity_mismatch"):
        with pytest.raises(PermissionDenied) as exc:
            await call()
        assert exc.value.code == code
    elif code == "not_found":
        assert await remote.meta(ref) is None
    elif code == "in_use":
        with pytest.raises(SecretInUse):
            await remote.delete(ref, actor=Actor(service="x"))
    elif code == "unreadable":
        with pytest.raises(SecretUnreadable):
            await call()
    else:
        with pytest.raises(StoreUnavailable):
            await call()
    await remote.close()


async def test_retry_rules() -> None:
    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    ref = SecretRef(_NS, Scope.CLIENT, "r", "s")
    meta_body = {
        "ref": {
            "namespace": _NS,
            "scope": "client",
            "scope_id": "r",
            "name": "s",
        },
        "version": 1,
        "state": "ready",
        "public": {},
        "created_at": "2024-01-01T00:00:00+00:00",
        "updated_at": "2024-01-01T00:00:00+00:00",
        "updated_by": "x",
    }

    def mk(errors: list[Exception], *, ok_json: dict) -> _CountingTransport:
        state = {"i": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            if state["i"] < len(errors):
                exc = errors[state["i"]]
                state["i"] += 1
                raise exc
            return httpx.Response(200, json=ok_json)

        return _CountingTransport(handler)

    get_transport = mk([httpx.ConnectError("")], ok_json=meta_body)
    get_remote = RemoteHttpStore("http://test", token, transport=get_transport)
    await get_remote.meta(ref)
    assert get_transport.calls == 2
    await get_remote.close()

    resolve_transport = mk([httpx.ConnectError("")], ok_json={"ref": None})
    resolve_remote = RemoteHttpStore("http://test", token, transport=resolve_transport)
    await resolve_remote.resolve(_NS, sub="ann", roles=[])
    assert resolve_transport.calls == 2
    await resolve_remote.close()

    put_transport = mk([httpx.ConnectError("")], ok_json=meta_body)
    put_remote = RemoteHttpStore("http://test", token, transport=put_transport)
    with pytest.raises(StoreUnavailable):
        await put_remote.put(ref, {"v": "1"}, actor=Actor(service="x"))
    assert put_transport.calls == 1
    await put_remote.close()

    use_ok = {
        "ref": meta_body["ref"],
        "version": 1,
        "fields": {"v": "1"},
    }
    use_transport = mk([httpx.ConnectError("")], ok_json=use_ok)
    use_remote = RemoteHttpStore("http://test", token, transport=use_transport)
    await use_remote.use(
        ref,
        purpose="sync",
        caller=Caller("x", {_NS: frozenset({Permission.USE})}),
        on_behalf_of=None,
    )
    assert use_transport.calls == 2
    await use_remote.close()

    use_timeout_transport = mk([httpx.ReadTimeout("")], ok_json=use_ok)
    use_timeout = RemoteHttpStore("http://test", token, transport=use_timeout_transport)
    with pytest.raises(StoreUnavailable):
        await use_timeout.use(
            ref,
            purpose="sync",
            caller=Caller("x", {_NS: frozenset({Permission.USE})}),
            on_behalf_of=None,
        )
    assert use_timeout_transport.calls == 1
    await use_timeout.close()


async def test_timeout_is_short() -> None:
    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    remote = RemoteHttpStore("http://test", token)
    assert remote._timeout == 5.0
    await remote.close()


async def test_meta_missing_returns_none() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"code": "not_found", "detail": "missing"})

    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    remote = RemoteHttpStore("http://test", token, transport=httpx.MockTransport(handler))
    ref = SecretRef(_NS, Scope.CLIENT, "m", "s")
    assert await remote.meta(ref) is None
    await remote.close()


async def test_resolve_null_returns_none() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ref": None})

    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    remote = RemoteHttpStore("http://test", token, transport=httpx.MockTransport(handler))
    assert await remote.resolve(_NS, sub="ann", roles=[]) is None
    await remote.close()


async def test_local_validation_before_network() -> None:
    transport = _CountingTransport(lambda _r: httpx.Response(500))
    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    remote = RemoteHttpStore("http://test", token, transport=transport)
    ref = SecretRef(_NS, Scope.CLIENT, "lv", "s")
    actor = Actor(service="x")
    with pytest.raises(InvalidFields):
        await remote.put(ref, {"bad field": "x"}, actor=actor)
    with pytest.raises(ValueError):
        await remote.use(
            ref,
            purpose="",
            caller=Caller("x", {_NS: frozenset({Permission.USE})}),
            on_behalf_of=None,
        )
    with pytest.raises(ValueError):
        await remote.bind(_NS, Subject.parse("user:ann"), ref, actor=actor, position=1)
    assert transport.calls == 0
    await remote.close()


async def test_token_and_identity_not_logged(caplog) -> None:
    token = "sst_" + "ab" * 6 + "_" + ("Z" * 43)
    identity = "eyJ.fake.identity.payload"

    def handler(request: httpx.Request) -> httpx.Response:
        if token in request.headers.get("Authorization", ""):
            return httpx.Response(403, json={"code": "permission", "detail": "nope"})
        return httpx.Response(401, json={"code": "no_token", "detail": "nope"})

    caplog.set_level(logging.DEBUG)
    remote = RemoteHttpStore("http://test", token, transport=httpx.MockTransport(handler))
    ref = SecretRef(_NS, Scope.CLIENT, "log", "s")
    with pytest.raises(PermissionDenied) as exc:
        await remote.use(
            ref,
            purpose="sync",
            caller=Caller("x", {_NS: frozenset({Permission.USE})}),
            on_behalf_of="ann",
            identity=identity,
        )
    blob = caplog.text + str(exc.value)
    assert token not in blob
    assert identity not in blob
    await remote.close()


async def test_version_mismatch_warns_once(tmp_path, caplog) -> None:
    ctx = await _strict_stack(tmp_path, library_version="0.1.0")
    caplog.set_level(logging.WARNING, logger="keystone_secrets.remote")
    try:
        await ctx["remote"].health()
        await ctx["remote"].health()
    finally:
        await ctx["remote"].close()
        ctx["tokens"].close()
        await ctx["store"].close()
    warnings = [
        record
        for record in caplog.records
        if record.name == "keystone_secrets.remote" and record.levelno == logging.WARNING
    ]
    assert len(warnings) == 1


async def test_bad_token_shape() -> None:
    bad = "sst_short_bad"
    with pytest.raises(ValueError) as exc:
        RemoteHttpStore("http://test", bad)
    assert bad not in str(exc.value)
