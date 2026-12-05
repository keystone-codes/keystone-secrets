"""Vault keeper unit and integration tests."""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import httpx
import pytest

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.backends.vault import VaultConfig, VaultKeeper, vault_path
from keystone_secrets.protocol import (
    Actor,
    AuditFilter,
    Caller,
    Permission,
    PermissionDenied,
    Scope,
    SecretRef,
    SecretUnreadable,
    StoreUnavailable,
)

_SKIP_VAULT = (
    "set SECRETS_TEST_VAULT_ADDR and SECRETS_TEST_VAULT_ROOT_TOKEN (see SEC-4 card commands)"
)
_VAULT_ADDR = os.environ.get("SECRETS_TEST_VAULT_ADDR", "").strip()
_VAULT_ROOT = os.environ.get("SECRETS_TEST_VAULT_ROOT_TOKEN", "").strip()
_ROOT = Path(__file__).resolve().parents[1]


def test_vault_path_is_unambiguous() -> None:
    a = SecretRef("a/project", Scope.CLIENT, "y", "n")
    b = SecretRef("a", Scope.PROJECT, "client/y", "n")
    assert vault_path(a) != vault_path(b)
    keystone_project = SecretRef(
        "keystone", Scope.PROJECT, "A/p1", "integrations.telegram.bot_token"
    )
    assert vault_path(keystone_project) == "keystone/_/project/A/p1/integrations.telegram.bot_token"
    platform_ref = SecretRef("stdio-box/atlassian", Scope.PLATFORM, "", "work-account")
    assert vault_path(platform_ref) == "stdio-box/atlassian/platform/-/work-account"
    weird = SecretRef("keystone", Scope.CLIENT, "a%?#b", "n")
    assert "%25" in vault_path(weird) and "%3F" in vault_path(weird) and "%23" in vault_path(weird)


def test_config_from_env(tmp_path: Path) -> None:
    env = {
        "VAULT_ADDR": "http://127.0.0.1:8200",
        "VAULT_ROLE_ID": "role",
        "VAULT_SECRET_ID_FILE": str(tmp_path / "sid"),
    }
    (tmp_path / "sid").write_text("x\n", encoding="utf-8")
    (tmp_path / "sid").chmod(0o600)
    cfg = VaultConfig.from_env(env)
    assert cfg.mount == "secret"
    bad = dict(env)
    del bad["VAULT_ROLE_ID"]
    with pytest.raises(ValueError, match="VAULT_ROLE_ID"):
        VaultConfig.from_env(bad)
    loose = tmp_path / "loose"
    loose.write_text("x", encoding="utf-8")
    loose.chmod(0o644)
    env["VAULT_SECRET_ID_FILE"] = str(loose)
    with pytest.raises(ValueError, match="mode 600"):
        VaultConfig.from_env(env)


@pytest.mark.asyncio
async def test_secrets_not_logged(caplog: pytest.LogCaptureFixture, tmp_path: Path) -> None:
    secret_id = "super-secret-id-value"
    sid = tmp_path / "sid"
    sid.write_text(secret_id, encoding="utf-8")
    sid.chmod(0o600)
    token_body = {"auth": {"client_token": "tok-abc", "lease_duration": 60}}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json=token_body)
        return httpx.Response(
            200, json={"data": {"data": {"keystone_secrets_version": 1, "fields": {"x": "y"}}}}
        )

    transport = httpx.MockTransport(handler)
    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=transport,
    )
    caplog.set_level(logging.DEBUG, logger="keystone_secrets.vault")
    ref = SecretRef("keystone", Scope.CLIENT, "L", "s")
    await keeper.open(ref, 1, b"", b"")
    assert "tok-abc" not in caplog.text
    assert secret_id not in caplog.text
    assert "y" not in caplog.text
    await keeper.close()


@pytest.mark.asyncio
async def test_open_propagates_store_unavailable(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json={"auth": {"client_token": "t", "lease_duration": 120}})
        raise httpx.ConnectError("down")

    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    ref = SecretRef("keystone", Scope.CLIENT, "SU", "s")
    with pytest.raises(StoreUnavailable):
        await keeper.open(ref, 1, b"", b"")
    await keeper.close()


@pytest.mark.asyncio
async def test_login_transport_error_is_store_unavailable(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("vault down")

    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    ref = SecretRef("keystone", Scope.CLIENT, "LT", "s")
    with pytest.raises(StoreUnavailable, match="vault login failed"):
        await keeper.seal(ref, 1, {"v": "1"})
    await keeper.close()


@pytest.mark.asyncio
async def test_post_retries_once_after_403(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)
    post_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_hits
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json={"auth": {"client_token": "t", "lease_duration": 120}})
        if request.method == "POST" and "/data/" in request.url.path:
            post_hits += 1
            if post_hits == 1:
                return httpx.Response(403)
            return httpx.Response(200, json={})
        return httpx.Response(404)

    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    ref = SecretRef("keystone", Scope.CLIENT, "W403", "s")
    await keeper.seal(ref, 1, {"v": "1"})
    assert post_hits == 2
    await keeper.close()


@pytest.mark.asyncio
async def test_post_second_403_is_permission_denied(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json={"auth": {"client_token": "t", "lease_duration": 120}})
        if request.method == "POST" and "/data/" in request.url.path:
            return httpx.Response(403)
        return httpx.Response(404)

    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    ref = SecretRef("keystone", Scope.CLIENT, "W403B", "s")
    with pytest.raises(PermissionDenied):
        await keeper.seal(ref, 1, {"v": "1"})
    await keeper.close()


@pytest.mark.asyncio
async def test_delete_retries_once_after_403(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)
    delete_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal delete_hits
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json={"auth": {"client_token": "t", "lease_duration": 120}})
        if request.method == "DELETE":
            delete_hits += 1
            if delete_hits == 1:
                return httpx.Response(403)
            return httpx.Response(403)
        return httpx.Response(404)

    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(PermissionDenied):
        await keeper._request_once("DELETE", "/v1/secret/metadata/x", retry_transport=False)
    assert delete_hits == 2
    await keeper.close()


@pytest.mark.asyncio
async def test_sqlite_put_cancel_during_keeper_does_not_deadlock(tmp_path: Path) -> None:
    stall = asyncio.Event()

    class _StallTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/auth/approle/login"):
                return httpx.Response(
                    200, json={"auth": {"client_token": "t", "lease_duration": 120}}
                )
            await stall.wait()
            return httpx.Response(200, json={})

    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)
    cfg = VaultConfig("http://vault", "role", str(sid))
    db = tmp_path / "cancel.sqlite3"
    key = secrets.token_urlsafe(32)
    keeper = VaultKeeper(cfg, transport=_StallTransport())
    store = await LocalSqliteStore.open(master_key=key, path=db, keeper=keeper)
    ref = SecretRef("keystone", Scope.CLIENT, "CN", "s")
    actor = Actor(service="t", via="test")
    task = asyncio.create_task(store.put(ref, {"v": "1"}, actor=actor))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    meta = await asyncio.wait_for(store.meta(ref), timeout=2.0)
    assert meta is None
    stall.set()
    await store.close()


@pytest.mark.asyncio
async def test_sqlite_readers_wait_outside_stalled_put(tmp_path: Path) -> None:
    stall = asyncio.Event()

    class _StallTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/auth/approle/login"):
                return httpx.Response(
                    200, json={"auth": {"client_token": "t", "lease_duration": 120}}
                )
            await stall.wait()
            return httpx.Response(200, json={})

    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)
    cfg = VaultConfig("http://vault", "role", str(sid))
    db = tmp_path / "wait.sqlite3"
    key = secrets.token_urlsafe(32)
    keeper = VaultKeeper(cfg, transport=_StallTransport())
    store = await LocalSqliteStore.open(master_key=key, path=db, keeper=keeper)
    ref = SecretRef("keystone", Scope.CLIENT, "CN", "s")
    actor = Actor(service="t", via="test")
    task = asyncio.create_task(store.put(ref, {"v": "1"}, actor=actor))
    await asyncio.sleep(0.05)
    readers = [asyncio.create_task(store.meta(ref)) for _ in range(40)]
    await asyncio.sleep(0.05)
    assert task.done() is False
    assert all(not reader.done() for reader in readers)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    done, pending = await asyncio.wait(readers, timeout=2.0)
    assert pending == set()
    for reader in done:
        assert reader.result() is None
    stall.set()
    await store.close()


@pytest.mark.asyncio
async def test_write_not_retried_read_retried_once(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)
    counts = {"read": 0, "write": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json={"auth": {"client_token": "t", "lease_duration": 120}})
        if "/data/" in request.url.path and request.method == "POST":
            counts["write"] += 1
            if counts["write"] == 1:
                raise httpx.ConnectError("down")
            return httpx.Response(200, json={})
        if request.method == "GET":
            counts["read"] += 1
            if counts["read"] == 1:
                raise httpx.ConnectError("down")
            return httpx.Response(
                200,
                json={"data": {"data": {"keystone_secrets_version": 1, "fields": {"v": "1"}}}},
            )
        return httpx.Response(404)

    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    ref = SecretRef("keystone", Scope.CLIENT, "R", "s")
    with pytest.raises(StoreUnavailable):
        await keeper.seal(ref, 1, {"v": "1"})
    assert counts["write"] == 1
    got = await keeper.open(ref, 1, b"", b"")
    assert got["v"] == "1"
    assert counts["read"] == 2
    await keeper.close()


@pytest.mark.asyncio
async def test_vault_down_on_put_rolls_back(tmp_path: Path) -> None:
    sid = tmp_path / "sid"
    sid.write_text("sid", encoding="utf-8")
    sid.chmod(0o600)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/approle/login"):
            return httpx.Response(200, json={"auth": {"client_token": "t", "lease_duration": 120}})
        raise httpx.ConnectError("vault down")

    db = tmp_path / "s.sqlite3"
    key = secrets.token_urlsafe(32)
    keeper = VaultKeeper(
        VaultConfig("http://vault", "role", str(sid)),
        transport=httpx.MockTransport(handler),
    )
    store = await LocalSqliteStore.open(master_key=key, path=db, keeper=keeper)
    ref = SecretRef("keystone", Scope.CLIENT, "RB", "s")
    actor = Actor(service="t", via="test")
    try:
        with pytest.raises(StoreUnavailable):
            await store.put(ref, {"v": "1"}, actor=actor)
        conn = sqlite3.connect(db)
        try:
            row = conn.execute("SELECT 1 FROM secret_values WHERE name = ?", ("s",)).fetchone()
            assert row is None
            events = conn.execute("SELECT event FROM secret_audit WHERE event = 'put'").fetchall()
            assert not events
        finally:
            conn.close()
    finally:
        await store.close()


@pytest.fixture
def vault_dev(tmp_path_factory):
    if not _VAULT_ADDR or not _VAULT_ROOT:
        pytest.skip(_SKIP_VAULT)
    mount = "secret"
    client = httpx.Client(base_url=_VAULT_ADDR, timeout=10.0)
    headers = {"X-Vault-Token": _VAULT_ROOT}
    client.post("/v1/sys/auth/approle", json={"type": "approle"}, headers=headers)
    policy = (
        f'path "{mount}/data/*" {{ capabilities = ["create", "read", "update"] }}\n'
        f'path "{mount}/metadata/*" {{ capabilities = ["read", "delete", "list"] }}\n'
    )
    client.post("/v1/sys/policies/acl/ks-test", json={"policy": policy}, headers=headers)
    client.post(
        "/v1/auth/approle/role/ks-test",
        json={"token_policies": "ks-test", "token_ttl": "30s"},
        headers=headers,
    )
    role_id = client.get("/v1/auth/approle/role/ks-test/role-id", headers=headers).json()["data"][
        "role_id"
    ]
    secret_id = client.post("/v1/auth/approle/role/ks-test/secret-id", headers=headers).json()[
        "data"
    ]["secret_id"]
    sid_dir = tmp_path_factory.mktemp("vault-test")
    sid_file = sid_dir / "sid"
    sid_file.write_text(secret_id, encoding="utf-8")
    sid_file.chmod(0o600)
    cfg = VaultConfig(_VAULT_ADDR, role_id, str(sid_file), mount=mount)
    yield client, cfg, headers
    client.close()


async def _open_store(path: Path, cfg: VaultConfig, key: str) -> LocalSqliteStore:
    return await LocalSqliteStore.open(
        master_key=key,
        path=path,
        keeper=VaultKeeper(cfg),
    )


@pytest.mark.asyncio
async def test_value_lives_in_vault(vault_dev, tmp_path: Path) -> None:
    client, cfg, headers = vault_dev
    db = tmp_path / "v.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    ref = SecretRef("keystone", Scope.CLIENT, "VL", "token")
    fields = {"api_token": "round-trip"}
    try:
        await store.put(ref, fields, actor=Actor(service="t", via="test"))
        conn = sqlite3.connect(db)
        try:
            row = conn.execute(
                "SELECT nonce, ciphertext, key_id FROM secret_values WHERE name = ?",
                ("token",),
            ).fetchone()
            assert row[0] == b""
            assert row[1] == b""
            assert row[2] == "vault"
        finally:
            conn.close()
        path = vault_path(ref)
        resp = client.get(f"/v1/{cfg.mount}/data/{path}", headers=headers)
        payload = resp.json()["data"]["data"]
        assert payload["keystone_secrets_version"] == 1
        assert payload["fields"] == fields
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_version_mismatch_reads_history(vault_dev, tmp_path: Path) -> None:
    client, cfg, headers = vault_dev
    db = tmp_path / "vm.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    ref = SecretRef("keystone", Scope.CLIENT, "VM", "s")
    caller = Caller("c", {"keystone": frozenset({Permission.USE})})
    try:
        await store.put(ref, {"v": "one"}, actor=Actor(service="t", via="test"))
        path = vault_path(ref)
        client.post(
            f"/v1/{cfg.mount}/data/{path}",
            headers=headers,
            json={"data": {"keystone_secrets_version": 2, "fields": {"v": "orphan"}}},
        )
        got = await store.use(ref, purpose="job", caller=caller, on_behalf_of=None)
        assert got["v"] == "one"
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_missing_in_vault_is_unreadable(vault_dev, tmp_path: Path) -> None:
    client, cfg, headers = vault_dev
    db = tmp_path / "mi.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    ref = SecretRef("keystone", Scope.CLIENT, "MI", "s")
    caller = Caller("c", {"keystone": frozenset({Permission.USE})})
    try:
        await store.put(ref, {"v": "1"}, actor=Actor(service="t", via="test"))
        client.delete(f"/v1/{cfg.mount}/metadata/{vault_path(ref)}", headers=headers)
        meta = await store.meta(ref)
        assert meta is not None
        assert meta.state == "ready"
        with pytest.raises(SecretUnreadable):
            await store.use(ref, purpose="job", caller=caller, on_behalf_of=None)
        events = await store.audit(AuditFilter(event="use"))
        assert any(e.outcome == "error" and e.code == "needs_reentry" for e in events)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_delete_forgets_value(vault_dev, tmp_path: Path) -> None:
    client, cfg, headers = vault_dev
    db = tmp_path / "del.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    ref = SecretRef("keystone", Scope.CLIENT, "DEL", "s")
    try:
        await store.put(ref, {"v": "1"}, actor=Actor(service="t", via="test"))
        await store.delete(ref, actor=Actor(service="t", via="test"))
        resp = client.get(f"/v1/{cfg.mount}/metadata/{vault_path(ref)}", headers=headers)
        assert resp.status_code == 404
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_token_relogin_after_expiry(tmp_path_factory, tmp_path: Path) -> None:
    if not _VAULT_ADDR or not _VAULT_ROOT:
        pytest.skip(_SKIP_VAULT)
    mount = "secret"
    client = httpx.Client(base_url=_VAULT_ADDR, timeout=10.0)
    headers = {"X-Vault-Token": _VAULT_ROOT}
    policy = (
        f'path "{mount}/data/*" {{ capabilities = ["create", "read", "update"] }}\n'
        f'path "{mount}/metadata/*" {{ capabilities = ["read", "delete", "list"] }}\n'
    )
    client.post("/v1/sys/policies/acl/ks-ttl", json={"policy": policy}, headers=headers)
    client.post(
        "/v1/auth/approle/role/ks-ttl",
        json={"token_policies": "ks-ttl", "token_ttl": "3s", "token_max_ttl": "3s"},
        headers=headers,
    )
    role_id = client.get("/v1/auth/approle/role/ks-ttl/role-id", headers=headers).json()["data"][
        "role_id"
    ]
    secret_id = client.post("/v1/auth/approle/role/ks-ttl/secret-id", headers=headers).json()[
        "data"
    ]["secret_id"]
    sid_file = tmp_path / "sid"
    sid_file.write_text(secret_id, encoding="utf-8")
    sid_file.chmod(0o600)
    cfg = VaultConfig(_VAULT_ADDR, role_id, str(sid_file), mount=mount)
    db = tmp_path / "ttl.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    ref = SecretRef("keystone", Scope.CLIENT, "TTL", "s")
    caller = Caller("c", {"keystone": frozenset({Permission.USE})})
    try:
        await store.put(ref, {"v": "1"}, actor=Actor(service="t", via="test"))
        await store.use(ref, purpose="a", caller=caller, on_behalf_of=None)
        await asyncio.sleep(4)
        await store.use(ref, purpose="b", caller=caller, on_behalf_of=None)
    finally:
        await store.close()
        client.close()


@pytest.mark.asyncio
async def test_relogin_on_403(vault_dev, tmp_path: Path) -> None:
    client, cfg, headers = vault_dev
    db = tmp_path / "403.sqlite3"
    key = secrets.token_urlsafe(32)
    keeper = VaultKeeper(cfg)
    store = await LocalSqliteStore.open(master_key=key, path=db, keeper=keeper)
    ref = SecretRef("keystone", Scope.CLIENT, "R403", "s")
    caller = Caller("c", {"keystone": frozenset({Permission.USE})})
    try:
        await store.put(ref, {"v": "1"}, actor=Actor(service="t", via="test"))
        login = client.post(
            "/v1/auth/approle/login",
            json={
                "role_id": cfg.role_id,
                "secret_id": Path(cfg.secret_id_file).read_text().strip(),
            },
        ).json()["auth"]
        accessor = login["accessor"]
        client.post("/v1/auth/token/revoke-accessor", json={"accessor": accessor}, headers=headers)
        got = await store.use(ref, purpose="job", caller=caller, on_behalf_of=None)
        assert got["v"] == "1"
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_health_ok_and_unavailable(vault_dev, tmp_path: Path) -> None:
    _client, cfg, _headers = vault_dev
    db = tmp_path / "h.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    try:
        health = await store.health()
        assert health.status == "ok"
        bad_sid = tmp_path / "bad"
        bad_sid.write_text("wrong", encoding="utf-8")
        bad_sid.chmod(0o600)
        bad_cfg = VaultConfig(cfg.addr, cfg.role_id, str(bad_sid), mount=cfg.mount)
        bad_store = await _open_store(tmp_path / "b.sqlite3", bad_cfg, key)
        try:
            bad_health = await bad_store.health()
            assert bad_health.status == "unavailable"
        finally:
            await bad_store.close()
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_local_rows_need_reentry(vault_dev, tmp_path: Path) -> None:
    _client, cfg, _headers = vault_dev
    db_local = tmp_path / "local.sqlite3"
    db_vault = tmp_path / "vault.sqlite3"
    key = secrets.token_urlsafe(32)
    local = await LocalSqliteStore.open(master_key=key, path=db_local)
    ref = SecretRef("keystone", Scope.CLIENT, "LR", "s")
    try:
        await local.put(ref, {"v": "1"}, actor=Actor(service="t", via="test"))
        conn = sqlite3.connect(db_local)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT namespace, scope, scope_id, name, version, nonce, ciphertext, key_id, "
            "public, created_at, updated_at, updated_by FROM secret_values WHERE name = ?",
            ("s",),
        ).fetchone()
        conn.close()
        vault = await _open_store(db_vault, cfg, key)
        conn = sqlite3.connect(db_vault)
        conn.execute(
            "INSERT INTO secret_values (namespace, scope, scope_id, name, version, nonce, "
            "ciphertext, key_id, public, created_at, updated_at, updated_by) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                row["namespace"],
                row["scope"],
                row["scope_id"],
                row["name"],
                row["version"],
                row["nonce"],
                row["ciphertext"],
                row["key_id"],
                row["public"],
                row["created_at"],
                row["updated_at"],
                row["updated_by"],
            ),
        )
        conn.commit()
        conn.close()
        meta = await vault.meta(ref)
        assert meta is not None
        assert meta.state == "needs_reentry"
        await vault.close()
    finally:
        await local.close()


@pytest.mark.asyncio
async def test_rekey_noop(vault_dev, tmp_path: Path) -> None:
    _client, cfg, _headers = vault_dev
    db = tmp_path / "rk.sqlite3"
    key = secrets.token_urlsafe(32)
    store = await _open_store(db, cfg, key)
    ref = SecretRef("keystone", Scope.CLIENT, "RK", "s")
    caller = Caller("c", {"keystone": frozenset({Permission.USE})})
    try:
        await store.put(ref, {"v": "1"}, actor=Actor(service="t", via="test"))
        report = await store.rekey(key)
        assert report.resealed == 0
        assert report.unreadable == 0
        got = await store.use(ref, purpose="x", caller=caller, on_behalf_of=None)
        assert got["v"] == "1"
    finally:
        await store.close()


def test_cli_rekey_vault_prints_nothing_to_do(tmp_path: Path, vault_dev) -> None:
    _client, cfg, _headers = vault_dev
    db = tmp_path / "cli.sqlite3"
    key = secrets.token_urlsafe(32)
    key_path = tmp_path / "key"
    old_path = tmp_path / "old"
    key_path.write_text(key, encoding="utf-8")
    key_path.chmod(0o600)
    old_path.write_text(key, encoding="utf-8")
    old_path.chmod(0o600)
    env = os.environ.copy()
    env.update(
        {
            "VAULT_ADDR": cfg.addr,
            "VAULT_ROLE_ID": cfg.role_id,
            "VAULT_SECRET_ID_FILE": cfg.secret_id_file,
            "KEYSTONE_SECRETS_KEY": key,
        }
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "keystone_secrets.cli",
            "--backend",
            "vault",
            "--db",
            str(db),
            "schema",
            "install",
        ],
        cwd=str(_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "keystone_secrets.cli",
            "--backend",
            "vault",
            "--db",
            str(db),
            "--key-file",
            str(key_path),
            "rekey",
            "--old-key-file",
            str(old_path),
        ],
        cwd=str(_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "nothing to do" in proc.stderr


def test_serve_vault_sqlite_starts(tmp_path: Path, vault_dev) -> None:
    _client, cfg, _headers = vault_dev
    db = tmp_path / "serve.sqlite3"
    key_path = tmp_path / "key"
    key = secrets.token_urlsafe(32)
    key_path.write_text(key, encoding="utf-8")
    key_path.chmod(0o600)
    env = os.environ.copy()
    for name in (
        "SECRETS_KEY_FILE",
        "SECRETS_DATABASE_URL",
        "SECRETS_BACKEND",
        "SECRETS_SQLITE_PATH",
        "VAULT_ADDR",
        "VAULT_ROLE_ID",
        "VAULT_SECRET_ID_FILE",
    ):
        env.pop(name, None)
    env["PYTHONPATH"] = str(_ROOT / "src")
    env.update(
        {
            "VAULT_ADDR": cfg.addr,
            "VAULT_ROLE_ID": cfg.role_id,
            "VAULT_SECRET_ID_FILE": cfg.secret_id_file,
            "SECRETS_KEY_FILE": str(key_path),
        }
    )
    install = subprocess.run(
        [
            sys.executable,
            "-m",
            "keystone_secrets.cli",
            "--backend",
            "vault",
            "--db",
            str(db),
            "schema",
            "install",
        ],
        cwd=str(_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert install.returncode == 0, install.stderr
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "keystone_secrets.cli",
            "--backend",
            "vault",
            "--db",
            str(db),
            "serve",
            "--listen",
            f"127.0.0.1:{port}",
        ],
        cwd=str(_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as resp:
                    if resp.status == 200 and b'"ok"' in resp.read():
                        return
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(0.2)
        stderr = proc.stderr.read() if proc.stderr else ""
        stdout = proc.stdout.read() if proc.stdout else ""
        raise AssertionError(f"serve exited={proc.poll()}\nstdout={stdout}\nstderr={stderr}")
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
