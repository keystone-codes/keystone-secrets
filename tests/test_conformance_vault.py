"""Conformance suite against Vault KV v2 (dev container)."""

from __future__ import annotations

import os
import secrets
import sqlite3
from pathlib import Path

import httpx
import pytest

from keystone_secrets.backends.local_postgres import DROP_V1, install_schema
from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.backends.vault import VaultConfig, VaultKeeper
from keystone_secrets.conformance.suite import SecretStoreConformance
from keystone_secrets.protocol import Scope, SecretRef

_SKIP_VAULT = (
    "set SECRETS_TEST_VAULT_ADDR and SECRETS_TEST_VAULT_ROOT_TOKEN (see SEC-4 card commands)"
)
_VAULT_ADDR = os.environ.get("SECRETS_TEST_VAULT_ADDR", "").strip()
_VAULT_ROOT = os.environ.get("SECRETS_TEST_VAULT_ROOT_TOKEN", "").strip()
_PG_URL = os.environ.get("SECRETS_TEST_DATABASE_URL", "").strip()


def _enable_mount(client: httpx.Client, mount: str, headers: dict[str, str]) -> None:
    client.post(
        f"/v1/sys/mounts/{mount}",
        json={"type": "kv", "options": {"version": "2"}},
        headers=headers,
    )


@pytest.fixture(scope="session")
def vault_session_sqlite(tmp_path_factory):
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
    client.post(
        "/v1/sys/policies/acl/keystone-secrets",
        json={"policy": policy},
        headers=headers,
    )
    client.post(
        "/v1/auth/approle/role/keystone-secrets",
        json={
            "token_policies": "keystone-secrets",
            "token_ttl": "30s",
            "token_max_ttl": "30s",
        },
        headers=headers,
    )
    role = client.get("/v1/auth/approle/role/keystone-secrets/role-id", headers=headers)
    role_id = role.json()["data"]["role_id"]
    secret = client.post(
        "/v1/auth/approle/role/keystone-secrets/secret-id",
        headers=headers,
    )
    secret_id = secret.json()["data"]["secret_id"]
    sid_dir = tmp_path_factory.mktemp("vault")
    sid_file = sid_dir / "secret_id"
    sid_file.write_text(secret_id, encoding="utf-8")
    sid_file.chmod(0o600)
    config = VaultConfig(
        addr=_VAULT_ADDR,
        role_id=role_id,
        secret_id_file=str(sid_file),
        mount=mount,
    )
    yield config
    client.close()


@pytest.fixture(scope="session")
def vault_session_postgres(tmp_path_factory):
    if not _VAULT_ADDR or not _VAULT_ROOT:
        pytest.skip(_SKIP_VAULT)
    mount = "secret-pg-conf"
    client = httpx.Client(base_url=_VAULT_ADDR, timeout=10.0)
    headers = {"X-Vault-Token": _VAULT_ROOT}
    _enable_mount(client, mount, headers)
    policy = (
        f'path "{mount}/data/*" {{ capabilities = ["create", "read", "update"] }}\n'
        f'path "{mount}/metadata/*" {{ capabilities = ["read", "delete", "list"] }}\n'
    )
    client.post(
        "/v1/sys/policies/acl/keystone-secrets-pg",
        json={"policy": policy},
        headers=headers,
    )
    client.post(
        "/v1/auth/approle/role/keystone-secrets-pg",
        json={
            "token_policies": "keystone-secrets-pg",
            "token_ttl": "30s",
            "token_max_ttl": "30s",
        },
        headers=headers,
    )
    role = client.get("/v1/auth/approle/role/keystone-secrets-pg/role-id", headers=headers)
    role_id = role.json()["data"]["role_id"]
    secret = client.post(
        "/v1/auth/approle/role/keystone-secrets-pg/secret-id",
        headers=headers,
    )
    secret_id = secret.json()["data"]["secret_id"]
    sid_dir = tmp_path_factory.mktemp("vault-pg")
    sid_file = sid_dir / "secret_id"
    sid_file.write_text(secret_id, encoding="utf-8")
    sid_file.chmod(0o600)
    config = VaultConfig(
        addr=_VAULT_ADDR,
        role_id=role_id,
        secret_id_file=str(sid_file),
        mount=mount,
    )
    yield config
    client.close()


class _VaultConformance(SecretStoreConformance):
    async def test_update_public_on_needs_reentry_row(
        self, store, actor, make_store
    ) -> None:
        ref = SecretRef("keystone", Scope.CLIENT, "RE", "s")
        await store.put(ref, {"v": "1"}, actor=actor, public={"a": 1})
        other = await make_store(secrets.token_urlsafe(32))
        meta = await other.update_public(ref, {"b": 2}, actor=actor)
        assert meta.version == 1
        assert meta.state == "ready"
        assert meta.public == {"b": 2}

    @pytest.fixture
    def rekey_supported(self) -> bool:
        return False

    @pytest.fixture
    def rekey_is_noop(self) -> bool:
        return True

    @pytest.fixture
    def master_key_seals_values(self) -> bool:
        return False

    @pytest.fixture
    def purge_supported(self) -> bool:
        return True

    @pytest.fixture
    async def copy_ciphertext(self, db_path: Path):
        async def _copy(src: SecretRef, dst: SecretRef) -> None:
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute(
                    "SELECT version, nonce, ciphertext, key_id, public, updated_by, "
                    "created_at, updated_at FROM secret_values "
                    "WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?",
                    (src.namespace, src.scope.value, src.scope_id, src.name),
                ).fetchone()
                assert row is not None
                conn.execute(
                    """
                    INSERT INTO secret_values (
                        namespace, scope, scope_id, name, version, nonce, ciphertext,
                        key_id, public, created_at, updated_at, updated_by
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        dst.namespace,
                        dst.scope.value,
                        dst.scope_id,
                        dst.name,
                        row["version"],
                        b"",
                        b"",
                        "vault",
                        row["public"],
                        row["created_at"],
                        row["updated_at"],
                        row["updated_by"],
                    ),
                )
                conn.commit()
            finally:
                conn.close()

        return _copy


class TestVaultOnSqlite(_VaultConformance):
    namespace = "conformance-vault-sqlite"

    @pytest.fixture
    def master_key(self) -> str:
        return secrets.token_urlsafe(32)

    @pytest.fixture
    def db_path(self, tmp_path: Path) -> Path:
        return tmp_path / "vault.sqlite3"

    @pytest.fixture
    async def make_store(self, db_path: Path, master_key: str, vault_session_sqlite, clock):
        stores: list[LocalSqliteStore] = []

        async def factory(key: str | None = None) -> LocalSqliteStore:
            cfg = VaultConfig(
                addr=vault_session_sqlite.addr,
                role_id=vault_session_sqlite.role_id,
                secret_id_file=vault_session_sqlite.secret_id_file,
                mount=vault_session_sqlite.mount,
            )
            keeper = VaultKeeper(cfg)
            store = await LocalSqliteStore.open(
                master_key=key or master_key,
                path=db_path,
                clock=clock,
                keeper=keeper,
            )
            stores.append(store)
            return store

        yield factory
        while stores:
            await stores.pop().close()

    @pytest.fixture
    async def store(self, make_store):
        return await make_store()

    @pytest.fixture
    async def raw_rows(self, db_path: Path):
        async def _rows() -> list[str]:
            conn = sqlite3.connect(db_path)
            try:
                chunks: list[str] = []
                for table in ("secret_values", "secret_audit"):
                    rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                    for row in rows:
                        chunks.extend(str(value) for value in row if value is not None)
                return chunks
            finally:
                conn.close()

        return _rows


@pytest.mark.skipif(not _PG_URL, reason="SECRETS_TEST_DATABASE_URL is not set")
class TestVaultOnPostgres(_VaultConformance):
    namespace = "conformance-vault-pg"

    @pytest.fixture(autouse=True)
    async def _reset_schema(self):
        import asyncpg

        conn = await asyncpg.connect(_PG_URL)
        try:
            for statement in DROP_V1:
                await conn.execute(statement)
            await install_schema(conn)
        finally:
            await conn.close()

    @pytest.fixture
    def master_key(self) -> str:
        return secrets.token_urlsafe(32)

    @pytest.fixture
    async def make_store(self, master_key: str, vault_session_postgres, clock):
        from keystone_secrets.backends.local_postgres import LocalPostgresStore

        stores: list[LocalSqliteStore] = []

        async def factory(key: str | None = None) -> LocalPostgresStore:
            cfg = VaultConfig(
                addr=vault_session_postgres.addr,
                role_id=vault_session_postgres.role_id,
                secret_id_file=vault_session_postgres.secret_id_file,
                mount=vault_session_postgres.mount,
            )
            keeper = VaultKeeper(cfg)
            store = await LocalPostgresStore.open(
                master_key=key or master_key,
                dsn=_PG_URL,
                clock=clock,
                keeper=keeper,
            )
            stores.append(store)  # type: ignore[arg-type]
            return store

        yield factory
        while stores:
            await stores.pop().close()

    @pytest.fixture
    async def store(self, make_store):
        return await make_store()

    @pytest.fixture
    async def raw_rows(self):
        import asyncpg

        async def _rows() -> list[str]:
            conn = await asyncpg.connect(_PG_URL)
            try:
                chunks: list[str] = []
                for table in ("secret_values", "secret_audit"):
                    rows = await conn.fetch(f"SELECT * FROM {table}")
                    for row in rows:
                        chunks.extend(str(value) for value in row.values() if value is not None)
                return chunks
            finally:
                await conn.close()

        return _rows

    @pytest.fixture
    async def copy_ciphertext(self):
        import asyncpg

        async def _copy(src: SecretRef, dst: SecretRef) -> None:
            conn = await asyncpg.connect(_PG_URL)
            try:
                row = await conn.fetchrow(
                    "SELECT version, public, updated_by, created_at, updated_at "
                    "FROM secret_values WHERE namespace = $1 AND scope = $2 "
                    "AND scope_id = $3 AND name = $4",
                    src.namespace,
                    src.scope.value,
                    src.scope_id,
                    src.name,
                )
                assert row is not None
                await conn.execute(
                    """
                    INSERT INTO secret_values (
                        namespace, scope, scope_id, name, version, nonce, ciphertext,
                        key_id, public, created_at, updated_at, updated_by
                    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                    """,
                    dst.namespace,
                    dst.scope.value,
                    dst.scope_id,
                    dst.name,
                    row["version"],
                    b"",
                    b"",
                    "vault",
                    row["public"],
                    row["created_at"],
                    row["updated_at"],
                    row["updated_by"],
                )
            finally:
                await conn.close()

        return _copy
