import secrets
import sqlite3
from pathlib import Path

import httpx
import pytest

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.backends.remote_http import RemoteHttpStore
from keystone_secrets.conformance.suite import SecretStoreConformance
from keystone_secrets.protocol import Caller, Permission, SecretRef
from keystone_secrets.server.app import create_app
from keystone_secrets.server.core import ProtocolCore
from keystone_secrets.server.tokens import SqliteTokenRegistry


def _service_grants() -> dict[str, list[str]]:
    perms = [
        Permission.WRITE.value,
        Permission.READ_META.value,
        Permission.BIND.value,
        Permission.USE.value,
        Permission.AUDIT.value,
    ]
    return {"keystone": perms, "other": perms}


class TestRemoteHttp(SecretStoreConformance):
    @pytest.fixture
    def rekey_supported(self) -> bool:
        return False

    @pytest.fixture
    def purge_supported(self) -> bool:
        return False

    @pytest.fixture
    def verified_flag_honored(self) -> bool:
        return False

    @pytest.fixture
    def master_key(self) -> str:
        return secrets.token_urlsafe(32)

    @pytest.fixture
    def db_path(self, tmp_path: Path) -> Path:
        return tmp_path / "secrets.sqlite3"

    @pytest.fixture
    def remote_ctx(self) -> dict:
        return {"tokens": None, "transport": None, "registry": None}

    @pytest.fixture
    async def make_store(self, db_path: Path, master_key: str, remote_ctx: dict):
        backends: list[LocalSqliteStore] = []
        remotes: list[RemoteHttpStore] = []

        async def factory(key: str | None = None) -> RemoteHttpStore:
            store = await LocalSqliteStore.open(master_key=key or master_key, path=db_path)
            backends.append(store)
            registry = SqliteTokenRegistry.open(db_path)
            if remote_ctx["registry"] is not None:
                remote_ctx["registry"].close()
            remote_ctx["registry"] = registry
            remote_ctx["tokens"] = registry
            core = ProtocolCore(store, registry, identity=None)
            transport = httpx.ASGITransport(app=create_app(core))
            remote_ctx["transport"] = transport
            _token, raw = await registry.issue(
                "test-svc",
                _service_grants(),
                created_by="test",
                require_identity=False,
            )
            remote = RemoteHttpStore("http://test", raw, transport=transport)
            remotes.append(remote)
            return remote

        yield factory
        while remotes:
            await remotes.pop().close()
        while backends:
            await backends.pop().close()
        if remote_ctx["registry"] is not None:
            remote_ctx["registry"].close()
            remote_ctx["registry"] = None

    @pytest.fixture
    async def store_as(self, remote_ctx: dict):
        remotes: list[RemoteHttpStore] = []

        async def _store_as(caller: Caller) -> RemoteHttpStore:
            registry = remote_ctx["registry"]
            transport = remote_ctx["transport"]
            assert registry is not None and transport is not None
            grants = {
                namespace: [perm.value for perm in perms]
                for namespace, perms in caller.grants.items()
            }
            _token, raw = await registry.issue(
                caller.service,
                grants,
                created_by="test",
                require_identity=False,
            )
            remote = RemoteHttpStore("http://test", raw, transport=transport)
            remotes.append(remote)
            return remote

        yield _store_as
        while remotes:
            await remotes.pop().close()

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
            finally:
                conn.close()

        return _copy
