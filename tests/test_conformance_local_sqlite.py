import secrets
import sqlite3
from pathlib import Path

import pytest

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.conformance.suite import SecretStoreConformance
from keystone_secrets.protocol import SecretRef


class TestLocalSqlite(SecretStoreConformance):
    @pytest.fixture
    def rekey_supported(self) -> bool:
        return True

    @pytest.fixture
    def purge_supported(self) -> bool:
        return True

    @pytest.fixture
    def backend_ops_supported(self) -> bool:
        return True

    @pytest.fixture
    def master_key(self) -> str:
        return secrets.token_urlsafe(32)

    @pytest.fixture
    def db_path(self, tmp_path: Path) -> Path:
        return tmp_path / "secrets.sqlite3"

    @pytest.fixture
    async def make_store(self, db_path: Path, master_key: str, clock):
        stores: list[LocalSqliteStore] = []

        async def factory(key: str | None = None) -> LocalSqliteStore:
            store = await LocalSqliteStore.open(
                master_key=key or master_key,
                path=db_path,
                clock=clock,
            )
            stores.append(store)
            return store

        yield factory
        while stores:
            await stores.pop().close()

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
