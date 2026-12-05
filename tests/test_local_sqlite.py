import secrets
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from keystone_secrets.backends.local_sqlite import (
    SCHEMA_V1,
    LocalSqliteStore,
    SchemaNewer,
    _iso,
    migrate,
    schema_version,
    sqlite_connect,
)
from keystone_secrets.protocol import Actor, Scope, SecretRef


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


async def test_file_created_0600(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    store = await LocalSqliteStore.open(master_key=_key(), path=path)
    try:
        assert _mode(path) == 0o600
        ref = SecretRef("keystone", Scope.CLIENT, "M", "s")
        await store.put(ref, {"v": "1"}, actor=Actor(service="test"))
        for suffix in ("-wal", "-shm"):
            side = Path(str(path) + suffix)
            assert side.exists()
            assert _mode(side) == 0o600
    finally:
        await store.close()
    assert _mode(path) == 0o600


async def test_wal_after_migration(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    store = await LocalSqliteStore.open(master_key=_key(), path=path)
    await store.close()
    conn = sqlite3.connect(path)
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        conn.close()
    assert mode == "wal"


def test_newer_schema_refused(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    conn = sqlite_connect(path)
    now = datetime(2024, 1, 1, tzinfo=timezone.utc)
    migrate(conn, path, now)
    conn.execute("UPDATE secret_meta SET value = '99' WHERE key = 'schema_version'")
    conn.close()
    before = path.read_bytes()
    conn = sqlite_connect(path)
    try:
        with pytest.raises(SchemaNewer) as exc:
            migrate(conn, path, now)
        assert exc.value.found == 99
        assert exc.value.supported == 1
    finally:
        conn.close()
    assert path.read_bytes() == before


def test_backup_before_migration(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    conn = sqlite_connect(path)
    try:
        migrate(conn, path, datetime(2024, 1, 1, tzinfo=timezone.utc))
        assert list(tmp_path.glob("secrets.sqlite3.backup-*")) == []

        def through(version: int) -> tuple[tuple[int, tuple[str, ...]], ...]:
            extra = tuple(
                (
                    number,
                    (f"INSERT INTO secret_meta (key, value) VALUES ('probe_{number}', '1')",),
                )
                for number in range(2, version + 1)
            )
            return ((1, SCHEMA_V1),) + extra

        migrate(conn, path, datetime(2024, 1, 2, tzinfo=timezone.utc), migrations=through(2))
        first = list(tmp_path.glob("secrets.sqlite3.backup-*"))
        assert len(first) == 1
        assert _mode(first[0]) == 0o600
        for day, version in zip(range(3, 6), range(3, 6), strict=True):
            migrate(
                conn,
                path,
                datetime(2024, 1, day, tzinfo=timezone.utc),
                migrations=through(version),
            )
        kept = list(tmp_path.glob("secrets.sqlite3.backup-*"))
        assert len(kept) == 3
        assert all(_mode(item) == 0o600 for item in kept)
    finally:
        conn.close()


def test_failed_migration_rolls_back(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    conn = sqlite_connect(path)
    try:
        now = datetime(2024, 1, 1, tzinfo=timezone.utc)
        assert migrate(conn, path, now) == 1
        bad = (
            (1, SCHEMA_V1),
            (
                2,
                (
                    "CREATE TABLE should_not_exist (id INTEGER PRIMARY KEY)",
                    "INSERT INTO no_such_table (id) VALUES (1)",
                ),
            ),
        )
        with pytest.raises(sqlite3.OperationalError):
            migrate(conn, path, now, migrations=bad)
        assert schema_version(conn) == 1
        names = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        assert "should_not_exist" not in names
        assert "secret_values" in names
    finally:
        conn.close()


async def test_two_stores_same_file(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    key = _key()
    first = await LocalSqliteStore.open(master_key=key, path=path)
    second = await LocalSqliteStore.open(master_key=key, path=path)
    try:
        conn = sqlite3.connect(path)
        try:
            salts = conn.execute(
                "SELECT value FROM secret_meta WHERE key = 'store_salt'"
            ).fetchall()
        finally:
            conn.close()
        assert len(salts) == 1
        ref = SecretRef("keystone", Scope.CLIENT, "T", "s")
        await first.put(ref, {"v": "1"}, actor=Actor(service="test"))
        seen = await second.meta(ref)
        assert seen is not None
        assert seen.version == 1
        assert (await second.health()).key == "ok"
    finally:
        await first.close()
        await second.close()


def test_iso_timestamps_sortable() -> None:
    early = datetime(2020, 1, 2, 3, 4, 5, 6, tzinfo=timezone.utc)
    later = datetime(2020, 1, 2, 3, 4, 5, 7, tzinfo=timezone.utc)
    left = _iso(early)
    right = _iso(later)
    assert len(left) == len(right)
    assert left < right
    assert left.endswith("Z")
    with pytest.raises(ValueError):
        _iso(datetime(2020, 1, 2, 3, 4, 5))


def test_role_check_is_case_sensitive(tmp_path: Path) -> None:
    path = tmp_path / "secrets.sqlite3"
    conn = sqlite_connect(path)
    try:
        now = datetime(2024, 1, 1, tzinfo=timezone.utc)
        migrate(conn, path, now)
        stamp = _iso(now)
        conn.execute(
            """
            INSERT INTO secret_values (
                namespace, scope, scope_id, name, version, nonce, ciphertext,
                key_id, public, created_at, updated_at, updated_by
            ) VALUES ('keystone', 'client', 'A', 'n', 1, ?, ?, 'kid', '{}', ?, ?, ?)
            """,
            (b"nonce12bytes", b"ciphertext", stamp, stamp, "test"),
        )
        with pytest.raises(sqlite3.IntegrityError) as exc:
            conn.execute(
                """
                INSERT INTO secret_bindings (
                    namespace, subject, ref_scope, ref_scope_id, ref_name,
                    position, created_at, created_by
                ) VALUES ('keystone', 'ROLE:x', 'client', 'A', 'n', 1, ?, ?)
                """,
                (stamp, "test"),
            )
        assert "CHECK" in str(exc.value).upper()
    finally:
        conn.close()


def _key() -> str:
    return secrets.token_urlsafe(32)
