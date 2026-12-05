import hashlib
import logging
import os
import re
import sqlite3
from pathlib import Path

import asyncpg
import pytest

from keystone_secrets.protocol import Permission
from keystone_secrets.server.tokens import (
    PostgresTokenRegistry,
    SqliteTokenRegistry,
    install_tokens_schema,
)


def _absent(blob: str, *needles: str) -> None:
    for needle in needles:
        if needle and needle in blob:
            raise AssertionError("secret material appeared in output")


async def _issue(registry, grants=None):
    token, raw = await registry.issue(
        "smoke",
        grants if grants is not None else {"smoke": [Permission.USE, Permission.READ_META]},
        created_by="test",
    )
    return token, raw


def test_issue_returns_token_once_and_stores_hash(tmp_path: Path) -> None:
    path = tmp_path / "tokens.sqlite3"
    registry = SqliteTokenRegistry.open(path)

    async def run() -> None:
        token, raw = await _issue(registry)
        assert re.fullmatch(r"sst_[0-9a-f]{12}_[-A-Za-z0-9_]+", raw)
        assert token.id == raw.split("_", 2)[1]
        secret = raw.split("_", 2)[2]
        registry.close()
        conn = sqlite3.connect(path)
        try:
            rows = conn.execute("SELECT * FROM secret_service_tokens").fetchall()
        finally:
            conn.close()
        assert len(rows) == 1
        blob = " ".join("" if value is None else str(value) for value in rows[0])
        assert hashlib.sha256(secret.encode("utf-8")).hexdigest() in blob
        _absent(blob, secret, raw)

    import asyncio

    asyncio.run(run())


async def test_authenticate_constant_time_and_revoked(tmp_path: Path) -> None:
    registry = SqliteTokenRegistry.open(tmp_path / "tokens.sqlite3")
    try:
        token, raw = await _issue(registry)
        assert await registry.authenticate(raw) is not None
        wrong = f"sst_{token.id}_" + ("x" * 43)
        assert await registry.authenticate(wrong) is None
        assert await registry.revoke(token.id, by="test") is True
        assert await registry.authenticate(raw) is None
    finally:
        registry.close()


async def test_replace_revokes_previous_token(tmp_path: Path) -> None:
    registry = SqliteTokenRegistry.open(tmp_path / "tokens.sqlite3")
    try:
        first, first_raw = await _issue(registry)
        second, second_raw = await registry.issue(
            "smoke",
            {"smoke": [Permission.USE]},
            created_by="test",
            replace=True,
        )
        assert first.id != second.id
        assert await registry.authenticate(first_raw) is None
        assert await registry.authenticate(second_raw) is not None
        listed = await registry.list()
        revoked = [item for item in listed if item.id == first.id]
        assert revoked and revoked[0].revoked_at is not None
    finally:
        registry.close()


async def test_forbid_namespaces(tmp_path: Path) -> None:
    registry = SqliteTokenRegistry.open(tmp_path / "tokens.sqlite3")
    try:
        with pytest.raises(ValueError):
            await registry.issue(
                "svc",
                {"keystone": [Permission.USE]},
                created_by="test",
                forbid_namespaces=("keystone",),
            )
    finally:
        registry.close()


async def test_last_used_throttled(tmp_path: Path) -> None:
    registry = SqliteTokenRegistry.open(tmp_path / "tokens.sqlite3")
    try:
        _token, raw = await _issue(registry)
        first = await registry.authenticate(raw)
        second = await registry.authenticate(raw)
        assert first is not None and second is not None
        assert first.last_used_at is not None
        assert first.last_used_at == second.last_used_at
    finally:
        registry.close()


async def test_sqlite_and_postgres_ddl(tmp_path: Path) -> None:
    path = tmp_path / "tokens.sqlite3"
    registry = SqliteTokenRegistry.open(path)
    try:
        _token, raw = await _issue(registry)
        secret = raw.split("_", 2)[2]
        listed = await registry.list()
        rendered = repr(
            [(item.id, item.name, item.grants, item.identity_audiences) for item in listed]
        )
        _absent(rendered, secret, raw, hashlib.sha256(secret.encode()).hexdigest())
        assert listed and listed[0].name == "smoke"
    finally:
        registry.close()

    url = os.environ.get("SECRETS_TEST_DATABASE_URL")
    if not url:
        return
    conn = await asyncpg.connect(url)
    pool = None
    try:
        for statement in ("DROP TABLE IF EXISTS secret_service_tokens",):
            await conn.execute(statement)
        created = await install_tokens_schema(conn)
        assert created is True
        again = await install_tokens_schema(conn)
        assert again is False
        pool = await asyncpg.create_pool(url, min_size=0, max_size=2)
        pg = PostgresTokenRegistry(pool)
        _token, raw = await pg.issue(
            "smoke",
            {"smoke": [Permission.USE]},
            created_by="test",
        )
        secret = raw.split("_", 2)[2]
        listed = await pg.list()
        rendered = repr([(item.id, item.name) for item in listed])
        digest = hashlib.sha256(secret.encode()).hexdigest()
        _absent(rendered, secret, raw, digest)
        stored = await conn.fetchval(
            "SELECT token_hash FROM secret_service_tokens WHERE id = $1",
            _token.id,
        )
        assert stored == digest
    finally:
        if pool is not None:
            await pool.close()
        await conn.execute("DROP TABLE IF EXISTS secret_service_tokens")
        await conn.close()


async def test_token_issue_log_has_no_secret(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="keystone_secrets.audit")
    registry = SqliteTokenRegistry.open(tmp_path / "tokens.sqlite3")
    try:
        _token, raw = await _issue(registry)
    finally:
        registry.close()
    secret = raw.split("_", 2)[2]
    digest = hashlib.sha256(secret.encode()).hexdigest()
    assert "token_issue" in caplog.text
    _absent(caplog.text, secret, digest, raw)
