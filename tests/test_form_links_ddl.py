"""DDL and store behaviour for secret_form_links."""

from __future__ import annotations

import asyncio
import os
import secrets
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import asyncpg
import pytest

from keystone_secrets.forms import (
    FORM_LINKS_DROP,
    FORM_LINKS_SQLITE,
    LinkNotFound,
    PostgresFormLinks,
    SqliteFormLinks,
    install_form_links_schema,
)
from keystone_secrets.forms.links import token_hash
from keystone_secrets.protocol import SchemaMissing

FORM_KEY = "demo"
SECRET_FIELD = "API_TOKEN"


@pytest.fixture
def pg_dsn() -> str:
    url = os.environ.get("SECRETS_TEST_DATABASE_URL")
    if not url:
        pytest.skip(
            "Set SECRETS_TEST_DATABASE_URL=postgresql://secrets:secrets@127.0.0.1:55437/secrets_test"
        )
    return url


@pytest.fixture
async def clean_form_table(pg_dsn: str):
    conn = await asyncpg.connect(pg_dsn)
    for stmt in FORM_LINKS_DROP:
        await conn.execute(stmt)
    await conn.close()


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


async def test_sqlite_ddl_and_file_mode(tmp_path: Path) -> None:
    path = tmp_path / "forms.sqlite3"
    await SqliteFormLinks.open(path)
    assert path.exists()
    assert _mode(path) == 0o600
    import sqlite3

    conn = sqlite3.connect(path)
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'secret_form_links'"
    ).fetchone()
    conn.close()
    assert row is not None
    again = await SqliteFormLinks.open(path)
    token = await again.create(
        "t",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    assert await again.peek(token) is not None
    for statement in FORM_LINKS_SQLITE:
        assert "secret_form_links" in statement


@pytest.mark.parametrize("store_factory", ["sqlite", "postgres"])
async def test_store_roundtrip(
    tmp_path: Path,
    pg_dsn: str,
    clean_form_table: None,
    store_factory: str,
) -> None:
    clock = _Clock()

    async def _sqlite() -> SqliteFormLinks:
        return await SqliteFormLinks.open(tmp_path / "f.sqlite3", clock=clock)

    async def _postgres() -> PostgresFormLinks:
        conn = await asyncpg.connect(pg_dsn)
        await install_form_links_schema(conn)
        await conn.close()
        pool = await asyncpg.create_pool(pg_dsn, min_size=1, max_size=2)
        assert pool is not None
        return PostgresFormLinks(pool, clock=clock)

    if store_factory == "sqlite":
        links = await _sqlite()
    else:
        links = await _postgres()

    token = await links.create(
        "profile:1",
        FORM_KEY,
        issued_for="u1",
        context={"k": "v"},
        created_by="svc",
        secret_fields=[SECRET_FIELD],
    )
    peeked = await links.peek(token)
    assert peeked is not None
    assert peeked.issued_for == "u1"
    assert peeked.context == {"k": "v"}
    consumed = await links.consume(token)
    assert consumed.consumed_at is not None
    with pytest.raises(LinkNotFound):
        await links.consume(token)
    token2 = await links.create(
        "profile:1",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="svc",
        secret_fields=[SECRET_FIELD],
    )
    for _ in range(4):
        attempts = await links.fail(token2)
        assert attempts < 5
    last = await links.fail(token2)
    assert last == 5
    assert await links.peek(token2) is None
    clock.now += timedelta(days=1)
    purged = await links.purge(clock.now - timedelta(hours=1))
    assert purged >= 1


async def test_postgres_ddl(pg_dsn: str, clean_form_table: None) -> None:
    conn = await asyncpg.connect(pg_dsn)
    assert await install_form_links_schema(conn) is True
    assert await install_form_links_schema(conn) is False
    await conn.close()
    pool = await asyncpg.create_pool(pg_dsn, min_size=1, max_size=2)
    assert pool is not None
    links = PostgresFormLinks(pool)
    assert await links.peek("token") is None
    await pool.close()


async def test_postgres_schema_missing_without_install(pg_dsn: str, clean_form_table: None) -> None:
    pool = await asyncpg.create_pool(pg_dsn, min_size=1, max_size=2)
    assert pool is not None
    links = PostgresFormLinks(pool)
    with pytest.raises(SchemaMissing):
        await links.create(
            "t",
            FORM_KEY,
            issued_for=None,
            context=None,
            created_by="x",
            secret_fields=[],
        )
    await pool.close()


async def test_attempts_check_sqlite(tmp_path: Path) -> None:
    path = tmp_path / "forms.sqlite3"
    links = await SqliteFormLinks.open(path)
    token = await links.create(
        "t",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    import sqlite3

    conn = sqlite3.connect(path)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "UPDATE secret_form_links SET attempts = 6 WHERE token_hash = ?",
            (token_hash(token),),
        )
    conn.close()


async def test_postgres_parallel_mutations(pg_dsn: str, clean_form_table: None) -> None:
    conn = await asyncpg.connect(pg_dsn)
    await install_form_links_schema(conn)
    await conn.close()
    pool = await asyncpg.create_pool(pg_dsn, min_size=4, max_size=4)
    assert pool is not None
    links = PostgresFormLinks(pool)

    consume_token = await links.create(
        "race:consume",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    consume_outcomes = await asyncio.gather(
        links.consume(consume_token),
        links.consume(consume_token),
        return_exceptions=True,
    )
    wins = [item for item in consume_outcomes if not isinstance(item, BaseException)]
    losses = [item for item in consume_outcomes if isinstance(item, LinkNotFound)]
    assert len(wins) == 1
    assert len(losses) == 1

    fail_token = await links.create(
        "race:fail",
        FORM_KEY,
        issued_for=None,
        context=None,
        created_by="test",
        secret_fields=[SECRET_FIELD],
    )
    a, b = await asyncio.gather(links.fail(fail_token), links.fail(fail_token))
    assert sorted([a, b]) == [1, 2]

    create_outcomes = await asyncio.gather(
        links.create(
            "race:create",
            FORM_KEY,
            issued_for=None,
            context=None,
            created_by="test",
            secret_fields=[SECRET_FIELD],
        ),
        links.create(
            "race:create",
            FORM_KEY,
            issued_for=None,
            context=None,
            created_by="test",
            secret_fields=[SECRET_FIELD],
        ),
    )
    live = [await links.peek(token) is not None for token in create_outcomes]
    assert live.count(True) == 1
    assert live.count(False) == 1

    await pool.close()


async def test_attempts_check_postgres(pg_dsn: str, clean_form_table: None) -> None:
    conn = await asyncpg.connect(pg_dsn)
    await install_form_links_schema(conn)
    token_plain = secrets.token_urlsafe(16)
    digest = token_hash(token_plain)
    now = datetime.now(timezone.utc)
    await conn.execute(
        """
        INSERT INTO secret_form_links (
            token_hash, target, form, issued_for, context,
            expires_at, attempts, created_by, created_at
        ) VALUES ($1, 't', 'f', NULL, '{}'::jsonb, $2, 0, 'x', $2)
        """,
        digest,
        now,
    )
    with pytest.raises(asyncpg.CheckViolationError):
        await conn.execute(
            "UPDATE secret_form_links SET attempts = 6 WHERE token_hash = $1",
            digest,
        )
    await conn.close()
