"""One-time form link storage (SQLite and Postgres)."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

import anyio

from keystone_secrets import audit as audit_mod
from keystone_secrets.backends.local_sqlite import secure_files, sqlite_connect
from keystone_secrets.protocol import SchemaMissing, SecretsError

_MAX_LABEL_LEN = 320
_MAX_CONTEXT_BYTES = 16 * 1024
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

FORM_LINKS_POSTGRES: tuple[str, ...] = (
    """
CREATE TABLE IF NOT EXISTS secret_form_links (
    token_hash  text PRIMARY KEY,
    target      text NOT NULL,
    form        text NOT NULL,
    issued_for  text,
    context     jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(context) = 'object'),
    expires_at  timestamptz NOT NULL,
    consumed_at timestamptz,
    attempts    integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL
)
""".strip(),
    "CREATE INDEX IF NOT EXISTS secret_form_links_target "
    "ON secret_form_links (target) WHERE consumed_at IS NULL",
)

FORM_LINKS_SQLITE: tuple[str, ...] = (
    """
CREATE TABLE IF NOT EXISTS secret_form_links (
    token_hash  text PRIMARY KEY,
    target      text NOT NULL,
    form        text NOT NULL,
    issued_for  text,
    context     text NOT NULL DEFAULT '{}' CHECK (
        json_valid(context) AND json_type(context) = 'object'
    ),
    expires_at  text NOT NULL,
    consumed_at text,
    attempts    integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    created_by  text NOT NULL,
    created_at  text NOT NULL
)
""".strip(),
    "CREATE INDEX IF NOT EXISTS secret_form_links_target "
    "ON secret_form_links (target) WHERE consumed_at IS NULL",
)

FORM_LINKS_DROP: tuple[str, ...] = ("DROP TABLE IF EXISTS secret_form_links",)


class LinkNotFound(SecretsError):
    """The token does not refer to a live form link."""


@dataclass(frozen=True)
class FormLink:
    target: str
    form: str
    issued_for: str | None
    context: dict
    expires_at: datetime
    consumed_at: datetime | None
    attempts: int
    created_by: str
    created_at: datetime


class FormLinkStore(Protocol):
    async def create(
        self,
        target: str,
        form: str,
        *,
        issued_for: str | None,
        context: dict | None,
        ttl: int = 900,
        created_by: str,
        secret_fields: Collection[str] = (),
    ) -> str: ...

    async def peek(self, token: str) -> FormLink | None: ...

    async def consume(self, token: str) -> FormLink: ...

    async def fail(self, token: str) -> int: ...

    async def purge(self, older_than: datetime) -> int: ...


def link_id(token: str) -> str:
    """First eight hex characters of sha256(token) for audit logs."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:8]


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def install_form_links_schema(conn: object) -> bool:
    """Create the Postgres form-links table if missing. Return True when created."""
    import asyncpg

    if not isinstance(conn, asyncpg.Connection):
        raise TypeError("conn must be an asyncpg.Connection")
    exists = await conn.fetchval("SELECT to_regclass('public.secret_form_links') IS NOT NULL")
    if exists:
        return False
    for statement in FORM_LINKS_POSTGRES:
        await conn.execute(statement)
    return True


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        raise ValueError("datetime must be timezone-aware")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _validate_link_string(value: str, label: str) -> None:
    if not value or len(value) > _MAX_LABEL_LEN or _CONTROL.search(value):
        raise ValueError(f"invalid {label}")


def _prepare_context(context: dict | None, secret_fields: Collection[str]) -> dict:
    data = {} if context is None else dict(context)
    if not isinstance(data, dict):
        raise ValueError("context must be an object")
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > _MAX_CONTEXT_BYTES:
        raise ValueError("context exceeds 16 KiB")
    audit_mod.reject_detail(data, set(secret_fields))
    return data


def _row_to_link(row: object, *, sqlite: bool) -> FormLink:
    if sqlite:
        assert isinstance(row, sqlite3.Row)
        consumed = row["consumed_at"]
        ctx_raw = row["context"]
        context = json.loads(ctx_raw) if isinstance(ctx_raw, str) else ctx_raw
        return FormLink(
            target=row["target"],
            form=row["form"],
            issued_for=row["issued_for"],
            context=context,
            expires_at=_parse_iso(row["expires_at"]),
            consumed_at=None if consumed is None else _parse_iso(consumed),
            attempts=int(row["attempts"]),
            created_by=row["created_by"],
            created_at=_parse_iso(row["created_at"]),
        )
    raw_context = row["context"]
    if raw_context is None:
        context: dict = {}
    elif isinstance(raw_context, dict):
        context = raw_context
    elif isinstance(raw_context, str):
        context = json.loads(raw_context)
    else:
        context = dict(raw_context)
    return FormLink(
        target=row["target"],
        form=row["form"],
        issued_for=row["issued_for"],
        context=context,
        expires_at=_parse_iso(row["expires_at"]),
        consumed_at=None if row["consumed_at"] is None else _parse_iso(row["consumed_at"]),
        attempts=int(row["attempts"]),
        created_by=row["created_by"],
        created_at=_parse_iso(row["created_at"]),
    )


def _is_live(link: FormLink, now: datetime) -> bool:
    return link.consumed_at is None and link.expires_at > now


class SqliteFormLinks:
    """Form link store in a service-owned SQLite file."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        path: Path,
        clock: Callable[[], datetime],
    ) -> None:
        self._conn = conn
        self._path = path
        self._lock = threading.Lock()
        self._clock = clock

    @classmethod
    async def open(
        cls,
        path: str | Path,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> SqliteFormLinks:
        db_path = Path(path)
        tick = clock or (lambda: datetime.now(timezone.utc))

        def _open() -> sqlite3.Connection:
            conn = sqlite_connect(db_path)
            for statement in FORM_LINKS_SQLITE:
                conn.execute(statement)
            secure_files(db_path)
            return conn

        conn = await anyio.to_thread.run_sync(_open)
        return cls(conn, path=db_path, clock=tick)

    async def create(
        self,
        target: str,
        form: str,
        *,
        issued_for: str | None,
        context: dict | None,
        ttl: int = 900,
        created_by: str,
        secret_fields: Collection[str] = (),
    ) -> str:
        return await anyio.to_thread.run_sync(
            self._create_sync,
            target,
            form,
            issued_for,
            context,
            ttl,
            created_by,
            tuple(secret_fields),
        )

    def _create_sync(
        self,
        target: str,
        form: str,
        issued_for: str | None,
        context: dict | None,
        ttl: int,
        created_by: str,
        secret_fields: tuple[str, ...],
    ) -> str:
        _validate_link_string(target, "target")
        _validate_link_string(form, "form")
        _validate_link_string(created_by, "created_by")
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        ctx = _prepare_context(context, secret_fields)
        token = secrets.token_urlsafe(32)
        digest = token_hash(token)
        now_dt = self._clock()
        now = _iso(now_dt)
        expires = _iso(now_dt + timedelta(seconds=ttl))
        ctx_json = json.dumps(ctx, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE secret_form_links SET consumed_at = ? "
                    "WHERE target = ? AND consumed_at IS NULL",
                    (now, target),
                )
                self._conn.execute(
                    """
                    INSERT INTO secret_form_links (
                        token_hash, target, form, issued_for, context,
                        expires_at, consumed_at, attempts, created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)
                    """,
                    (digest, target, form, issued_for, ctx_json, expires, created_by, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            finally:
                secure_files(self._path)
        return token

    async def peek(self, token: str) -> FormLink | None:
        return await anyio.to_thread.run_sync(self._peek_sync, token)

    def _peek_sync(self, token: str) -> FormLink | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM secret_form_links WHERE token_hash = ?",
                (token_hash(token),),
            ).fetchone()
        if row is None:
            return None
        link = _row_to_link(row, sqlite=True)
        return link if _is_live(link, self._clock()) else None

    async def consume(self, token: str) -> FormLink:
        return await anyio.to_thread.run_sync(self._consume_sync, token)

    def _consume_sync(self, token: str) -> FormLink:
        digest = token_hash(token)
        now_dt = self._clock()
        now = _iso(now_dt)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM secret_form_links WHERE token_hash = ?",
                    (digest,),
                ).fetchone()
                if row is None:
                    raise LinkNotFound("link is not live")
                link = _row_to_link(row, sqlite=True)
                if not _is_live(link, now_dt):
                    raise LinkNotFound("link is not live")
                self._conn.execute(
                    "UPDATE secret_form_links SET consumed_at = ? WHERE token_hash = ?",
                    (now, digest),
                )
                self._conn.execute("COMMIT")
            except LinkNotFound:
                self._conn.execute("ROLLBACK")
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            finally:
                secure_files(self._path)
        return FormLink(
            target=link.target,
            form=link.form,
            issued_for=link.issued_for,
            context=link.context,
            expires_at=link.expires_at,
            consumed_at=now_dt,
            attempts=link.attempts,
            created_by=link.created_by,
            created_at=link.created_at,
        )

    async def fail(self, token: str) -> int:
        return await anyio.to_thread.run_sync(self._fail_sync, token)

    def _fail_sync(self, token: str) -> int:
        digest = token_hash(token)
        now_dt = self._clock()
        now = _iso(now_dt)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM secret_form_links WHERE token_hash = ?",
                    (digest,),
                ).fetchone()
                if row is None:
                    raise LinkNotFound("link is not live")
                link = _row_to_link(row, sqlite=True)
                if not _is_live(link, now_dt):
                    raise LinkNotFound("link is not live")
                attempts = link.attempts + 1
                consumed = now if attempts >= 5 else None
                self._conn.execute(
                    "UPDATE secret_form_links SET attempts = ?, consumed_at = ? "
                    "WHERE token_hash = ?",
                    (attempts, consumed, digest),
                )
                self._conn.execute("COMMIT")
            except LinkNotFound:
                self._conn.execute("ROLLBACK")
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            finally:
                secure_files(self._path)
        return attempts

    async def purge(self, older_than: datetime) -> int:
        return await anyio.to_thread.run_sync(self._purge_sync, older_than)

    def _purge_sync(self, older_than: datetime) -> int:
        cutoff = _iso(older_than)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    DELETE FROM secret_form_links
                    WHERE (consumed_at IS NOT NULL AND consumed_at < ?)
                       OR (consumed_at IS NULL AND expires_at < ?)
                    """,
                    (cutoff, cutoff),
                )
                deleted = int(cur.rowcount)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            finally:
                secure_files(self._path)
        return deleted


class PostgresFormLinks:
    """Form link store in a service-owned Postgres database."""

    def __init__(
        self,
        pool: object,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        import asyncpg

        if not isinstance(pool, asyncpg.Pool):
            raise TypeError("pool must be an asyncpg.Pool")
        self._pool = pool
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    async def _ensure_schema(self) -> None:
        async with self._pool.acquire() as conn:
            exists = await conn.fetchval(
                "SELECT to_regclass('public.secret_form_links') IS NOT NULL"
            )
            if not exists:
                raise SchemaMissing("secret_form_links table is missing")

    async def create(
        self,
        target: str,
        form: str,
        *,
        issued_for: str | None,
        context: dict | None,
        ttl: int = 900,
        created_by: str,
        secret_fields: Collection[str] = (),
    ) -> str:
        await self._ensure_schema()
        _validate_link_string(target, "target")
        _validate_link_string(form, "form")
        _validate_link_string(created_by, "created_by")
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        ctx = _prepare_context(context, secret_fields)
        token = secrets.token_urlsafe(32)
        digest = token_hash(token)
        now_dt = self._clock()
        expires = now_dt + timedelta(seconds=ttl)
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    "UPDATE secret_form_links SET consumed_at = $1 "
                    "WHERE target = $2 AND consumed_at IS NULL",
                    now_dt,
                    target,
                )
                await conn.execute(
                    """
                    INSERT INTO secret_form_links (
                        token_hash, target, form, issued_for, context,
                        expires_at, consumed_at, attempts, created_by, created_at
                    ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, NULL, 0, $7, $8)
                    """,
                    digest,
                    target,
                    form,
                    issued_for,
                    json.dumps(ctx, sort_keys=True, separators=(",", ":")),
                    expires,
                    created_by,
                    now_dt,
                )
        return token

    async def peek(self, token: str) -> FormLink | None:
        await self._ensure_schema()
        digest = token_hash(token)
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM secret_form_links WHERE token_hash = $1",
                digest,
            )
        if row is None:
            return None
        link = _row_to_link(row, sqlite=False)
        return link if _is_live(link, self._clock()) else None

    async def consume(self, token: str) -> FormLink:
        await self._ensure_schema()
        digest = token_hash(token)
        now_dt = self._clock()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT * FROM secret_form_links WHERE token_hash = $1",
                    digest,
                )
                if row is None:
                    raise LinkNotFound("link is not live")
                link = _row_to_link(row, sqlite=False)
                if not _is_live(link, now_dt):
                    raise LinkNotFound("link is not live")
                await conn.execute(
                    "UPDATE secret_form_links SET consumed_at = $1 WHERE token_hash = $2",
                    now_dt,
                    digest,
                )
        return FormLink(
            target=link.target,
            form=link.form,
            issued_for=link.issued_for,
            context=link.context,
            expires_at=link.expires_at,
            consumed_at=now_dt,
            attempts=link.attempts,
            created_by=link.created_by,
            created_at=link.created_at,
        )

    async def fail(self, token: str) -> int:
        await self._ensure_schema()
        digest = token_hash(token)
        now_dt = self._clock()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT * FROM secret_form_links WHERE token_hash = $1",
                    digest,
                )
                if row is None:
                    raise LinkNotFound("link is not live")
                link = _row_to_link(row, sqlite=False)
                if not _is_live(link, now_dt):
                    raise LinkNotFound("link is not live")
                attempts = link.attempts + 1
                consumed = now_dt if attempts >= 5 else None
                await conn.execute(
                    "UPDATE secret_form_links SET attempts = $1, consumed_at = $2 "
                    "WHERE token_hash = $3",
                    attempts,
                    consumed,
                    digest,
                )
        return attempts

    async def purge(self, older_than: datetime) -> int:
        await self._ensure_schema()
        async with self._pool.acquire() as conn:
            result = await conn.execute(
                """
                DELETE FROM secret_form_links
                WHERE (consumed_at IS NOT NULL AND consumed_at < $1)
                   OR (consumed_at IS NULL AND expires_at < $1)
                """,
                older_than,
            )
        # asyncpg returns "DELETE N"
        return int(result.split()[-1])
