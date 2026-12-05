"""Service tokens (`sst_`) stored beside the secret database.

The raw token is returned once from `issue` and is never written to the log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import threading
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

import anyio

from keystone_secrets.backends.local_sqlite import secure_files, sqlite_connect
from keystone_secrets.protocol import (
    Caller,
    InvalidRef,
    Permission,
    SchemaMissing,
    Scope,
    SecretRef,
)

_AUDIT = logging.getLogger("keystone_secrets.audit")
_TOKEN_RE = re.compile(r"^sst_([0-9a-f]{12})_(.+)$")
_DUMMY_HASH = "0" * 64
_TOUCH_AFTER = timedelta(minutes=1)

TOKENS_POSTGRES_V1 = """
CREATE TABLE IF NOT EXISTS secret_service_tokens (
    id                 text PRIMARY KEY,
    name               text NOT NULL,
    token_hash         text NOT NULL,
    grants             jsonb NOT NULL CHECK (jsonb_typeof(grants) = 'object'),
    identity_audiences jsonb NOT NULL CHECK (jsonb_typeof(identity_audiences) = 'array'),
    require_identity   boolean NOT NULL DEFAULT true,
    created_at         timestamptz NOT NULL,
    created_by         text NOT NULL,
    revoked_at         timestamptz,
    last_used_at       timestamptz
)
""".strip()

TOKENS_SQLITE_V1 = """
CREATE TABLE IF NOT EXISTS secret_service_tokens (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    token_hash         TEXT NOT NULL,
    grants             TEXT NOT NULL CHECK (
        json_valid(grants) AND json_type(grants) = 'object'
    ),
    identity_audiences TEXT NOT NULL CHECK (
        json_valid(identity_audiences) AND json_type(identity_audiences) = 'array'
    ),
    require_identity   INTEGER NOT NULL DEFAULT 1 CHECK (require_identity IN (0, 1)),
    created_at         TEXT NOT NULL,
    created_by         TEXT NOT NULL,
    revoked_at         TEXT,
    last_used_at       TEXT
)
""".strip()

TOKENS_DROP = ("DROP TABLE IF EXISTS secret_service_tokens",)


@dataclass(frozen=True)
class ServiceToken:
    id: str
    name: str
    grants: Mapping[str, frozenset[Permission]]
    identity_audiences: tuple[str, ...]
    require_identity: bool
    created_at: datetime
    created_by: str
    revoked_at: datetime | None
    last_used_at: datetime | None

    def caller(self) -> Caller:
        return Caller(service=self.name, grants=self.grants)


class TokenRegistry(Protocol):
    async def issue(
        self,
        name: str,
        grants: Mapping[str, Iterable[Permission]],
        *,
        created_by: str,
        require_identity: bool = True,
        identity_audiences: Sequence[str] | None = None,
        forbid_namespaces: Collection[str] = (),
        replace: bool = False,
    ) -> tuple[ServiceToken, str]: ...

    async def authenticate(self, raw: str) -> ServiceToken | None: ...

    async def list(self) -> list[ServiceToken]: ...

    async def revoke(self, token_id: str, *, by: str) -> bool: ...


def install_sqlite_tokens(conn: sqlite3.Connection) -> bool:
    """Create the SQLite token table when it is absent. Return whether it was created."""
    if _sqlite_table_exists(conn):
        return False
    conn.execute("BEGIN IMMEDIATE")
    try:
        if _sqlite_table_exists(conn):
            conn.execute("COMMIT")
            return False
        conn.execute(TOKENS_SQLITE_V1)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return True


async def install_tokens_schema(conn: Any) -> bool:
    """Create the Postgres token table when it is absent. Return whether it was created."""
    async with conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(868003)")
        exists = await conn.fetchval(
            "SELECT to_regclass('public.secret_service_tokens') IS NOT NULL"
        )
        if exists:
            return False
        await conn.execute(TOKENS_POSTGRES_V1)
        return True


class SqliteTokenRegistry:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._lock = threading.Lock()

    @classmethod
    def open(cls, path: str | Path) -> SqliteTokenRegistry:
        db_path = Path(path)
        conn = sqlite_connect(db_path)
        try:
            install_sqlite_tokens(conn)
            secure_files(db_path)
        except Exception:
            conn.close()
            raise
        return cls(conn)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    async def issue(
        self,
        name: str,
        grants: Mapping[str, Iterable[Permission]],
        *,
        created_by: str,
        require_identity: bool = True,
        identity_audiences: Sequence[str] | None = None,
        forbid_namespaces: Collection[str] = (),
        replace: bool = False,
    ) -> tuple[ServiceToken, str]:
        prepared = _prepare_issue(
            name,
            grants,
            created_by=created_by,
            require_identity=require_identity,
            identity_audiences=identity_audiences,
            forbid_namespaces=forbid_namespaces,
        )
        return await anyio.to_thread.run_sync(self._issue_sync, prepared, replace)

    async def authenticate(self, raw: str) -> ServiceToken | None:
        return await anyio.to_thread.run_sync(self._authenticate_sync, raw)

    async def list(self) -> list[ServiceToken]:
        return await anyio.to_thread.run_sync(self._list_sync)

    async def revoke(self, token_id: str, *, by: str) -> bool:
        return await anyio.to_thread.run_sync(self._revoke_sync, token_id, by)

    def _issue_sync(self, prepared: _Prepared, replace: bool) -> tuple[ServiceToken, str]:
        now = _iso(_now())
        revoked: list[tuple[str, str]] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if replace:
                    rows = self._conn.execute(
                        "SELECT id, name FROM secret_service_tokens "
                        "WHERE name = ? AND revoked_at IS NULL",
                        (prepared.name,),
                    ).fetchall()
                    self._conn.execute(
                        "UPDATE secret_service_tokens SET revoked_at = ? "
                        "WHERE name = ? AND revoked_at IS NULL",
                        (now, prepared.name),
                    )
                    revoked = [(str(row["id"]), str(row["name"])) for row in rows]
                token_id = _allocate_sqlite_id(self._conn)
                secret = secrets.token_urlsafe(32)
                self._conn.execute(
                    """
                    INSERT INTO secret_service_tokens (
                        id, name, token_hash, grants, identity_audiences, require_identity,
                        created_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        token_id,
                        prepared.name,
                        _hash_secret(secret),
                        prepared.grants_json,
                        prepared.audiences_json,
                        1 if prepared.require_identity else 0,
                        now,
                        prepared.created_by,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        for revoked_id, revoked_name in revoked:
            _log_token("token_revoke", revoked_id, revoked_name, prepared.created_by)
        token = ServiceToken(
            id=token_id,
            name=prepared.name,
            grants=prepared.grants,
            identity_audiences=prepared.audiences,
            require_identity=prepared.require_identity,
            created_at=_parse_iso(now),
            created_by=prepared.created_by,
            revoked_at=None,
            last_used_at=None,
        )
        raw = f"sst_{token_id}_{secret}"
        _log_token("token_issue", token.id, token.name, prepared.created_by)
        return token, raw

    def _authenticate_sync(self, raw: str) -> ServiceToken | None:
        parsed = _split_token(raw)
        digest = _hash_secret(parsed[1]) if parsed else _hash_secret("")
        with self._lock:
            row = None
            if parsed is not None:
                row = self._conn.execute(
                    "SELECT * FROM secret_service_tokens WHERE id = ?",
                    (parsed[0],),
                ).fetchone()
            stored = str(row["token_hash"]) if row is not None else _DUMMY_HASH
            if len(stored) != len(digest):
                stored = _DUMMY_HASH
            # compare_digest keeps the check independent of how much of the hash matched.
            matched = hmac.compare_digest(digest, stored)
            if row is None or not matched or row["revoked_at"] is not None:
                return None
            last_used = _as_datetime(row["last_used_at"])
            now = _now()
            if last_used is None or now - last_used >= _TOUCH_AFTER:
                stamp = _iso(now)
                self._conn.execute(
                    "UPDATE secret_service_tokens SET last_used_at = ? WHERE id = ?",
                    (stamp, row["id"]),
                )
                last_used = _parse_iso(stamp)
            return _token_from_mapping(row, last_used_at=last_used)

    def _list_sync(self) -> list[ServiceToken]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM secret_service_tokens ORDER BY created_at, id"
            ).fetchall()
        return [_token_from_mapping(row) for row in rows]

    def _revoke_sync(self, token_id: str, by: str) -> bool:
        now = _iso(_now())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT id, name, revoked_at FROM secret_service_tokens WHERE id = ?",
                    (token_id,),
                ).fetchone()
                if row is None or row["revoked_at"] is not None:
                    self._conn.execute("COMMIT")
                    return False
                self._conn.execute(
                    "UPDATE secret_service_tokens SET revoked_at = ? "
                    "WHERE id = ? AND revoked_at IS NULL",
                    (now, token_id),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        _log_token("token_revoke", str(row["id"]), str(row["name"]), by)
        return True


class PostgresTokenRegistry:
    def __init__(self, pool: Any) -> None:
        self._pool = pool
        self._ready = False

    async def issue(
        self,
        name: str,
        grants: Mapping[str, Iterable[Permission]],
        *,
        created_by: str,
        require_identity: bool = True,
        identity_audiences: Sequence[str] | None = None,
        forbid_namespaces: Collection[str] = (),
        replace: bool = False,
    ) -> tuple[ServiceToken, str]:
        prepared = _prepare_issue(
            name,
            grants,
            created_by=created_by,
            require_identity=require_identity,
            identity_audiences=identity_audiences,
            forbid_namespaces=forbid_namespaces,
        )
        now = _now()
        revoked: list[tuple[str, str]] = []
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                await self._require_table(conn)
                if replace:
                    rows = await conn.fetch(
                        "SELECT id, name FROM secret_service_tokens "
                        "WHERE name = $1 AND revoked_at IS NULL",
                        prepared.name,
                    )
                    await conn.execute(
                        "UPDATE secret_service_tokens SET revoked_at = $2 "
                        "WHERE name = $1 AND revoked_at IS NULL",
                        prepared.name,
                        now,
                    )
                    revoked = [(str(row["id"]), str(row["name"])) for row in rows]
                token_id = await _allocate_postgres_id(conn)
                secret = secrets.token_urlsafe(32)
                await conn.execute(
                    """
                    INSERT INTO secret_service_tokens (
                        id, name, token_hash, grants, identity_audiences, require_identity,
                        created_at, created_by
                    ) VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8)
                    """,
                    token_id,
                    prepared.name,
                    _hash_secret(secret),
                    prepared.grants_json,
                    prepared.audiences_json,
                    prepared.require_identity,
                    now,
                    prepared.created_by,
                )
        for revoked_id, revoked_name in revoked:
            _log_token("token_revoke", revoked_id, revoked_name, prepared.created_by)
        token = ServiceToken(
            id=token_id,
            name=prepared.name,
            grants=prepared.grants,
            identity_audiences=prepared.audiences,
            require_identity=prepared.require_identity,
            created_at=now,
            created_by=prepared.created_by,
            revoked_at=None,
            last_used_at=None,
        )
        raw = f"sst_{token_id}_{secret}"
        _log_token("token_issue", token.id, token.name, prepared.created_by)
        return token, raw

    async def authenticate(self, raw: str) -> ServiceToken | None:
        parsed = _split_token(raw)
        digest = _hash_secret(parsed[1]) if parsed else _hash_secret("")
        async with self._pool.acquire() as conn:
            await self._require_table(conn)
            row = None
            if parsed is not None:
                row = await conn.fetchrow(
                    "SELECT * FROM secret_service_tokens WHERE id = $1",
                    parsed[0],
                )
            stored = str(row["token_hash"]) if row is not None else _DUMMY_HASH
            if len(stored) != len(digest):
                stored = _DUMMY_HASH
            matched = hmac.compare_digest(digest, stored)
            if row is None or not matched or row["revoked_at"] is not None:
                return None
            last_used = _as_datetime(row["last_used_at"])
            now = _now()
            if last_used is None or now - last_used >= _TOUCH_AFTER:
                await conn.execute(
                    "UPDATE secret_service_tokens SET last_used_at = $2 "
                    "WHERE id = $1 AND (last_used_at IS NULL OR last_used_at <= $3)",
                    row["id"],
                    now,
                    now - _TOUCH_AFTER,
                )
                fresh = await conn.fetchrow(
                    "SELECT last_used_at FROM secret_service_tokens WHERE id = $1",
                    row["id"],
                )
                last_used = _as_datetime(fresh["last_used_at"]) if fresh else now
            return _token_from_mapping(row, last_used_at=last_used)

    async def list(self) -> list[ServiceToken]:
        async with self._pool.acquire() as conn:
            await self._require_table(conn)
            rows = await conn.fetch("SELECT * FROM secret_service_tokens ORDER BY created_at, id")
        return [_token_from_mapping(row) for row in rows]

    async def revoke(self, token_id: str, *, by: str) -> bool:
        now = _now()
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                await self._require_table(conn)
                row = await conn.fetchrow(
                    "SELECT id, name, revoked_at FROM secret_service_tokens WHERE id = $1",
                    token_id,
                )
                if row is None or row["revoked_at"] is not None:
                    return False
                await conn.execute(
                    "UPDATE secret_service_tokens SET revoked_at = $2 "
                    "WHERE id = $1 AND revoked_at IS NULL",
                    token_id,
                    now,
                )
        _log_token("token_revoke", str(row["id"]), str(row["name"]), by)
        return True

    async def _require_table(self, conn: Any) -> None:
        if self._ready:
            return
        exists = await conn.fetchval(
            "SELECT to_regclass('public.secret_service_tokens') IS NOT NULL"
        )
        if not exists:
            raise SchemaMissing("secret_service_tokens is not installed")
        self._ready = True


@dataclass(frozen=True)
class _Prepared:
    name: str
    created_by: str
    grants: dict[str, frozenset[Permission]]
    grants_json: str
    audiences: tuple[str, ...]
    audiences_json: str
    require_identity: bool


def _prepare_issue(
    name: str,
    grants: Mapping[str, Iterable[Permission]],
    *,
    created_by: str,
    require_identity: bool,
    identity_audiences: Sequence[str] | None,
    forbid_namespaces: Collection[str],
) -> _Prepared:
    service = _plain_text(name, "name")
    actor = _plain_text(created_by, "created_by")
    normalized = _normalize_grants(grants)
    forbidden = set(forbid_namespaces)
    blocked = sorted(namespace for namespace in normalized if namespace in forbidden)
    if blocked:
        raise ValueError("namespace is forbidden")
    if identity_audiences is None:
        audiences = (service,)
    else:
        audiences = tuple(identity_audiences)
        if not audiences or any(
            not isinstance(item, str) or not item.strip() for item in audiences
        ):
            raise ValueError("invalid identity audience")
        audiences = tuple(item.strip() for item in audiences)
    grants_json = json.dumps(
        {
            namespace: sorted(permission.value for permission in perms)
            for namespace, perms in normalized.items()
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    audiences_json = json.dumps(list(audiences), separators=(",", ":"))
    return _Prepared(
        name=service,
        created_by=actor,
        grants=normalized,
        grants_json=grants_json,
        audiences=audiences,
        audiences_json=audiences_json,
        require_identity=bool(require_identity),
    )


def _normalize_grants(
    grants: Mapping[str, Iterable[Permission]],
) -> dict[str, frozenset[Permission]]:
    if not isinstance(grants, Mapping):
        raise ValueError("grants must be an object")
    normalized: dict[str, frozenset[Permission]] = {}
    for namespace, permissions in grants.items():
        if not isinstance(namespace, str):
            raise ValueError("invalid namespace")
        _check_namespace(namespace)
        collected: set[Permission] = set()
        for permission in permissions:
            try:
                collected.add(
                    permission if isinstance(permission, Permission) else Permission(permission)
                )
            except ValueError as exc:
                raise ValueError("unknown permission") from exc
        if not collected:
            raise ValueError("grant list is empty")
        normalized[namespace] = frozenset(collected)
    return normalized


def _check_namespace(namespace: str) -> None:
    try:
        SecretRef(namespace, Scope.PLATFORM, "", "n")
    except InvalidRef as exc:
        raise ValueError("invalid namespace") from exc


def _plain_text(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid {label}")
    text = value.strip()
    if not text or any(character.isspace() or ord(character) < 32 for character in text):
        raise ValueError(f"invalid {label}")
    if len(text) > 200:
        raise ValueError(f"invalid {label}")
    return text


def _split_token(raw: str) -> tuple[str, str] | None:
    if not isinstance(raw, str):
        return None
    match = _TOKEN_RE.fullmatch(raw.strip())
    if match is None:
        return None
    return match.group(1), match.group(2)


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _allocate_sqlite_id(conn: sqlite3.Connection) -> str:
    for _ in range(5):
        token_id = secrets.token_hex(6)
        row = conn.execute(
            "SELECT 1 FROM secret_service_tokens WHERE id = ?",
            (token_id,),
        ).fetchone()
        if row is None:
            return token_id
    raise RuntimeError("could not allocate token id")


async def _allocate_postgres_id(conn: Any) -> str:
    for _ in range(5):
        token_id = secrets.token_hex(6)
        exists = await conn.fetchval(
            "SELECT 1 FROM secret_service_tokens WHERE id = $1",
            token_id,
        )
        if not exists:
            return token_id
    raise RuntimeError("could not allocate token id")


def _token_from_mapping(row: Any, *, last_used_at: datetime | None | object = ...) -> ServiceToken:
    grants_raw = row["grants"]
    audiences_raw = row["identity_audiences"]
    grants = _grants_from_stored(grants_raw)
    audiences = _audiences_from_stored(audiences_raw)
    stored_last = _as_datetime(row["last_used_at"])
    if last_used_at is ...:
        used = stored_last
    else:
        used = last_used_at  # type: ignore[assignment]
    return ServiceToken(
        id=str(row["id"]),
        name=str(row["name"]),
        grants=grants,
        identity_audiences=audiences,
        require_identity=bool(row["require_identity"]),
        created_at=_as_datetime(row["created_at"]) or _now(),
        created_by=str(row["created_by"]),
        revoked_at=_as_datetime(row["revoked_at"]),
        last_used_at=used,
    )


def _grants_from_stored(raw: object) -> dict[str, frozenset[Permission]]:
    data = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(data, dict):
        raise SchemaMissing("token grants are unreadable")
    grants: dict[str, frozenset[Permission]] = {}
    for namespace, permissions in data.items():
        if not isinstance(namespace, str) or not isinstance(permissions, list):
            raise SchemaMissing("token grants are unreadable")
        grants[namespace] = frozenset(Permission(permission) for permission in permissions)
    return grants


def _audiences_from_stored(raw: object) -> tuple[str, ...]:
    data = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(data, list) or any(not isinstance(item, str) for item in data):
        raise SchemaMissing("token audiences are unreadable")
    return tuple(data)


def _as_datetime(value: object) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        return _parse_iso(value)
    raise SchemaMissing("token timestamp is unreadable")


def _sqlite_table_exists(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'secret_service_tokens'"
    ).fetchone()
    return row is not None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _log_token(event: str, token_id: str, name: str, by: str) -> None:
    _AUDIT.info(
        "%s",
        json.dumps(
            {"by": by, "event": event, "id": token_id, "name": name},
            sort_keys=True,
            separators=(",", ":"),
        ),
    )
