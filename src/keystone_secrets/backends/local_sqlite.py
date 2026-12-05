"""SQLite-backed SecretStore. One file, one connection, operations on a worker thread."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import sqlite3
import threading
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio

from keystone_secrets import audit as audit_mod
from keystone_secrets._version import __version__
from keystone_secrets.backends.keeper import LocalKeeper, ValueKeeper
from keystone_secrets.crypto import (
    INFO_AUDIT_SUB,
    INFO_VALUES,
    check_master_key,
    derive,
    key_check,
    key_id,
)
from keystone_secrets.protocol import (
    Actor,
    AuditEvent,
    AuditFilter,
    Binding,
    Caller,
    Health,
    Permission,
    PermissionDenied,
    RekeyReport,
    SchemaMissing,
    Scope,
    SecretInUse,
    SecretMeta,
    SecretNotFound,
    SecretRef,
    SecretsError,
    SecretUnreadable,
    Subject,
    normalize_subject,
    validate_fields,
    validate_public,
    validate_purpose,
)

SCHEMA_VERSION = 1

SCHEMA_V1: tuple[str, ...] = (
    """
CREATE TABLE secret_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
""".strip(),
    """
CREATE TABLE secret_values (
    namespace  TEXT NOT NULL,
    scope      TEXT NOT NULL CHECK (scope IN (
        'platform','client','project','person','role','default'
    )),
    scope_id   TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    INTEGER NOT NULL CHECK (version >= 1),
    nonce      BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    key_id     TEXT NOT NULL,
    public     TEXT NOT NULL DEFAULT '{}' CHECK (
        json_valid(public) AND json_type(public) = 'object'
    ),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (namespace, scope, scope_id, name)
)
""".strip(),
    """
CREATE TABLE secret_bindings (
    namespace    TEXT NOT NULL,
    subject      TEXT NOT NULL,
    ref_scope    TEXT NOT NULL,
    ref_scope_id TEXT NOT NULL,
    ref_name     TEXT NOT NULL,
    position     INTEGER,
    created_at   TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    PRIMARY KEY (namespace, subject),
    UNIQUE (namespace, position),
    CHECK ((substr(subject, 1, 5) = 'role:') = (position IS NOT NULL)),
    FOREIGN KEY (namespace, ref_scope, ref_scope_id, ref_name)
        REFERENCES secret_values (namespace, scope, scope_id, name) ON DELETE RESTRICT
)
""".strip(),
    """
CREATE TABLE secret_audit (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    at              TEXT NOT NULL,
    event           TEXT NOT NULL CHECK (event IN (
        'put','use','delete','bind','unbind','denied','rekey'
    )),
    namespace       TEXT,
    ref             TEXT,
    service         TEXT NOT NULL,
    person_hash     TEXT,
    person_verified INTEGER NOT NULL DEFAULT 0 CHECK (person_verified IN (0, 1)),
    purpose         TEXT,
    outcome         TEXT NOT NULL CHECK (outcome IN ('ok','denied','error')),
    code            TEXT,
    count           INTEGER NOT NULL DEFAULT 1,
    detail          TEXT
)
""".strip(),
    "CREATE INDEX secret_audit_at ON secret_audit (at)",
    "CREATE INDEX secret_audit_ns_at ON secret_audit (namespace, at)",
)

MIGRATIONS: tuple[tuple[int, tuple[str, ...]], ...] = ((1, SCHEMA_V1),)

_BACKUPS_KEPT = 3
_BACKUP_NAME = re.compile(r"^.+\.backup-(\d+)-(\d+)\.(\d{8}T\d{6}Z)$")


class SchemaNewer(SecretsError):
    """The database schema is newer than this process and was left untouched."""

    def __init__(self, found: int, supported: int) -> None:
        self.found = found
        self.supported = supported
        super().__init__(f"schema version {found} is newer than supported version {supported}")


def sqlite_connect(path: Path) -> sqlite3.Connection:
    """Open `path`, creating it mode 0600.

    The file is created under umask 077. WAL is not enabled here: the caller
    turns it on only after `migrate` accepts the schema.
    """
    db_path = Path(path)
    previous = os.umask(0o077)
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
    finally:
        os.umask(previous)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def secure_files(path: Path) -> None:
    """Force mode 0600 on the database and its WAL sidecars, if they exist."""
    db_path = Path(path)
    for candidate in (db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")):
        if candidate.exists():
            os.chmod(candidate, 0o600)


def schema_version(conn: sqlite3.Connection) -> int:
    """Return `secret_meta.schema_version`, or 0 when the table or row is absent."""
    master = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'secret_meta'"
    ).fetchone()
    if master is None:
        return 0
    row = conn.execute("SELECT value FROM secret_meta WHERE key = 'schema_version'").fetchone()
    if row is None:
        return 0
    return int(row["value"])


def migrate(
    conn: sqlite3.Connection,
    path: Path,
    now: datetime,
    migrations: tuple[tuple[int, tuple[str, ...]], ...] = MIGRATIONS,
) -> int:
    """Apply pending migrations in one transaction. Return the schema version.

    A database newer than `migrations` raises `SchemaNewer` and is not modified.
    A non-empty database is copied beside `path` before the first new statement.
    At most three copies are kept.
    """
    _iso(now)
    conn.isolation_level = None
    numbered = tuple(sorted(migrations, key=lambda item: item[0]))
    supported = numbered[-1][0] if numbered else 0
    current = schema_version(conn)
    if current > supported:
        raise SchemaNewer(current, supported)
    pending = [(number, statements) for number, statements in numbered if number > current]
    if not pending:
        return current
    db_path = Path(path)
    if _non_empty(conn):
        _backup(conn, db_path, current, pending[-1][0], now)
    conn.execute("BEGIN IMMEDIATE")
    try:
        current = schema_version(conn)
        if current > supported:
            raise SchemaNewer(current, supported)
        pending = [(number, statements) for number, statements in numbered if number > current]
        for number, statements in pending:
            for statement in statements:
                conn.execute(statement)
            _set_version(conn, number)
        if pending:
            conn.execute(
                "INSERT OR IGNORE INTO secret_meta (key, value) VALUES ('created_at', ?)",
                (_iso(now),),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return schema_version(conn)


def _iso(dt: datetime) -> str:
    """Fixed-width UTC timestamp so lexicographic order matches time order."""
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        raise ValueError("datetime must be timezone-aware")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class LocalSqliteStore:
    """Async facade over one synchronous sqlite3 connection."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        path: Path,
        master_key: str,
        salt: bytes,
        key_state: str,
        current_key_id: str,
        secrets_key: bytes,
        audit_key: bytes,
        clock: Callable[[], datetime],
        keeper: ValueKeeper,
    ) -> None:
        self._conn = conn
        self._path = path
        self._lock = threading.Lock()
        # Taken on the event loop before a worker touches the connection, so
        # waiters do not occupy threads while a transaction is open.
        self._async_lock = asyncio.Lock()
        self._tx_owner = False
        self._master_key = master_key
        self._salt = salt
        self.key_state = key_state
        self._key_id = current_key_id
        self._secrets_key = secrets_key
        self._audit_key = audit_key
        self._clock = clock
        self._keeper = keeper

    @classmethod
    async def open(
        cls,
        *,
        master_key: str,
        path: str | Path,
        clock: Callable[[], datetime] | None = None,
        keeper: ValueKeeper | None = None,
    ) -> LocalSqliteStore:
        check_master_key(master_key)
        db_path = Path(path)
        tick = clock or (lambda: datetime.now(timezone.utc))

        def _open() -> tuple[Any, ...]:
            conn = sqlite_connect(db_path)
            try:
                migrate(conn, db_path, tick())
                _enable_wal(conn, db_path)
                salt, key_state, kid, secrets_key, audit_key = _ensure_key(conn, master_key)
                secure_files(db_path)
            except Exception:
                conn.close()
                raise
            return conn, salt, key_state, kid, secrets_key, audit_key

        opened = await anyio.to_thread.run_sync(_open)
        conn, salt, key_state, kid, secrets_key, audit_key = opened
        value_keeper = keeper or LocalKeeper(secrets_key=secrets_key, key_id=kid)
        return cls(
            conn,
            path=db_path,
            master_key=master_key,
            salt=salt,
            key_state=key_state,
            current_key_id=kid,
            secrets_key=secrets_key,
            audit_key=audit_key,
            clock=tick,
            keeper=value_keeper,
        )

    async def _run_sync(self, func: Callable[..., Any], /, *args: Any) -> Any:
        async with self._async_lock:
            return await anyio.to_thread.run_sync(func, *args)

    async def close(self) -> None:
        closer = getattr(self._keeper, "close", None)
        if closer is not None:
            await closer()
        await self._run_sync(self._close_sync)

    def _close_sync(self) -> None:
        with self._lock:
            self._conn.close()

    async def put(
        self,
        ref: SecretRef,
        fields: dict[str, str],
        *,
        actor: Actor,
        public: dict | None = None,
    ) -> SecretMeta:
        validate_fields(fields, public=public)
        public_json = None if public is None else json.dumps(public)
        record_key = ref.key()
        repair = self.key_state == "key_mismatch"

        async with self._async_lock:
            try:
                version = await anyio.to_thread.run_sync(self._put_begin_tx, ref)
                nonce, ciphertext = await self._seal_row(ref, version, fields)
                row_key = self._keeper.row_key_id()
                now = _iso(self._clock())
                detail = {"via": actor.via, "version": version}
                audit_mod.reject_detail(detail, set(fields.keys()), fields)
                pending_event = await anyio.to_thread.run_sync(
                    self._put_finish_tx,
                    ref,
                    record_key,
                    actor,
                    version,
                    nonce,
                    ciphertext,
                    row_key,
                    public_json,
                    now,
                    detail,
                    fields,
                    repair,
                )
            except BaseException:
                if self._tx_owner:
                    with anyio.CancelScope(shield=True):
                        await anyio.to_thread.run_sync(self._put_abort_tx)
                raise
        if repair:
            self.key_state = "ok"
        audit_mod.log_event(pending_event)
        meta = await self.meta(ref)
        if meta is None:
            raise SecretNotFound(ref.key())
        return meta

    def _put_begin_tx(self, ref: SecretRef) -> int:
        self._lock.acquire()
        self._tx_owner = True
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT version FROM secret_values "
                "WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?",
                (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
            ).fetchone()
            return 1 if row is None else int(row["version"]) + 1
        except Exception:
            try:
                self._conn.execute("ROLLBACK")
            finally:
                self._tx_owner = False
                self._lock.release()
                secure_files(self._path)
            raise

    def _put_abort_tx(self) -> None:
        if not self._tx_owner:
            return
        try:
            self._conn.execute("ROLLBACK")
        finally:
            self._tx_owner = False
            self._lock.release()
            secure_files(self._path)

    def _put_finish_tx(
        self,
        ref: SecretRef,
        record_key: str,
        actor: Actor,
        version: int,
        nonce: bytes,
        ciphertext: bytes,
        row_key: str,
        public_json: str | None,
        now: str,
        detail: dict,
        fields: dict[str, str],
        repair: bool,
    ) -> AuditEvent:
        if not self._tx_owner:
            raise RuntimeError("sqlite put finished without its transaction")
        try:
            self._conn.execute(
                """
                INSERT INTO secret_values (
                    namespace, scope, scope_id, name, version, nonce, ciphertext,
                    key_id, public, created_at, updated_at, updated_by
                ) VALUES (?,?,?,?,?,?,?,?,COALESCE(?, '{}'),?,?,?)
                ON CONFLICT (namespace, scope, scope_id, name) DO UPDATE SET
                    version = excluded.version,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    key_id = excluded.key_id,
                    public = COALESCE(?, secret_values.public),
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (
                    ref.namespace,
                    ref.scope.value,
                    ref.scope_id,
                    ref.name,
                    version,
                    nonce,
                    ciphertext,
                    row_key,
                    public_json,
                    now,
                    now,
                    actor.service,
                    public_json,
                ),
            )
            if repair:
                _write_key_check(self._conn, self._master_key, self._salt)
            event = _insert_audit(
                self._conn,
                self._audit_key,
                now=now,
                event="put",
                namespace=ref.namespace,
                ref=record_key,
                service=actor.service,
                person=actor.person,
                person_verified=actor.person_verified,
                outcome="ok",
                detail=detail,
                field_names=set(fields.keys()),
                field_values=fields,
            )
            self._conn.execute("COMMIT")
            return event
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        finally:
            self._tx_owner = False
            self._lock.release()
            secure_files(self._path)

    async def update_public(self, ref: SecretRef, public: dict, *, actor: Actor) -> SecretMeta:
        return await self._run_sync(self._update_public_sync, ref, public, actor)

    def _update_public_sync(self, ref: SecretRef, public: dict, actor: Actor) -> SecretMeta:
        validate_public(public)
        record_key = ref.key()
        with self._lock:

            def work() -> None:
                row = self._conn.execute(
                    "SELECT version FROM secret_values "
                    "WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?",
                    (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
                ).fetchone()
                if row is None:
                    raise SecretNotFound(record_key)
                version = int(row["version"])
                now = _iso(self._clock())
                self._conn.execute(
                    """
                    UPDATE secret_values
                    SET public = ?, updated_at = ?, updated_by = ?
                    WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?
                    """,
                    (
                        json.dumps(public),
                        now,
                        actor.service,
                        ref.namespace,
                        ref.scope.value,
                        ref.scope_id,
                        ref.name,
                    ),
                )
                detail = {"via": actor.via, "version": version, "public_only": True}
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="put",
                    namespace=ref.namespace,
                    ref=record_key,
                    service=actor.service,
                    person=actor.person,
                    person_verified=actor.person_verified,
                    outcome="ok",
                    detail=detail,
                    field_names=set(),
                )

            self._transact(work)
            audit_mod.log_event(self._pending_log)
            meta = self._meta_unlocked(ref)
            if meta is None:
                raise SecretNotFound(record_key)
            return meta

    async def meta(self, ref: SecretRef) -> SecretMeta | None:
        return await self._run_sync(self._meta_sync, ref)

    def _meta_sync(self, ref: SecretRef) -> SecretMeta | None:
        with self._lock:
            return self._meta_unlocked(ref)

    def _meta_unlocked(self, ref: SecretRef) -> SecretMeta | None:
        row = self._conn.execute(
            "SELECT * FROM secret_values "
            "WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?",
            (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
        ).fetchone()
        if row is None:
            return None
        return _row_to_meta(ref, row, self._keeper)

    async def list(
        self,
        namespace: str,
        scope: Scope | None = None,
        scope_id: str | None = None,
    ) -> list[SecretMeta]:
        return await self._run_sync(self._list_sync, namespace, scope, scope_id)

    def _list_sync(
        self,
        namespace: str,
        scope: Scope | None,
        scope_id: str | None,
    ) -> list[SecretMeta]:
        clauses = ["namespace = ?"]
        params: list[Any] = [namespace]
        if scope is not None:
            clauses.append("scope = ?")
            params.append(scope.value)
        if scope_id is not None:
            clauses.append("scope_id = ?")
            params.append(scope_id)
        sql = "SELECT * FROM secret_values WHERE " + " AND ".join(clauses) + " ORDER BY name"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            result: list[SecretMeta] = []
            for row in rows:
                ref = SecretRef(
                    namespace=row["namespace"],
                    scope=Scope(row["scope"]),
                    scope_id=row["scope_id"],
                    name=row["name"],
                )
                result.append(_row_to_meta(ref, row, self._keeper))
            return result

    async def delete(self, ref: SecretRef, *, actor: Actor) -> None:
        await self._run_sync(self._delete_sync, ref, actor)
        await self._keeper.forget(ref)

    def _delete_sync(self, ref: SecretRef, actor: Actor) -> None:
        record_key = ref.key()
        with self._lock:

            def work() -> None:
                bound = self._conn.execute(
                    "SELECT subject FROM secret_bindings WHERE namespace = ? "
                    "AND ref_scope = ? AND ref_scope_id = ? AND ref_name = ?",
                    (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
                ).fetchall()
                if bound:
                    raise SecretInUse([row["subject"] for row in bound])
                cur = self._conn.execute(
                    "DELETE FROM secret_values WHERE namespace = ? AND scope = ? "
                    "AND scope_id = ? AND name = ?",
                    (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
                )
                if cur.rowcount == 0:
                    raise SecretNotFound(record_key)
                now = _iso(self._clock())
                detail = {"via": actor.via}
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="delete",
                    namespace=ref.namespace,
                    ref=record_key,
                    service=actor.service,
                    person=actor.person,
                    person_verified=actor.person_verified,
                    outcome="ok",
                    detail=detail,
                    field_names=set(),
                )

            self._transact(work)
            audit_mod.log_event(self._pending_log)

    async def bind(
        self,
        namespace: str,
        subject: Subject,
        ref: SecretRef,
        *,
        actor: Actor,
        position: int | None = None,
    ) -> Binding:
        return await self._run_sync(self._bind_sync, namespace, subject, ref, actor, position)

    def _bind_sync(
        self,
        namespace: str,
        subject: Subject,
        ref: SecretRef,
        actor: Actor,
        position: int | None,
    ) -> Binding:
        normalized = normalize_subject(subject.value)
        if position is not None and (normalized == "default" or normalized.startswith("user:")):
            raise ValueError("position is only valid for a role binding")
        if position is not None and position < 1:
            raise ValueError("position must be 1 or greater")
        if ref.namespace != namespace:
            raise ValueError("ref belongs to another namespace")
        with self._lock:

            def work() -> None:
                if not _value_exists(self._conn, ref):
                    raise SecretNotFound(ref.key())
                now = _iso(self._clock())
                if not normalized.startswith("role:"):
                    self._conn.execute(
                        """
                        INSERT INTO secret_bindings (
                            namespace, subject, ref_scope, ref_scope_id, ref_name,
                            position, created_at, created_by
                        ) VALUES (?,?,?,?,?,NULL,?,?)
                        ON CONFLICT (namespace, subject) DO UPDATE SET
                            ref_scope = excluded.ref_scope,
                            ref_scope_id = excluded.ref_scope_id,
                            ref_name = excluded.ref_name,
                            created_at = excluded.created_at,
                            created_by = excluded.created_by
                        """,
                        (
                            namespace,
                            normalized,
                            ref.scope.value,
                            ref.scope_id,
                            ref.name,
                            now,
                            actor.service,
                        ),
                    )
                else:
                    _bind_role(
                        self._conn,
                        namespace,
                        normalized,
                        ref,
                        position,
                        now,
                        actor.service,
                    )
                detail = {"via": actor.via}
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="bind",
                    namespace=namespace,
                    ref=ref.key(),
                    service=actor.service,
                    person=actor.person,
                    person_verified=actor.person_verified,
                    outcome="ok",
                    detail=detail,
                    field_names=set(),
                )

            self._transact(work)
            audit_mod.log_event(self._pending_log)
            for item in self._bindings_unlocked(namespace):
                if item.subject == normalized:
                    return item
        raise RuntimeError("binding not found after insert")

    async def bind_roles(
        self,
        namespace: str,
        ordered: Sequence[tuple[str, SecretRef]],
        *,
        actor: Actor,
    ) -> list[Binding]:
        return await self._run_sync(self._bind_roles_sync, namespace, ordered, actor)

    def _bind_roles_sync(
        self,
        namespace: str,
        ordered: Sequence[tuple[str, SecretRef]],
        actor: Actor,
    ) -> list[Binding]:
        normalized = _normalize_role_bindings(namespace, ordered)
        with self._lock:

            def work() -> None:
                for _subject, ref in normalized:
                    if not _value_exists(self._conn, ref):
                        raise SecretNotFound(ref.key())
                now = _iso(self._clock())
                self._conn.execute(
                    "DELETE FROM secret_bindings WHERE namespace = ? AND position IS NOT NULL",
                    (namespace,),
                )
                for position, (subject, ref) in enumerate(normalized, start=1):
                    self._conn.execute(
                        """
                        INSERT INTO secret_bindings (
                            namespace, subject, ref_scope, ref_scope_id, ref_name,
                            position, created_at, created_by
                        ) VALUES (?,?,?,?,?,?,?,?)
                        """,
                        (
                            namespace,
                            subject,
                            ref.scope.value,
                            ref.scope_id,
                            ref.name,
                            position,
                            now,
                            actor.service,
                        ),
                    )
                detail = {"via": actor.via, "roles": len(normalized)}
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="bind",
                    namespace=namespace,
                    ref=None,
                    service=actor.service,
                    person=actor.person,
                    person_verified=actor.person_verified,
                    outcome="ok",
                    detail=detail,
                    field_names=set(),
                )

            self._transact(work)
            audit_mod.log_event(self._pending_log)
            return [
                item for item in self._bindings_unlocked(namespace) if item.position is not None
            ]

    async def unbind(self, namespace: str, subject: Subject, *, actor: Actor) -> None:
        await self._run_sync(self._unbind_sync, namespace, subject, actor)

    def _unbind_sync(self, namespace: str, subject: Subject, actor: Actor) -> None:
        normalized = normalize_subject(subject.value)
        with self._lock:

            def work() -> None:
                row = self._conn.execute(
                    "SELECT ref_name, ref_scope, ref_scope_id FROM secret_bindings "
                    "WHERE namespace = ? AND subject = ?",
                    (namespace, normalized),
                ).fetchone()
                if row is None:
                    raise SecretNotFound(f"binding {normalized}")
                if normalized.startswith("role:"):
                    _rewrite_roles_after_remove(self._conn, namespace, normalized)
                else:
                    self._conn.execute(
                        "DELETE FROM secret_bindings WHERE namespace = ? AND subject = ?",
                        (namespace, normalized),
                    )
                ref_key = SecretRef(
                    namespace,
                    Scope(row["ref_scope"]),
                    row["ref_scope_id"],
                    row["ref_name"],
                ).key()
                now = _iso(self._clock())
                detail = {"via": actor.via}
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="unbind",
                    namespace=namespace,
                    ref=ref_key,
                    service=actor.service,
                    person=actor.person,
                    person_verified=actor.person_verified,
                    outcome="ok",
                    detail=detail,
                    field_names=set(),
                )

            self._transact(work)
            audit_mod.log_event(self._pending_log)

    async def bindings(self, namespace: str) -> list[Binding]:
        return await self._run_sync(self._bindings_sync, namespace)

    def _bindings_sync(self, namespace: str) -> list[Binding]:
        with self._lock:
            return self._bindings_unlocked(namespace)

    def _bindings_unlocked(self, namespace: str) -> list[Binding]:
        rows = self._conn.execute(
            "SELECT * FROM secret_bindings WHERE namespace = ? "
            "ORDER BY COALESCE(position, 1000000), subject",
            (namespace,),
        ).fetchall()
        return [_binding_from_row(row) for row in rows]

    async def resolve(
        self,
        namespace: str,
        *,
        sub: str,
        roles: Sequence[str],
    ) -> SecretRef | None:
        return await self._run_sync(self._resolve_sync, namespace, sub, tuple(roles))

    def _resolve_sync(self, namespace: str, sub: str, roles: tuple[str, ...]) -> SecretRef | None:
        role_names = {_role_name(role) for role in roles}
        user_subject = "user:" + sub.lower()
        with self._lock:
            user_row = self._conn.execute(
                "SELECT * FROM secret_bindings WHERE namespace = ? AND subject = ?",
                (namespace, user_subject),
            ).fetchone()
            if user_row is not None:
                ref = _ref_from_binding_row(user_row)
                if _value_exists(self._conn, ref):
                    return ref
                return None
            role_rows = self._conn.execute(
                "SELECT * FROM secret_bindings WHERE namespace = ? AND position IS NOT NULL "
                "ORDER BY position",
                (namespace,),
            ).fetchall()
            for row in role_rows:
                if _role_name(row["subject"]) not in role_names:
                    continue
                ref = _ref_from_binding_row(row)
                if _value_exists(self._conn, ref):
                    return ref
            default_row = self._conn.execute(
                "SELECT * FROM secret_bindings WHERE namespace = ? AND subject = 'default'",
                (namespace,),
            ).fetchone()
            if default_row is None:
                return None
            ref = _ref_from_binding_row(default_row)
            if _value_exists(self._conn, ref):
                return ref
        return None

    async def use(
        self,
        ref: SecretRef,
        *,
        purpose: str,
        caller: Caller,
        on_behalf_of: str | None,
        on_behalf_verified: bool = False,
    ) -> dict[str, str]:
        row, error_code = await self._run_sync(
            self._use_load_row,
            ref,
            purpose,
            caller,
            on_behalf_of,
            on_behalf_verified,
        )
        if error_code == "permission":
            raise PermissionDenied()
        if error_code == "not_found":
            raise SecretNotFound(ref.key())
        if error_code == "needs_reentry":
            raise SecretUnreadable()
        assert row is not None
        try:
            values = await self._open_row(ref, row)
        except SecretUnreadable:
            await self._run_sync(
                self._use_audit_error,
                ref,
                caller,
                on_behalf_of,
                on_behalf_verified,
                purpose,
                "needs_reentry",
            )
            raise
        await self._run_sync(
            self._use_audit_ok,
            ref,
            caller,
            on_behalf_of,
            on_behalf_verified,
            purpose,
        )
        return values

    def _use_load_row(
        self,
        ref: SecretRef,
        purpose: str,
        caller: Caller,
        on_behalf_of: str | None,
        on_behalf_verified: bool,
    ) -> tuple[Any | None, str | None]:
        verified = _verified_flag(on_behalf_of, on_behalf_verified)
        record_key = ref.key()
        with self._lock:
            if not caller.allows(ref.namespace, Permission.USE):
                now = _iso(self._clock())

                def denied() -> None:
                    self._pending_log = _insert_audit(
                        self._conn,
                        self._audit_key,
                        now=now,
                        event="denied",
                        namespace=ref.namespace,
                        ref=record_key,
                        service=caller.service,
                        person=on_behalf_of,
                        person_verified=verified,
                        purpose=purpose,
                        outcome="denied",
                        code="permission",
                        field_names=set(),
                    )

                self._transact(denied)
                audit_mod.log_event(self._pending_log)
                return None, "permission"
            validate_purpose(purpose)
            row = self._conn.execute(
                "SELECT version, nonce, ciphertext, key_id FROM secret_values "
                "WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?",
                (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
            ).fetchone()
            if row is None:
                self._audit_use_error(
                    ref, record_key, caller, on_behalf_of, verified, purpose, "not_found"
                )
                return None, "not_found"
            if not self._keeper.readable(row["key_id"]):
                self._audit_use_error(
                    ref, record_key, caller, on_behalf_of, verified, purpose, "needs_reentry"
                )
                return None, "needs_reentry"
            return row, None

    def _use_audit_error(
        self,
        ref: SecretRef,
        caller: Caller,
        on_behalf_of: str | None,
        on_behalf_verified: bool,
        purpose: str,
        code: str,
    ) -> None:
        verified = _verified_flag(on_behalf_of, on_behalf_verified)
        self._audit_use_error(ref, ref.key(), caller, on_behalf_of, verified, purpose, code)

    def _use_audit_ok(
        self,
        ref: SecretRef,
        caller: Caller,
        on_behalf_of: str | None,
        on_behalf_verified: bool,
        purpose: str,
    ) -> None:
        verified = _verified_flag(on_behalf_of, on_behalf_verified)
        record_key = ref.key()
        now = _iso(self._clock())
        phash = audit_mod.person_hash(self._audit_key, on_behalf_of)
        with self._lock:

            def ok() -> None:
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="use",
                    namespace=ref.namespace,
                    ref=record_key,
                    service=caller.service,
                    person=on_behalf_of,
                    person_verified=verified,
                    purpose=purpose,
                    outcome="ok",
                    field_names=set(),
                    person_hash_override=phash,
                )

            self._transact(ok)
            audit_mod.log_event(self._pending_log)

    def _audit_use_error(
        self,
        ref: SecretRef,
        record_key: str,
        caller: Caller,
        on_behalf_of: str | None,
        verified: bool,
        purpose: str,
        code: str,
    ) -> None:
        now = _iso(self._clock())

        def work() -> None:
            self._pending_log = _insert_audit(
                self._conn,
                self._audit_key,
                now=now,
                event="use",
                namespace=ref.namespace,
                ref=record_key,
                service=caller.service,
                person=on_behalf_of,
                person_verified=verified,
                purpose=purpose,
                outcome="error",
                code=code,
                field_names=set(),
            )

        self._transact(work)
        audit_mod.log_event(self._pending_log)

    async def audit(self, filter: AuditFilter) -> list[AuditEvent]:
        return await self._run_sync(self._audit_sync, filter)

    def _audit_sync(self, filter: AuditFilter) -> list[AuditEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if filter.namespace is not None:
            clauses.append("namespace = ?")
            params.append(filter.namespace)
        if filter.ref is not None:
            clauses.append("ref = ?")
            params.append(filter.ref)
        if filter.event is not None:
            clauses.append("event = ?")
            params.append(filter.event)
        if filter.since is not None:
            clauses.append("at >= ?")
            params.append(_iso(filter.since))
        params.append(int(filter.limit))
        sql = "SELECT * FROM secret_audit"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [_audit_from_row(row) for row in rows]

    async def health(self) -> Health:
        keeper_health = await self._keeper.health()
        sync_health = await self._run_sync(self._health_without_keeper)
        if keeper_health == "unavailable":
            status = "unavailable"
        elif self.key_state == "key_mismatch":
            status = "degraded"
        else:
            status = "ok"
        backend = "vault" if self._keeper.name == "vault" else "local-sqlite"
        return Health(
            status=status,
            key=self.key_state,
            backend=backend,
            schema_version=sync_health,
            library_version=__version__,
        )

    def _health_without_keeper(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM secret_meta WHERE key = 'schema_version'"
            ).fetchone()
            return int(row["value"]) if row is not None else SCHEMA_VERSION

    async def rekey(self, old_key: str) -> RekeyReport:
        if not self._keeper.reseals:
            return await self._rekey_no_reseal(old_key)
        return await self._rekey_reseal(old_key)

    async def _rekey_no_reseal(self, old_key: str) -> RekeyReport:
        check_master_key(old_key)

        def work() -> RekeyReport:
            with self._lock:
                now = _iso(self._clock())
                already = self._conn.execute("SELECT count(*) FROM secret_values").fetchone()[0]

                def txn() -> None:
                    _write_key_check(self._conn, self._master_key, self._salt)
                    detail = {"resealed": 0, "unreadable": 0, "keeper": self._keeper.name}
                    self._pending_log = _insert_audit(
                        self._conn,
                        self._audit_key,
                        now=now,
                        event="rekey",
                        namespace=None,
                        ref=None,
                        service="keystone-secrets",
                        person=None,
                        person_verified=False,
                        outcome="ok",
                        detail=detail,
                        field_names=set(),
                    )

                self._transact(txn)
                audit_mod.log_event(self._pending_log)
                self.key_state = "ok"
                return RekeyReport(resealed=0, already_current=int(already), unreadable=0)

        return await self._run_sync(work)

    async def _rekey_reseal(self, old_key: str) -> RekeyReport:
        check_master_key(old_key)
        old_secrets = derive(old_key, self._salt, INFO_VALUES)
        rows = await self._run_sync(self._fetch_all_value_rows)
        resealed = 0
        already = 0
        unreadable = 0
        updates: list[tuple[bytes, bytes, SecretRef, int]] = []
        for row in rows:
            if row["key_id"] == self._keeper.row_key_id():
                already += 1
                continue
            ref = SecretRef(
                row["namespace"],
                Scope(row["scope"]),
                row["scope_id"],
                row["name"],
            )
            try:
                values = await self._open_row(ref, row, values_key=old_secrets)
            except SecretUnreadable:
                unreadable += 1
                continue
            nonce, ciphertext = await self._seal_row(ref, int(row["version"]), values)
            updates.append((nonce, ciphertext, ref, int(row["version"])))
            resealed += 1
        return await self._run_sync(self._finish_rekey_sync, resealed, already, unreadable, updates)

    def _fetch_all_value_rows(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(
                "SELECT namespace, scope, scope_id, name, version, nonce, ciphertext, key_id "
                "FROM secret_values"
            ).fetchall()

    def _finish_rekey_sync(
        self,
        resealed: int,
        already: int,
        unreadable: int,
        updates: list[tuple[bytes, bytes, SecretRef, int]],
    ) -> RekeyReport:
        with self._lock:
            now = _iso(self._clock())

            def work() -> None:
                row_key = self._keeper.row_key_id()
                for nonce, ciphertext, ref, _version in updates:
                    self._conn.execute(
                        "UPDATE secret_values SET nonce = ?, ciphertext = ?, key_id = ? "
                        "WHERE namespace = ? AND scope = ? AND scope_id = ? AND name = ?",
                        (
                            nonce,
                            ciphertext,
                            row_key,
                            ref.namespace,
                            ref.scope.value,
                            ref.scope_id,
                            ref.name,
                        ),
                    )
                _write_key_check(self._conn, self._master_key, self._salt)
                detail = {"resealed": resealed, "unreadable": unreadable}
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="rekey",
                    namespace=None,
                    ref=None,
                    service="keystone-secrets",
                    person=None,
                    person_verified=False,
                    outcome="ok",
                    detail=detail,
                    field_names=set(),
                )

            self._transact(work)
            self.key_state = "ok"
            audit_mod.log_event(self._pending_log)
        return RekeyReport(resealed=resealed, already_current=already, unreadable=unreadable)

    async def purge_audit(self, older_than: datetime) -> int:
        return await self._run_sync(self._purge_sync, older_than)

    def _purge_sync(self, older_than: datetime) -> int:
        cutoff = _iso(older_than)
        with self._lock:

            def work() -> int:
                cur = self._conn.execute("DELETE FROM secret_audit WHERE at < ?", (cutoff,))
                return int(cur.rowcount)

            deleted = self._transact(work)
        audit_mod.logger.info(
            "%s",
            json.dumps(
                {"deleted": deleted, "event": "purge_audit", "older_than": older_than.isoformat()},
                sort_keys=True,
            ),
        )
        return deleted

    async def record_denied(
        self,
        *,
        namespace: str,
        ref: str | None,
        service: str,
        code: str,
        purpose: str | None = None,
        person: str | None = None,
        person_verified: bool = False,
    ) -> None:
        await self._run_sync(
            self._record_denied_sync,
            namespace,
            ref,
            service,
            code,
            purpose,
            person,
            person_verified,
        )

    def _record_denied_sync(
        self,
        namespace: str,
        ref: str | None,
        service: str,
        code: str,
        purpose: str | None,
        person: str | None,
        person_verified: bool,
    ) -> None:
        with self._lock:
            now = _iso(self._clock())

            def work() -> None:
                self._pending_log = _insert_audit(
                    self._conn,
                    self._audit_key,
                    now=now,
                    event="denied",
                    namespace=namespace,
                    ref=ref,
                    service=service,
                    person=person,
                    person_verified=person_verified,
                    purpose=purpose,
                    outcome="denied",
                    code=code,
                    field_names=set(),
                )

            self._transact(work)
            audit_mod.log_event(self._pending_log)

    async def _seal_row(
        self, ref: SecretRef, version: int, fields: dict[str, str]
    ) -> tuple[bytes, bytes]:
        return await self._keeper.seal(ref, version, fields)

    async def _open_row(
        self, ref: SecretRef, row: Any, *, values_key: bytes | None = None
    ) -> dict[str, str]:
        return await self._keeper.open(
            ref,
            int(row["version"]),
            bytes(row["nonce"]),
            bytes(row["ciphertext"]),
            values_key=values_key,
        )

    def _transact(self, fn: Callable[[], Any]) -> Any:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn()
                self._conn.execute("COMMIT")
                return result
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        finally:
            secure_files(self._path)


def _enable_wal(conn: sqlite3.Connection, path: Path) -> None:
    previous = os.umask(0o077)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    finally:
        os.umask(previous)
    secure_files(path)


def _ensure_key(conn: sqlite3.Connection, master_key: str) -> tuple[bytes, str, str, bytes, bytes]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        fresh = os.urandom(16).hex()
        conn.execute(
            "INSERT OR IGNORE INTO secret_meta (key, value) VALUES ('store_salt', ?)",
            (fresh,),
        )
        inserted = conn.execute("SELECT changes()").fetchone()[0] == 1
        if inserted:
            conn.execute(
                "INSERT OR IGNORE INTO secret_meta (key, value) VALUES ('key_check', ?)",
                (key_check(master_key, bytes.fromhex(fresh)),),
            )
        row = conn.execute("SELECT value FROM secret_meta WHERE key = 'store_salt'").fetchone()
        if row is None:
            raise SchemaMissing("secret store metadata is not initialized")
        salt = bytes.fromhex(row["value"])
        expected = key_check(master_key, salt)
        stored_row = conn.execute(
            "SELECT value FROM secret_meta WHERE key = 'key_check'"
        ).fetchone()
        stored = "" if stored_row is None else str(stored_row["value"])
        if len(expected) == len(stored) and hmac.compare_digest(expected, stored):
            key_state = "ok"
        else:
            key_state = "key_mismatch"
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    kid = key_id(expected)
    secrets_key = derive(master_key, salt, INFO_VALUES)
    audit_key = derive(master_key, salt, INFO_AUDIT_SUB)
    return salt, key_state, kid, secrets_key, audit_key


def _write_key_check(conn: sqlite3.Connection, master_key: str, salt: bytes) -> None:
    check = key_check(master_key, salt)
    conn.execute(
        "INSERT INTO secret_meta (key, value) VALUES ('key_check', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (check,),
    )


def _row_to_meta(ref: SecretRef, row: sqlite3.Row, keeper: ValueKeeper) -> SecretMeta:
    public = row["public"]
    if isinstance(public, str):
        public = json.loads(public)
    return SecretMeta(
        ref=ref,
        version=int(row["version"]),
        state="ready" if keeper.readable(row["key_id"]) else "needs_reentry",
        public=public,
        created_at=_parse_iso(row["created_at"]),
        updated_at=_parse_iso(row["updated_at"]),
        updated_by=row["updated_by"],
    )


def _binding_from_row(row: sqlite3.Row) -> Binding:
    return Binding(
        namespace=row["namespace"],
        subject=row["subject"],
        ref=_ref_from_binding_row(row),
        position=None if row["position"] is None else int(row["position"]),
        created_at=_parse_iso(row["created_at"]),
        created_by=row["created_by"],
    )


def _ref_from_binding_row(row: sqlite3.Row) -> SecretRef:
    return SecretRef(
        row["namespace"],
        Scope(row["ref_scope"]),
        row["ref_scope_id"],
        row["ref_name"],
    )


def _value_exists(conn: sqlite3.Connection, ref: SecretRef) -> bool:
    row = conn.execute(
        "SELECT 1 FROM secret_values WHERE namespace = ? AND scope = ? "
        "AND scope_id = ? AND name = ?",
        (ref.namespace, ref.scope.value, ref.scope_id, ref.name),
    ).fetchone()
    return row is not None


def _role_name(subject: str) -> str:
    return subject.split(":", 1)[1] if subject.startswith("role:") else subject


def _verified_flag(on_behalf_of: str | None, on_behalf_verified: bool) -> bool:
    return bool(on_behalf_verified) and on_behalf_of is not None


def _normalize_role_bindings(
    namespace: str, ordered: Sequence[tuple[str, SecretRef]]
) -> list[tuple[str, SecretRef]]:
    normalized: list[tuple[str, SecretRef]] = []
    seen: set[str] = set()
    for subject, ref in ordered:
        name = normalize_subject(subject)
        if not name.startswith("role:"):
            raise ValueError("bind_roles accepts only role subjects")
        if name in seen:
            raise ValueError("duplicate role")
        seen.add(name)
        if ref.namespace != namespace:
            raise ValueError("ref belongs to another namespace")
        normalized.append((name, ref))
    return normalized


def _bind_role(
    conn: sqlite3.Connection,
    namespace: str,
    subject: str,
    ref: SecretRef,
    position: int | None,
    now: str,
    by: str,
) -> int:
    # SQLite cannot defer UNIQUE (namespace, position). Park rows on negative
    # positions, then write the final order, so two rows never share one.
    rows = conn.execute(
        "SELECT subject, ref_scope, ref_scope_id, ref_name, position, created_at, created_by "
        "FROM secret_bindings WHERE namespace = ? AND position IS NOT NULL ORDER BY position",
        (namespace,),
    ).fetchall()
    existing = {row["subject"]: row for row in rows}
    ordered: list[tuple[str, SecretRef]] = []
    for row in rows:
        if row["subject"] == subject:
            continue
        ordered.append(
            (
                row["subject"],
                SecretRef(namespace, Scope(row["ref_scope"]), row["ref_scope_id"], row["ref_name"]),
            )
        )
    if subject in existing and position is None:
        place = int(existing[subject]["position"]) - 1
    elif position is None or position > len(ordered) + 1:
        place = len(ordered)
    else:
        place = position - 1
    ordered.insert(place, (subject, ref))
    for idx, (subj, bound_ref) in enumerate(ordered, start=1):
        if subj in existing:
            conn.execute(
                """
                UPDATE secret_bindings SET
                    ref_scope = ?,
                    ref_scope_id = ?,
                    ref_name = ?,
                    position = ?
                WHERE namespace = ? AND subject = ?
                """,
                (
                    bound_ref.scope.value,
                    bound_ref.scope_id,
                    bound_ref.name,
                    -idx,
                    namespace,
                    subj,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO secret_bindings (
                    namespace, subject, ref_scope, ref_scope_id, ref_name,
                    position, created_at, created_by
                ) VALUES (?,?,?,?,?,?,?,?)
                """,
                (
                    namespace,
                    subj,
                    bound_ref.scope.value,
                    bound_ref.scope_id,
                    bound_ref.name,
                    -idx,
                    now,
                    by,
                ),
            )
    for idx, (subj, _bound) in enumerate(ordered, start=1):
        conn.execute(
            "UPDATE secret_bindings SET position = ? WHERE namespace = ? AND subject = ?",
            (idx, namespace, subj),
        )
    return place + 1


def _rewrite_roles_after_remove(conn: sqlite3.Connection, namespace: str, removed: str) -> None:
    conn.execute(
        "DELETE FROM secret_bindings WHERE namespace = ? AND subject = ?",
        (namespace, removed),
    )
    rows = conn.execute(
        "SELECT subject FROM secret_bindings WHERE namespace = ? AND position IS NOT NULL "
        "ORDER BY position",
        (namespace,),
    ).fetchall()
    for idx, row in enumerate(rows, start=1):
        conn.execute(
            "UPDATE secret_bindings SET position = ? WHERE namespace = ? AND subject = ?",
            (-idx, namespace, row["subject"]),
        )
    for idx, row in enumerate(rows, start=1):
        conn.execute(
            "UPDATE secret_bindings SET position = ? WHERE namespace = ? AND subject = ?",
            (idx, namespace, row["subject"]),
        )


def _insert_audit(
    conn: sqlite3.Connection,
    audit_key: bytes,
    *,
    now: str,
    event: str,
    namespace: str | None,
    ref: str | None,
    service: str,
    person: str | None,
    person_verified: bool,
    purpose: str | None = None,
    outcome: str,
    code: str | None = None,
    detail: dict | None = None,
    field_names: set[str],
    field_values: dict[str, str] | None = None,
    person_hash_override: str | None = None,
) -> AuditEvent:
    audit_mod.reject_detail(detail, field_names, field_values)
    phash = person_hash_override
    if phash is None and person is not None:
        phash = audit_mod.person_hash(audit_key, person)
    cur = conn.execute(
        """
        INSERT INTO secret_audit (
            at, event, namespace, ref, service, person_hash, person_verified,
            purpose, outcome, code, count, detail
        ) VALUES (?,?,?,?,?,?,?,?,?,?,1,?)
        """,
        (
            now,
            event,
            namespace,
            ref,
            service,
            phash,
            1 if person_verified else 0,
            purpose,
            outcome,
            code,
            None if detail is None else json.dumps(detail),
        ),
    )
    return AuditEvent(
        id=int(cur.lastrowid or 0),
        at=_parse_iso(now),
        event=event,
        namespace=namespace,
        ref=ref,
        service=service,
        person_hash=phash,
        person_verified=person_verified,
        purpose=purpose,
        outcome=outcome,
        code=code,
        count=1,
        detail=detail,
    )


def _audit_from_row(row: sqlite3.Row) -> AuditEvent:
    detail = row["detail"]
    if isinstance(detail, str):
        detail = json.loads(detail)
    return AuditEvent(
        id=int(row["id"]),
        at=_parse_iso(row["at"]),
        event=row["event"],
        namespace=row["namespace"],
        ref=row["ref"],
        service=row["service"],
        person_hash=row["person_hash"],
        person_verified=bool(row["person_verified"]),
        purpose=row["purpose"],
        outcome=row["outcome"],
        code=row["code"],
        count=int(row["count"]),
        detail=detail,
    )


def _set_version(conn: sqlite3.Connection, version: int) -> None:
    conn.execute(
        "INSERT INTO secret_meta (key, value) VALUES ('schema_version', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(version),),
    )


def _non_empty(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchone()
    return row is not None


def _backup(
    conn: sqlite3.Connection, path: Path, from_version: int, to_version: int, now: datetime
) -> None:
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = path.parent / f"{path.name}.backup-{from_version}-{to_version}.{stamp}"
    previous = os.umask(0o077)
    try:
        target = sqlite3.connect(dest)
        try:
            conn.backup(target)
        finally:
            target.close()
        os.chmod(dest, 0o600)
    finally:
        os.umask(previous)
    _prune_backups(path)


def _prune_backups(path: Path) -> None:
    prefix = f"{path.name}.backup-"
    copies: list[tuple[str, Path]] = []
    for candidate in path.parent.iterdir():
        if not candidate.is_file() or not candidate.name.startswith(prefix):
            continue
        match = _BACKUP_NAME.match(candidate.name)
        if match is None:
            continue
        copies.append((match.group(3), candidate))
    copies.sort()
    while len(copies) > _BACKUPS_KEPT:
        copies.pop(0)[1].unlink()
