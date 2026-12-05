"""CLI: rekey, put, schema install, audit purge."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from keystone_secrets.backends.local_postgres import install_schema
from keystone_secrets.factory import open_store
from keystone_secrets.protocol import (
    Actor,
    InvalidFields,
    InvalidRef,
    KeyTooShort,
    SchemaMissing,
    Scope,
    SecretRef,
    SecretsError,
)


def main() -> None:
    raise SystemExit(asyncio.run(_amain()))


async def _amain() -> int:
    common = _common_parser()
    parser = argparse.ArgumentParser(prog="keystone-secrets", parents=[common])
    sub = parser.add_subparsers(dest="command", required=True)

    rekey_p = sub.add_parser(
        "rekey", parents=[common], help="Re-seal secrets with a new master key"
    )
    rekey_p.add_argument(
        "--old-key-file",
        required=True,
        help="Path to file with the previous master key, or - for stdin",
    )

    put_p = sub.add_parser("put", parents=[common], help="Write a secret without echoing values")
    put_p.add_argument("namespace")
    put_p.add_argument("scope")
    put_p.add_argument("scope_id")
    put_p.add_argument("name")
    put_p.add_argument("--from-file", help="JSON object of field names to string values")
    put_p.add_argument("--value-file", help="Single field value from a private file")
    put_p.add_argument("--field", default="value", help="Field name for --value-file")

    schema = sub.add_parser("schema", parents=[common], help="Schema maintenance")
    schema_sub = schema.add_subparsers(dest="schema_cmd", required=True)
    schema_sub.add_parser("install", parents=[common], help="Install the store schema when absent")

    audit = sub.add_parser("audit", parents=[common], help="Audit log maintenance")
    audit_sub = audit.add_subparsers(dest="audit_cmd", required=True)
    purge = audit_sub.add_parser(
        "purge", parents=[common], help="Delete audit rows older than N days"
    )
    purge.add_argument("--days", required=True, type=int)

    args = parser.parse_args()
    if args.command == "schema":
        if args.schema_cmd == "install":
            return await _cmd_schema_install(args)
        return 2
    if args.command == "audit" and args.audit_cmd == "purge" and args.days < 1:
        print("--days must be an integer >= 1", file=sys.stderr)
        return 2

    try:
        master_key = _master_key(getattr(args, "key_file", None))
    except (_CliError, KeyTooShort) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        store = await _open_store(args, master_key)
    except _CliError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (SchemaMissing, SecretsError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    try:
        if args.command == "rekey":
            return await _cmd_rekey(store, args.old_key_file)
        if args.command == "put":
            return await _cmd_put(store, args)
        if args.command == "audit" and args.audit_cmd == "purge":
            return await _cmd_audit_purge(store, args.days)
    finally:
        await store.close()
    return 1


async def _cmd_schema_install(args: argparse.Namespace) -> int:
    backend = _backend_name(args)
    if backend == "local-sqlite":
        return _install_sqlite(args)
    if backend != "local-postgres":
        print(f"unknown backend: {backend}", file=sys.stderr)
        return 2
    dsn = _database_url(args)
    if not dsn:
        print("SECRETS_DATABASE_URL is required", file=sys.stderr)
        return 2
    import asyncpg

    conn = await asyncpg.connect(dsn)
    try:
        installed = await install_schema(conn)
    finally:
        await conn.close()
    print("installed" if installed else "already present")
    return 0


def _install_sqlite(args: argparse.Namespace) -> int:
    path = _sqlite_path(args)
    if not path:
        print("SECRETS_SQLITE_PATH is required", file=sys.stderr)
        return 2
    from keystone_secrets.backends.local_sqlite import (
        migrate,
        schema_version,
        secure_files,
        sqlite_connect,
    )

    db_path = Path(path)
    conn = sqlite_connect(db_path)
    try:
        before = schema_version(conn)
        after = migrate(conn, db_path, datetime.now(timezone.utc))
        secure_files(db_path)
    finally:
        conn.close()
    print("installed" if after > before else "already present")
    return 0


async def _cmd_rekey(store: object, old_key_path: str) -> int:
    try:
        old_key = _read_private_file(old_key_path).strip("\n")
        report = await store.rekey(old_key)  # type: ignore[attr-defined]
    except (_CliError, KeyTooShort, SecretsError) as exc:
        print(str(exc), file=sys.stderr)
        return 2 if isinstance(exc, _CliError) else 1
    print(
        f"resealed={report.resealed}, "
        f"already_current={report.already_current}, unreadable={report.unreadable}"
    )
    return 0 if report.unreadable == 0 else 3


async def _cmd_put(store: object, args: argparse.Namespace) -> int:
    scope_id = "" if args.scope_id == "-" else args.scope_id
    try:
        ref = SecretRef(
            args.namespace,
            Scope(args.scope),
            scope_id,
            args.name,
        )
    except (ValueError, InvalidRef) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.from_file:
        try:
            fields = json.loads(_read_private_file(args.from_file))
        except (json.JSONDecodeError, _CliError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if not isinstance(fields, dict):
            print("fields must be a JSON object", file=sys.stderr)
            return 2
        coerced: dict[str, str] = {}
        for name, value in fields.items():
            if not isinstance(value, str):
                print(f"field {name} must be a string", file=sys.stderr)
                return 2
            coerced[str(name)] = value
        fields = coerced
    elif args.value_file:
        try:
            value = _read_private_file(args.value_file)
            if value.endswith("\n"):
                value = value[:-1]
            fields = {args.field: value}
        except _CliError as exc:
            print(exc.message, file=sys.stderr)
            return 2
    else:
        print("provide --from-file or --value-file", file=sys.stderr)
        return 2
    actor = Actor(service="keystone-secrets", via="cli")
    try:
        meta = await store.put(ref, fields, actor=actor)  # type: ignore[attr-defined]
    except InvalidFields as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except SecretsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"{ref.key()} version={meta.version}")
    return 0


async def _cmd_audit_purge(store: object, days: int) -> int:
    older_than = datetime.now(timezone.utc) - timedelta(days=days)
    deleted = await store.purge_audit(older_than)  # type: ignore[attr-defined]
    print(f"deleted={deleted}")
    return 0


def _common_parser() -> argparse.ArgumentParser:
    # SUPPRESS so a subparser that did not see the flag keeps a value already
    # parsed by the parent (flags before the command, or between schema and install).
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--key-file",
        default=argparse.SUPPRESS,
        help="Path to master key file (mode 600, owner you)",
    )
    common.add_argument(
        "--backend",
        choices=["local-postgres", "local-sqlite"],
        default=argparse.SUPPRESS,
        help="Store backend (default: SECRETS_BACKEND or local-postgres)",
    )
    common.add_argument(
        "--database-url",
        default=argparse.SUPPRESS,
        help="Postgres URL (overrides SECRETS_DATABASE_URL)",
    )
    common.add_argument(
        "--db",
        default=argparse.SUPPRESS,
        help="SQLite file path (overrides SECRETS_SQLITE_PATH)",
    )
    return common


class _CliError(Exception):
    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


def _master_key(key_file: str | None = None) -> str:
    if key_file:
        key = _read_private_file(key_file).strip("\n")
    else:
        key = os.environ.get("KEYSTONE_SECRETS_KEY", "")
    if not key:
        raise _CliError("KEYSTONE_SECRETS_KEY is required")
    if len(key.encode("utf-8")) < 32:
        raise KeyTooShort("KEYSTONE_SECRETS_KEY must be at least 32 bytes")
    return key


def _backend_name(args: argparse.Namespace) -> str:
    return getattr(args, "backend", None) or os.environ.get("SECRETS_BACKEND") or "local-postgres"


def _database_url(args: argparse.Namespace) -> str | None:
    return getattr(args, "database_url", None) or os.environ.get("SECRETS_DATABASE_URL")


def _sqlite_path(args: argparse.Namespace) -> str | None:
    return getattr(args, "db", None) or os.environ.get("SECRETS_SQLITE_PATH")


async def _open_store(args: argparse.Namespace, master_key: str) -> object:
    try:
        return await open_store(
            _backend_name(args),
            master_key=master_key,
            database_url=_database_url(args),
            sqlite_path=_sqlite_path(args),
        )
    except ValueError as exc:
        raise _CliError(str(exc)) from exc


def _read_private_file(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    file_path = Path(path)
    if not file_path.is_file():
        raise _CliError("file not found")
    mode = file_path.stat().st_mode & 0o777
    if mode & 0o177:
        raise _CliError("file must be mode 600")
    if file_path.stat().st_uid != os.getuid():
        raise _CliError("file must be owned by the current user")
    return file_path.read_text(encoding="utf-8")


if __name__ == "__main__":
    main()
