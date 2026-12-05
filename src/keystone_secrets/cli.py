"""CLI: rekey, put, schema install, audit purge, serve, and service tokens."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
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

_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def main() -> None:
    args = _parser().parse_args()
    if args.command == "serve":
        raise SystemExit(_cmd_serve(args))
    raise SystemExit(asyncio.run(_amain(args)))


def _parser() -> argparse.ArgumentParser:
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

    serve_p = sub.add_parser("serve", parents=[common], help="Serve protocol v1 over HTTP")
    serve_p.add_argument(
        "--listen", default="0.0.0.0:8080", help="host:port (default 0.0.0.0:8080)"
    )
    serve_p.add_argument(
        "--key-env",
        default=None,
        help="Name of the environment variable that holds the master key",
    )

    tokens = sub.add_parser(
        "tokens", parents=[common], help="Issue, list, and revoke service tokens"
    )
    tokens_sub = tokens.add_subparsers(dest="tokens_cmd", required=True)
    issue = tokens_sub.add_parser(
        "issue", parents=[common], help="Issue a service token into a file"
    )
    issue.add_argument("--name", required=True)
    issue.add_argument("--ns", action="append", required=True)
    issue.add_argument("--grant", required=True, help="Comma-separated permissions")
    issue.add_argument("--audience", action="append", default=None)
    issue.add_argument("--allow-unverified-identity", action="store_true")
    issue.add_argument("--replace", action="store_true")
    issue.add_argument("--out", required=True)
    tokens_sub.add_parser("list", parents=[common], help="List service tokens")
    revoke = tokens_sub.add_parser("revoke", parents=[common], help="Revoke a service token by id")
    revoke.add_argument("token_id")
    return parser


async def _amain(args: argparse.Namespace) -> int:
    if args.command == "schema":
        if args.schema_cmd == "install":
            return await _cmd_schema_install(args)
        return 2
    if args.command == "tokens":
        return await _cmd_tokens(args)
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
    if backend == "local-sqlite" or (backend == "vault" and not _metadata_uses_postgres(args)):
        return _install_sqlite(args)
    if backend not in ("local-postgres", "vault"):
        print(f"unknown backend: {backend}", file=sys.stderr)
        return 2
    dsn = _database_url(args)
    if not dsn:
        print("SECRETS_DATABASE_URL is required", file=sys.stderr)
        return 2
    import asyncpg

    from keystone_secrets.server.tokens import install_tokens_schema

    conn = await asyncpg.connect(dsn)
    try:
        installed = await install_schema(conn)
        tokens_installed = await install_tokens_schema(conn)
    finally:
        await conn.close()
    print("installed" if installed or tokens_installed else "already present")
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
    from keystone_secrets.server.tokens import install_sqlite_tokens

    db_path = Path(path)
    conn = sqlite_connect(db_path)
    try:
        before = schema_version(conn)
        after = migrate(conn, db_path, datetime.now(timezone.utc))
        tokens_installed = install_sqlite_tokens(conn)
        secure_files(db_path)
    finally:
        conn.close()
    print("installed" if after > before or tokens_installed else "already present")
    return 0


async def _cmd_rekey(store: object, old_key_path: str) -> int:
    try:
        health = await store.health()  # type: ignore[attr-defined]
        if health.backend == "vault":
            print("nothing to do: values are kept in Vault", file=sys.stderr)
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
        choices=["local-postgres", "local-sqlite", "vault"],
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


def _metadata_uses_postgres(args: argparse.Namespace) -> bool:
    """Same rule as factory.open_store for the metadata database."""
    backend = _backend_name(args)
    if backend == "local-sqlite":
        return False
    if backend == "local-postgres":
        return True
    if backend == "vault":
        return bool(_database_url(args))
    return True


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


def _cmd_serve(args: argparse.Namespace) -> int:
    _configure_serve_logging()
    try:
        master_key = _serve_master_key(args)
        identity = _serve_identity()
        host, port = _parse_listen(args.listen)
    except (_CliError, KeyTooShort) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    state: dict[str, object] = {}

    async def application(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] == "lifespan":
            await _serve_lifespan(
                receive,
                send,
                state,
                args=args,
                master_key=master_key,
                identity=identity,
            )
            return
        inner = state.get("app")
        if inner is None:
            await send(
                {
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b'{"status":"unavailable"}'})
            return
        await inner(scope, receive, send)  # type: ignore[operator]

    from keystone_secrets.server.app import run_server

    run_server(application, host, port)
    return 0


async def _serve_lifespan(receive, send, state, *, args, master_key, identity) -> None:  # type: ignore[no-untyped-def]
    from keystone_secrets.protocol import SchemaMissing
    from keystone_secrets.server.app import create_app
    from keystone_secrets.server.core import ProtocolCore
    from keystone_secrets.server.tokens import PostgresTokenRegistry, SqliteTokenRegistry

    started = False
    while True:
        message = await receive()
        if message["type"] == "lifespan.startup":
            store = None
            tokens = None
            try:
                store = await _open_store(args, master_key)
                if _metadata_uses_postgres(args):
                    tokens = PostgresTokenRegistry(store.pool)  # type: ignore[attr-defined]
                    await tokens.authenticate("sst_000000000000_startup-check")
                else:
                    path = _sqlite_path(args)
                    if not path:
                        raise _CliError("SECRETS_SQLITE_PATH is required")
                    tokens = SqliteTokenRegistry.open(path)
                state["app"] = create_app(
                    ProtocolCore(store, tokens, identity=identity)  # type: ignore[arg-type]
                )
                state["store"] = store
                state["tokens"] = tokens

                async def _close(store=store, tokens=tokens) -> None:
                    if tokens is not None and hasattr(tokens, "close"):
                        tokens.close()
                    if store is not None:
                        await store.close()

                state["close"] = _close
                started = True
                await send({"type": "lifespan.startup.complete"})
            except (SchemaMissing, _CliError) as exc:
                logging.getLogger("keystone_secrets.server").error(
                    "serve startup failed: %s", type(exc).__name__
                )
                if store is not None:
                    await store.close()
                if tokens is not None and hasattr(tokens, "close"):
                    tokens.close()
                await send({"type": "lifespan.startup.failed", "message": type(exc).__name__})
                return
            except Exception as exc:
                logging.getLogger("keystone_secrets.server").error(
                    "serve startup failed: %s", type(exc).__name__
                )
                if store is not None:
                    await store.close()
                if tokens is not None and hasattr(tokens, "close"):
                    tokens.close()
                await send({"type": "lifespan.startup.failed", "message": type(exc).__name__})
                return
        elif message["type"] == "lifespan.shutdown":
            closer = state.get("close")
            if closer is not None and started:
                await closer()
                state["close"] = None
            await send({"type": "lifespan.shutdown.complete"})
            return


def _serve_master_key(args: argparse.Namespace) -> str:
    file_from_flag = getattr(args, "key_file", None)
    file_from_env = os.environ.get("SECRETS_KEY_FILE") or None
    env_from_flag = getattr(args, "key_env", None)
    env_from_env = os.environ.get("SECRETS_KEY_ENV") or None
    use_file = bool(file_from_flag or file_from_env)
    use_env = bool(env_from_flag or env_from_env)
    if use_file and use_env:
        raise _CliError(
            "pass exactly one of --key-file/SECRETS_KEY_FILE or --key-env/SECRETS_KEY_ENV"
        )
    if not use_file and not use_env:
        raise _CliError(
            "master key required: pass --key-file or --key-env "
            "(serve does not read KEYSTONE_SECRETS_KEY)"
        )
    if use_file:
        path = file_from_flag or file_from_env
        key = _read_private_file(str(path)).strip("\n")
    else:
        name = env_from_flag or env_from_env
        if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
            raise _CliError("invalid --key-env name")
        logging.getLogger("keystone_secrets.server").warning(
            "master key is read from the environment and is visible in docker inspect "
            "of the container environment"
        )
        key = os.environ.get(name, "").strip("\n")
    if not key:
        raise _CliError("master key is empty")
    if len(key.encode("utf-8")) < 32:
        raise KeyTooShort("master key must be at least 32 bytes")
    return key


def _serve_identity():
    from keystone_secrets.server.identity import IdentityVerifier

    jwks = os.environ.get("SECRETS_IDENTITY_JWKS_URL", "").strip()
    issuer = os.environ.get("SECRETS_IDENTITY_ISSUER", "").strip()
    if bool(jwks) != bool(issuer):
        raise _CliError(
            "set both SECRETS_IDENTITY_JWKS_URL and SECRETS_IDENTITY_ISSUER, or neither"
        )
    if not jwks:
        logging.getLogger("keystone_secrets.server").warning(
            "identity verifier is not configured; strict tokens reject calls that name a person"
        )
        return None
    return IdentityVerifier(jwks_url=jwks, issuer=issuer)


def _parse_listen(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if not separator or not host:
        raise _CliError("listen must be host:port")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise _CliError("listen port must be an integer") from exc
    if port < 1 or port > 65535:
        raise _CliError("listen port must be an integer")
    return host, port


def _configure_serve_logging() -> None:
    formatter = logging.Formatter("%(levelname)s %(name)s %(message)s")
    for name in ("keystone_secrets.server", "keystone_secrets.audit"):
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        if not any(isinstance(handler, logging.StreamHandler) for handler in logger.handlers):
            handler = logging.StreamHandler()
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        logger.propagate = False


async def _cmd_tokens(args: argparse.Namespace) -> int:
    try:
        registry, closer = await _open_tokens(args)
    except _CliError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print(type(exc).__name__, file=sys.stderr)
        return 1
    try:
        if args.tokens_cmd == "issue":
            return await _cmd_tokens_issue(registry, args)
        if args.tokens_cmd == "list":
            return await _cmd_tokens_list(registry)
        if args.tokens_cmd == "revoke":
            return await _cmd_tokens_revoke(registry, args.token_id)
        print("unknown tokens command", file=sys.stderr)
        return 2
    finally:
        await closer()


async def _open_tokens(args: argparse.Namespace):
    from keystone_secrets.protocol import SchemaMissing
    from keystone_secrets.server.tokens import PostgresTokenRegistry, SqliteTokenRegistry

    backend = _backend_name(args)
    if backend == "local-sqlite" or (backend == "vault" and not _metadata_uses_postgres(args)):
        path = _sqlite_path(args)
        if not path:
            raise _CliError("SECRETS_SQLITE_PATH is required")
        registry = SqliteTokenRegistry.open(path)

        async def _close() -> None:
            registry.close()

        return registry, _close
    if backend not in ("local-postgres", "vault"):
        raise _CliError(f"unknown backend: {backend}")
    dsn = _database_url(args)
    if not dsn:
        raise _CliError("SECRETS_DATABASE_URL is required")
    import asyncpg

    pool = await asyncpg.create_pool(dsn, min_size=0, max_size=2)
    registry = PostgresTokenRegistry(pool)
    try:
        await registry.authenticate("sst_000000000000_startup-check")
    except SchemaMissing:
        await pool.close()
        raise

    async def _close_pool() -> None:
        await pool.close()

    return registry, _close_pool


async def _cmd_tokens_issue(registry, args: argparse.Namespace) -> int:
    from keystone_secrets.protocol import Permission

    permissions: list[Permission] = []
    for part in args.grant.split(","):
        text = part.strip()
        if not text:
            print("unknown grant", file=sys.stderr)
            return 2
        try:
            permissions.append(Permission(text))
        except ValueError:
            print("unknown grant", file=sys.stderr)
            return 2
    namespaces = []
    for namespace in args.ns:
        text = namespace.strip()
        if not text:
            print("invalid namespace", file=sys.stderr)
            return 2
        namespaces.append(text)
    out = args.out
    try:
        fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        print("output file already exists", file=sys.stderr)
        return 2
    issued_id: str | None = None
    written = False
    try:
        try:
            token, raw = await registry.issue(
                args.name.strip(),
                {namespace: permissions for namespace in namespaces},
                created_by="cli",
                require_identity=not args.allow_unverified_identity,
                identity_audiences=tuple(args.audience) if args.audience else None,
                replace=bool(args.replace),
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        issued_id = token.id
        os.write(fd, raw.encode("ascii") + b"\n")
        written = True
        os.chmod(out, 0o600)
    finally:
        os.close(fd)
        if not written:
            try:
                os.unlink(out)
            except OSError:
                pass
            if issued_id is not None:
                await registry.revoke(issued_id, by="cli")
    if args.allow_unverified_identity:
        print("принимает непроверенную справку", file=sys.stderr)
    flag = "true" if token.require_identity else "false"
    print(f"id={token.id} name={token.name} require_identity={flag}")
    return 0


async def _cmd_tokens_list(registry) -> int:
    rows = await registry.list()
    print("id\tname\tgrants\trequire_identity\taudiences\tcreated_at\trevoked_at\tlast_used_at")
    order = ("write", "read-meta", "bind", "use", "audit")
    for token in rows:
        parts = []
        for namespace in sorted(token.grants):
            perms = sorted(token.grants[namespace], key=lambda item: order.index(item.value))
            parts.append(namespace + "=" + ",".join(permission.value for permission in perms))
        grants = ";".join(parts) if parts else "-"
        audiences = ",".join(token.identity_audiences) if token.identity_audiences else "-"
        print(
            "\t".join(
                [
                    token.id,
                    token.name,
                    grants,
                    "true" if token.require_identity else "false",
                    audiences,
                    _token_time(token.created_at),
                    _token_time(token.revoked_at),
                    _token_time(token.last_used_at),
                ]
            )
        )
    return 0


async def _cmd_tokens_revoke(registry, token_id: str) -> int:
    revoked = await registry.revoke(token_id, by="cli")
    if not revoked:
        print("not revoked", file=sys.stderr)
        return 1
    print("revoked")
    return 0


def _token_time(value: datetime | None) -> str:
    if value is None:
        return "-"
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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
