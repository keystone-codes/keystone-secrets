"""Open a secret store by backend name.

SEC-3 (`serve`) and SEC-4 (`vault`) share this entry point.
"""

from __future__ import annotations

from keystone_secrets.protocol import SecretStore

BACKENDS = ("local-postgres", "local-sqlite", "remote-http", "vault")


async def open_store(
    backend: str,
    *,
    master_key: str = "",
    database_url: str | None = None,
    sqlite_path: str | None = None,
    url: str | None = None,
    token: str | None = None,
    vault=None,
) -> SecretStore:
    if backend == "local-postgres":
        if not database_url:
            raise ValueError("SECRETS_DATABASE_URL is required")
        from keystone_secrets.backends.local_postgres import LocalPostgresStore

        return await LocalPostgresStore.open(master_key=master_key, dsn=database_url)
    if backend == "local-sqlite":
        if not sqlite_path:
            raise ValueError("SECRETS_SQLITE_PATH is required")
        from keystone_secrets.backends.local_sqlite import LocalSqliteStore

        return await LocalSqliteStore.open(master_key=master_key, path=sqlite_path)
    if backend == "remote-http":
        if not url:
            raise ValueError("url is required")
        if not token:
            raise ValueError("token is required")
        from keystone_secrets.backends.remote_http import RemoteHttpStore

        return RemoteHttpStore(url, token)
    if backend == "vault":
        from keystone_secrets.backends.vault import VaultConfig, VaultKeeper

        if not database_url and not sqlite_path:
            raise ValueError("SECRETS_DATABASE_URL or SECRETS_SQLITE_PATH is required")
        config = vault if vault is not None else VaultConfig.from_env()
        keeper = VaultKeeper(config)
        if database_url:
            from keystone_secrets.backends.local_postgres import LocalPostgresStore

            return await LocalPostgresStore.open(
                master_key=master_key,
                dsn=database_url,
                keeper=keeper,
            )
        from keystone_secrets.backends.local_sqlite import LocalSqliteStore

        return await LocalSqliteStore.open(
            master_key=master_key,
            path=sqlite_path,
            keeper=keeper,
        )
    raise ValueError(f"unknown backend: {backend}")
