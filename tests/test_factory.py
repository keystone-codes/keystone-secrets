import os
import secrets

import pytest

from keystone_secrets.factory import open_store


async def test_open_sqlite(tmp_path) -> None:
    key = secrets.token_urlsafe(32)
    store = await open_store(
        "local-sqlite",
        master_key=key,
        sqlite_path=str(tmp_path / "secrets.sqlite3"),
    )
    try:
        health = await store.health()
        assert health.backend == "local-sqlite"
        assert health.key == "ok"
    finally:
        await store.close()


async def test_open_postgres() -> None:
    url = os.environ.get("SECRETS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("SECRETS_TEST_DATABASE_URL is not set")
    import asyncpg

    from keystone_secrets.backends.local_postgres import DROP_V1, install_schema

    conn = await asyncpg.connect(url)
    try:
        for statement in DROP_V1:
            await conn.execute(statement)
        await install_schema(conn)
    finally:
        await conn.close()
    key = secrets.token_urlsafe(32)
    store = await open_store("local-postgres", master_key=key, database_url=url)
    try:
        health = await store.health()
        assert health.backend == "local-postgres"
        assert health.key == "ok"
    finally:
        await store.close()


async def test_postgres_without_url() -> None:
    with pytest.raises(ValueError, match="SECRETS_DATABASE_URL"):
        await open_store("local-postgres", master_key=secrets.token_urlsafe(32))


async def test_sqlite_without_path() -> None:
    with pytest.raises(ValueError, match="SECRETS_SQLITE_PATH"):
        await open_store("local-sqlite", master_key=secrets.token_urlsafe(32))


async def test_vault_without_database() -> None:
    from keystone_secrets.backends.vault import VaultConfig

    cfg = VaultConfig("http://127.0.0.1:8200", "role", "/dev/null")
    with pytest.raises(ValueError, match="SECRETS_DATABASE_URL or SECRETS_SQLITE_PATH"):
        await open_store("vault", master_key=secrets.token_urlsafe(32), vault=cfg)


async def test_vault_without_role_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VAULT_ROLE_ID", raising=False)
    monkeypatch.setenv("VAULT_ADDR", "http://127.0.0.1:8200")
    monkeypatch.setenv("VAULT_SECRET_ID_FILE", "/dev/null")
    from keystone_secrets.backends.vault import VaultConfig

    with pytest.raises(ValueError, match="VAULT_ROLE_ID"):
        VaultConfig.from_env()


async def test_unknown_backend() -> None:
    with pytest.raises(ValueError):
        await open_store("nope", master_key=secrets.token_urlsafe(32))


async def test_remote_http_open() -> None:
    token = "sst_" + "ab" * 6 + "_" + ("x" * 43)
    store = await open_store("remote-http", url="http://secrets.test", token=token)
    try:
        assert store.__class__.__name__ == "RemoteHttpStore"
    finally:
        await store.close()


async def test_remote_http_without_url() -> None:
    with pytest.raises(ValueError, match="url"):
        await open_store(
            "remote-http",
            token="sst_" + "ab" * 6 + "_" + ("x" * 43),
        )


async def test_remote_http_without_token() -> None:
    with pytest.raises(ValueError, match="token"):
        await open_store("remote-http", url="http://secrets.test")
