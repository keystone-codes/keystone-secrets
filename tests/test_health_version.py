import os
import secrets

import httpx
import pytest

import keystone_secrets
from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.backends.remote_http import RemoteHttpStore
from keystone_secrets.factory import open_store
from keystone_secrets.protocol import Permission
from keystone_secrets.server.app import create_app
from keystone_secrets.server.core import ProtocolCore
from keystone_secrets.server.tokens import SqliteTokenRegistry

_NS = "keystone"


async def test_local_sqlite_health_library_version(tmp_path) -> None:
    store = await LocalSqliteStore.open(
        master_key=secrets.token_urlsafe(32),
        path=tmp_path / "secrets.sqlite3",
    )
    try:
        health = await store.health()
        assert health.library_version == keystone_secrets.__version__
    finally:
        await store.close()


async def test_local_postgres_health_library_version() -> None:
    url = os.environ.get("SECRETS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("SECRETS_TEST_DATABASE_URL is not set")
    store = await open_store(
        "local-postgres",
        master_key=secrets.token_urlsafe(32),
        database_url=url,
    )
    try:
        health = await store.health()
        assert health.library_version == keystone_secrets.__version__
    finally:
        await store.close()


async def test_remote_http_health_library_version(tmp_path) -> None:
    key = secrets.token_urlsafe(32)
    path = tmp_path / "secrets.sqlite3"
    backend = await LocalSqliteStore.open(master_key=key, path=path)
    tokens = SqliteTokenRegistry.open(path)
    core = ProtocolCore(backend, tokens, identity=None)
    transport = httpx.ASGITransport(app=create_app(core))
    _token, raw = await tokens.issue(
        "probe",
        {_NS: [Permission.READ_META.value]},
        created_by="test",
        require_identity=False,
    )
    remote = RemoteHttpStore("http://test", raw, transport=transport)
    try:
        health = await remote.health()
        assert health.library_version == keystone_secrets.__version__
    finally:
        await remote.close()
        tokens.close()
        await backend.close()
