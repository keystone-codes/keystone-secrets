import json
import os
import re
import sqlite3
import subprocess
from pathlib import Path

import httpx
import pytest

from keystone_secrets.backends.local_sqlite import LocalSqliteStore
from keystone_secrets.server.app import create_app
from keystone_secrets.server.core import ProtocolCore
from keystone_secrets.server.tokens import SqliteTokenRegistry

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "package" / "provision.sh"
_TOKEN_LINE = re.compile(r"^sst_[0-9a-f]{12}_[-A-Za-z0-9_]+\n?$")


def _script_for_out(root: Path) -> Path:
    text = SCRIPT.read_text(encoding="utf-8")
    needle = 'case "$secret_file" in /out/*)'
    replacement = f'case "$secret_file" in {root}/*)'
    assert needle in text
    copy = root / "provision.sh"
    copy.write_text(text.replace(needle, replacement, 1), encoding="utf-8")
    copy.chmod(0o755)
    return copy


def _run(
    script: Path,
    *,
    root: Path,
    db: Path,
    consumer: str = "box",
    name: str = "box",
    namespace: str = "stdio-box/box",
    secret_name: str = "box.secret",
) -> subprocess.CompletedProcess[str]:
    secret_file = root / secret_name
    env = os.environ.copy()
    env["PATH"] = f"{ROOT / '.venv' / 'bin'}:{env.get('PATH', '')}"
    env["SECRETS_SQLITE_PATH"] = str(db)
    return subprocess.run(
        [
            "sh",
            str(script),
            "--consumer",
            consumer,
            "--secret-file",
            str(secret_file),
            "--name",
            name,
            "--namespace",
            namespace,
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _read_token(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def _tokens_rows(db: Path) -> list[tuple]:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(
            "SELECT id, name, revoked_at, require_identity FROM secret_service_tokens"
        ).fetchall()
    finally:
        conn.close()


@pytest.fixture
def provision_layout(tmp_path: Path) -> dict[str, Path]:
    out = tmp_path / "out"
    out.mkdir()
    db = tmp_path / "secrets.sqlite3"
    script = _script_for_out(out)
    return {"out": out, "db": db, "script": script}


def test_issues_strict_token_into_secret_file(provision_layout: dict[str, Path]) -> None:
    result = _run(provision_layout["script"], root=provision_layout["out"], db=provision_layout["db"])
    secret_file = provision_layout["out"] / "box.secret"
    assert result.returncode == 0, result.stderr
    assert secret_file.is_file()
    token = _read_token(secret_file)
    assert _TOKEN_LINE.match(token + "\n")
    assert oct(secret_file.stat().st_mode & 0o777) == "0o644"
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    payload = json.loads(lines[-1])
    assert payload["interface"] == "secrets/v1"
    assert payload["token_file"] == str(secret_file)
    assert token not in result.stdout
    assert token not in result.stderr
    rows = _tokens_rows(provision_layout["db"])
    assert len(rows) == 1
    assert rows[0][1] == "box"
    assert rows[0][2] is None
    assert rows[0][3] == 1


def test_repeat_revokes_previous(provision_layout: dict[str, Path]) -> None:
    first = _run(provision_layout["script"], root=provision_layout["out"], db=provision_layout["db"])
    assert first.returncode == 0, first.stderr
    first_token = _read_token(provision_layout["out"] / "box.secret")
    second = _run(
        provision_layout["script"],
        root=provision_layout["out"],
        db=provision_layout["db"],
        secret_name="box-2.secret",
    )
    assert second.returncode == 0, second.stderr
    rows = _tokens_rows(provision_layout["db"])
    live = [row for row in rows if row[2] is None]
    revoked = [row for row in rows if row[2] is not None]
    assert len(live) == 1
    assert len(revoked) == 1

    async def check_health() -> None:
        key = __import__("secrets").token_urlsafe(32)
        store = await LocalSqliteStore.open(master_key=key, path=provision_layout["db"])
        tokens = SqliteTokenRegistry.open(provision_layout["db"])
        core = ProtocolCore(store, tokens, identity=None)
        transport = httpx.ASGITransport(app=create_app(core))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get(
                "/v1/health",
                headers={"Authorization": f"Bearer {first_token}"},
            )
            assert response.status_code == 401
        tokens.close()
        await store.close()

    import asyncio

    asyncio.run(check_health())


def test_missing_argument_exit_2(provision_layout: dict[str, Path]) -> None:
    env = os.environ.copy()
    env["PATH"] = f"{ROOT / '.venv' / 'bin'}:{env.get('PATH', '')}"
    env["SECRETS_SQLITE_PATH"] = str(provision_layout["db"])
    result = subprocess.run(
        ["sh", str(provision_layout["script"]), "--consumer", "box"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 2


def test_bad_namespace_exit_2(provision_layout: dict[str, Path]) -> None:
    result = _run(
        provision_layout["script"],
        root=provision_layout["out"],
        db=provision_layout["db"],
        namespace="INVALID",
    )
    assert result.returncode == 2


def test_secret_file_outside_out_exit_2(provision_layout: dict[str, Path]) -> None:
    env = os.environ.copy()
    env["PATH"] = f"{ROOT / '.venv' / 'bin'}:{env.get('PATH', '')}"
    env["SECRETS_SQLITE_PATH"] = str(provision_layout["db"])
    bad = provision_layout["out"].parent / "elsewhere.secret"
    result = subprocess.run(
        [
            "sh",
            str(provision_layout["script"]),
            "--consumer",
            "box",
            "--secret-file",
            str(bad),
            "--name",
            "box",
            "--namespace",
            "stdio-box/box",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 2


def test_existing_secret_file_exit_2(provision_layout: dict[str, Path]) -> None:
    target = provision_layout["out"] / "box.secret"
    target.write_text("existing\n", encoding="utf-8")
    result = _run(provision_layout["script"], root=provision_layout["out"], db=provision_layout["db"])
    assert result.returncode == 2
    assert target.read_text(encoding="utf-8") == "existing\n"


def test_unwritable_db_exit_3(provision_layout: dict[str, Path]) -> None:
    readonly = provision_layout["out"].parent / "ro"
    readonly.mkdir()
    readonly.chmod(0o500)
    db = readonly / "secrets.sqlite3"
    try:
        result = _run(
            provision_layout["script"],
            root=provision_layout["out"],
            db=db,
        )
        assert result.returncode == 3
    finally:
        readonly.chmod(0o700)