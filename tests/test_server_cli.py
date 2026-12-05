import os
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _absent(blob: str, *needles: str) -> None:
    for needle in needles:
        if needle and needle in blob:
            raise AssertionError("secret material appeared in output")


def _redact(text: str, *needles: str) -> str:
    redacted = text
    for needle in needles:
        if needle:
            redacted = redacted.replace(needle, "[redacted]")
    return redacted


def _env(db: Path, **extra: str) -> dict[str, str]:
    env = os.environ.copy()
    for name in (
        "SECRETS_KEY_FILE",
        "SECRETS_KEY_ENV",
        "KEYSTONE_SECRETS_KEY",
        "SECRETS_IDENTITY_JWKS_URL",
        "SECRETS_IDENTITY_ISSUER",
        "SECRETS_DATABASE_URL",
        "SECRETS_BACKEND",
        "SECRETS_SQLITE_PATH",
    ):
        env.pop(name, None)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["SECRETS_BACKEND"] = "local-sqlite"
    env["SECRETS_SQLITE_PATH"] = str(db)
    env.update(extra)
    return env


def _run(*args: str, env: dict[str, str], timeout: float = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "keystone_secrets.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        timeout=timeout,
    )


def _write_key(path: Path) -> str:
    import secrets

    key = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (key + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return key


def test_tokens_issue_writes_600_file_only(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    out = tmp_path / "token"
    proc = _run(
        "--backend",
        "local-sqlite",
        "--db",
        str(db),
        "tokens",
        "issue",
        "--name",
        "smoke",
        "--ns",
        "smoke",
        "--grant",
        "use,read-meta",
        "--out",
        str(out),
        env=_env(db),
    )
    assert proc.returncode == 0, _redact(proc.stderr)
    assert "id=" in proc.stdout
    assert "require_identity=true" in proc.stdout
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    raw = out.read_text(encoding="utf-8").strip()
    assert raw.startswith("sst_")
    _absent(proc.stdout + proc.stderr, raw, raw.split("_", 2)[2])


def test_tokens_issue_refuses_existing_file(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    out = tmp_path / "token"
    out.write_text("already", encoding="utf-8")
    proc = _run(
        "--backend",
        "local-sqlite",
        "--db",
        str(db),
        "tokens",
        "issue",
        "--name",
        "smoke",
        "--ns",
        "smoke",
        "--grant",
        "use",
        "--out",
        str(out),
        env=_env(db),
    )
    assert proc.returncode == 2
    assert out.read_text(encoding="utf-8") == "already"
    assert "sst_" not in proc.stdout + proc.stderr


def test_tokens_issue_unknown_grant(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    out = tmp_path / "token"
    proc = _run(
        "--backend",
        "local-sqlite",
        "--db",
        str(db),
        "tokens",
        "issue",
        "--name",
        "smoke",
        "--ns",
        "smoke",
        "--grant",
        "use,nope",
        "--out",
        str(out),
        env=_env(db),
    )
    assert proc.returncode == 2
    assert not out.exists()


def test_tokens_list_and_revoke(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    out = tmp_path / "token"
    env = _env(db)
    issued = _run(
        "--backend",
        "local-sqlite",
        "--db",
        str(db),
        "tokens",
        "issue",
        "--name",
        "smoke",
        "--ns",
        "smoke",
        "--grant",
        "use",
        "--out",
        str(out),
        env=env,
    )
    assert issued.returncode == 0
    token_id = issued.stdout.split("id=", 1)[1].split()[0]
    raw = out.read_text(encoding="utf-8").strip()
    listed = _run("--backend", "local-sqlite", "--db", str(db), "tokens", "list", env=env)
    assert listed.returncode == 0
    assert (
        "id\tname\tgrants\trequire_identity\taudiences\tcreated_at\trevoked_at\tlast_used_at"
        in listed.stdout
    )
    assert token_id in listed.stdout
    assert "smoke" in listed.stdout
    _absent(listed.stdout, raw, raw.split("_", 2)[2])
    revoked = _run(
        "--backend", "local-sqlite", "--db", str(db), "tokens", "revoke", token_id, env=env
    )
    assert revoked.returncode == 0
    again = _run(
        "--backend", "local-sqlite", "--db", str(db), "tokens", "revoke", token_id, env=env
    )
    assert again.returncode == 1
    missing = _run(
        "--backend", "local-sqlite", "--db", str(db), "tokens", "revoke", "deadbeefdead", env=env
    )
    assert missing.returncode == 1
    after = _run("--backend", "local-sqlite", "--db", str(db), "tokens", "list", env=env)
    line = next(item for item in after.stdout.splitlines() if item.startswith(token_id + "\t"))
    columns = line.split("\t")
    assert columns[6] != "-"
    _absent(after.stdout + revoked.stdout + again.stderr, raw)


def test_serve_refuses_without_key_file(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    try:
        proc = _run(
            "--backend",
            "local-sqlite",
            "--db",
            str(db),
            "serve",
            "--listen",
            "127.0.0.1:9",
            env=_env(db),
            timeout=10,
        )
    except subprocess.TimeoutExpired as exc:
        raise AssertionError("serve kept running without a key") from exc
    assert proc.returncode == 2


def test_serve_ignores_env_key(tmp_path: Path) -> None:
    import secrets

    db = tmp_path / "secrets.sqlite3"
    key = secrets.token_urlsafe(32)
    try:
        proc = _run(
            "--backend",
            "local-sqlite",
            "--db",
            str(db),
            "serve",
            "--listen",
            "127.0.0.1:9",
            env=_env(db, KEYSTONE_SECRETS_KEY=key),
            timeout=10,
        )
    except subprocess.TimeoutExpired as exc:
        raise AssertionError("serve kept running") from exc
    assert proc.returncode == 2
    _absent(proc.stdout + proc.stderr, key)


def test_serve_refuses_half_identity_config(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    key_path = tmp_path / "key"
    key = _write_key(key_path)
    try:
        proc = _run(
            "--backend",
            "local-sqlite",
            "--db",
            str(db),
            "serve",
            "--listen",
            "127.0.0.1:9",
            env=_env(
                db,
                SECRETS_KEY_FILE=str(key_path),
                SECRETS_IDENTITY_JWKS_URL="https://gw.example/jwks.json",
            ),
            timeout=10,
        )
    except subprocess.TimeoutExpired as exc:
        raise AssertionError("serve kept running") from exc
    assert proc.returncode == 2
    _absent(proc.stdout + proc.stderr, key)


def test_serve_starts_and_answers_healthz(tmp_path: Path) -> None:
    db = tmp_path / "secrets.sqlite3"
    key_path = tmp_path / "key"
    key = _write_key(key_path)
    install = _run("--backend", "local-sqlite", "--db", str(db), "schema", "install", env=_env(db))
    assert install.returncode == 0
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "keystone_secrets.cli",
            "--backend",
            "local-sqlite",
            "--db",
            str(db),
            "serve",
            "--listen",
            f"127.0.0.1:{port}",
        ],
        env=_env(db, SECRETS_KEY_FILE=str(key_path)),
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.time() + 15
        body = b""
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as resp:
                    body = resp.read()
                    if resp.status == 200 and b'"ok"' in body:
                        break
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(0.2)
        else:
            body = b""
        assert b'"ok"' in body
        _absent(body.decode("utf-8", "replace"), key)
        os.kill(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        stderr = proc.stderr.read() if proc.stderr is not None else ""
        if (
            proc.returncode not in (0, -signal.SIGTERM, 128 + signal.SIGTERM)
            and b'"ok"' not in body
        ):
            raise AssertionError(_redact(stderr, key))
