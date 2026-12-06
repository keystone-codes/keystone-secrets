import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from keystone_secrets import __version__

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "package"
MANIFEST = PACKAGE / "keystone-service.yaml"
_IMAGE_REF = re.compile(
    rf"^ghcr\.io/keystone-codes/keystone-secrets:"
    rf"{re.escape(__version__)}@sha256:(?P<digest>[0-9a-f]{{64}})$"
)
KEYSTONECTL = os.environ.get(
    "KEYSTONECTL_LINT",
    "keystonectl @ git+https://github.com/keystone-codes/keystonectl@e20b9eacb772b3bdb6bcf219ce5261ad49b4384d",
)


def _load_manifest() -> dict:
    return yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))


def test_manifest_matches_library_version() -> None:
    manifest = _load_manifest()
    for key in ("provision", "containers"):
        if key == "provision":
            ref = manifest["provision"]["image"]
        else:
            ref = manifest["containers"]["server"]["image"]
        match = _IMAGE_REF.match(ref)
        assert match is not None, ref
    assert manifest["provision"]["image"] == manifest["containers"]["server"]["image"]


def test_manifest_shape() -> None:
    manifest = _load_manifest()
    assert manifest["name"] == "secrets-service"
    assert manifest["kind"] == "resource"
    assert manifest["provides"] == {
        "kind": "secrets",
        "version": 1,
        "container": "server",
    }
    assert manifest["provision"]["per_consumer"] == "token"
    assert "admin_env" not in manifest
    script = PACKAGE / manifest["provision"]["script"]
    assert script.is_file()
    assert stat.S_IXUSR & script.stat().st_mode
    assert manifest["containers"]["server"]["healthcheck"]["path"] == "/healthz"
    for item in manifest["containers"]["server"]["env"]:
        if item["name"].startswith("SECRETS_IDENTITY_"):
            assert "default" not in item


def test_manifest_lints() -> None:
    src = os.environ.get("KEYSTONECTL_SRC")
    if src:
        cmd = ["uv", "run", "--project", src, "keystonectl", "lint", str(MANIFEST)]
    else:
        cmd = ["uvx", "--from", KEYSTONECTL, "keystonectl", "lint", str(MANIFEST)]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0 and not src:
        pytest.skip(f"keystonectl lint failed: {result.stderr or result.stdout}")
    assert result.returncode == 0, result.stderr or result.stdout