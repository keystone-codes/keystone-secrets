import tomllib
from pathlib import Path

import keystone_secrets


def test_version_matches_pyproject() -> None:
    path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    project = tomllib.loads(path.read_text(encoding="utf-8"))
    assert keystone_secrets.__version__ == project["project"]["version"]
    assert keystone_secrets.__version__ == "0.3.0"
