# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check the real 1337 Code Pulse CLI with tracked, synthetic source files."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.unit.test_repository_quality import Initialize

TOOL = Path(__file__).resolve().parents[2] / "tools/repository_quality.py"


def Invoke(root: Path, ruff: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the pinned checker outside the consumer with a fresh report path."""

    return subprocess.run(
        [sys.executable, "-IS", str(TOOL), "--project-root", str(root),
         "--output", str(root.parent / "report.json"), "--code-pulse", "--ruff", str(ruff),
         *args], cwd=root, capture_output=True, text=True, check=False,
    )


def InstalledRuff() -> Path:
    """Locate the development dependency before the tool isolates its environment."""

    path = shutil.which("ruff")
    assert path is not None, "Install the locked dev dependencies."

    return Path(path).absolute()


def test_ExtendedChecksProtectSourceAndUseConfiguredThreshold(tmp_path: Path) -> None:
    """Retain locations without exposing consumer data or executing tracked files."""

    marker = "A9zX" * 7
    root = Initialize(tmp_path, {
        "src/a b.py": "import os\nraise SystemExit(4)\ndef f(x):\n    if x:\n        return x\n",
        "config/settings.toml": f'api_key = "{marker}"\n',
        "ruff.toml": "invalid configuration = true\n",
    })
    (root / "ignored.py").write_text("import sys\n", encoding="utf-8")
    process = Invoke(root, InstalledRuff(), "--max-complexity", "1")
    assert process.returncode == 1, process.stderr
    raw = (tmp_path / "report.json").read_text(encoding="utf-8")
    assert marker not in raw + process.stdout + process.stderr
    report = json.loads(raw)
    assert report["status"] == "fail"
    assert report["pulse"]["checked"] == 3
    assert {item["rule"] for item in report["pulse"]["issues"]} == {
        "possible-secret", "ruff-F401", "python-complexity",
    }
    assert report["pulse"]["max_complexity"] == 1


@pytest.mark.parametrize("limit", ["0", "101"])
def test_RejectedLimitLeavesNoReport(tmp_path: Path, limit: str) -> None:
    """A configuration error cannot produce a clean run."""

    root = Initialize(tmp_path, {"app.py": "x = 1\n"})
    assert Invoke(root, InstalledRuff(), "--max-complexity", limit).returncode == 2
    assert not (tmp_path / "report.json").exists()


def test_SubjectExecutableIsNeverStarted(tmp_path: Path) -> None:
    """Even a tracked executable named Ruff cannot supply the tool."""

    root = Initialize(tmp_path, {"app.py": "x = 1\n", "ruff": "#!/bin/sh\ntouch touched\n"})
    (root / "ruff").chmod(0o755)
    assert Invoke(root, root / "ruff").returncode == 2
    assert not (root / "touched").exists()
    assert not (tmp_path / "report.json").exists()


@pytest.mark.parametrize("filename", ["app.yaml", "nested/.env.dev", "config/service.env.example"])
def test_OnlyConfigurationCanBeAssessed(tmp_path: Path, filename: str) -> None:
    """The extended mode covers a repository without Python or Markdown."""

    root = Initialize(tmp_path, {filename: "setting: enabled\n"})
    assert Invoke(root, InstalledRuff()).returncode == 0
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["pulse"] == {"checked": 1, "issues": [], "max_complexity": 10}
