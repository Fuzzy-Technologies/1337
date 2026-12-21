# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise the isolated quality CLI against real Git worktrees."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TOOL_PATH = Path(__file__).resolve().parents[2] / "tools/repository_quality.py"
DRIFTING_TABLE = "| Short | Longer heading |\n| --- | --- |\n| Value | Result |\n"


def Initialize(temporaryPath: Path, files: dict[str, str]) -> Path:
    """Set up a Git index with the selected source fixtures."""

    if shutil.which("git") is None:
        pytest.skip("Repository quality tests require Git")

    root = temporaryPath / "project"
    root.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=root, check=True)

    for name, content in files.items():
        source = root / name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(content, encoding="utf-8")

    if files:
        subprocess.run(["git", "add", "--", *files], cwd=root, check=True)

    return root


def Run(root: Path, report: Path, *allowed: str) -> subprocess.CompletedProcess[str]:
    """Invoke the script under isolated Python from the subject's working directory."""

    arguments = [sys.executable, "-IS", str(TOOL_PATH), "--project-root", str(root),
                 "--output", str(report.parent.resolve() / report.name)]

    for atom in allowed:
        arguments.extend(("--allow-license", atom))

    return subprocess.run(arguments, cwd=root, text=True, capture_output=True, check=False)


def test_ReportsExplicitMatchAndReadsOnlyTrackedSources(tmp_path: Path) -> None:
    """SPDX alternatives and ordinary source pass without running the source or importing it."""

    source = "raise AssertionError('subject Python must never be executed')\n"
    root = Initialize(tmp_path, {
        "pyproject.toml": '[project]\nlicense = "Apache-2.0 OR MIT"\n',
        "README.md": "# Intro\n",
        "module.py": source,
    })
    (root / "fuzzy1337").mkdir()
    (root / "fuzzy1337/__init__.py").write_text(source, encoding="utf-8")
    (root / "ignored.md").write_text(DRIFTING_TABLE, encoding="utf-8")
    (root / "ignored.py").write_text("def invalid(\n", encoding="utf-8")
    report = tmp_path / "report.json"

    process = Run(root, report, "Apache-2.0", "BSD-3-Clause")

    assert process.returncode == 0, process.stderr
    assert json.loads(report.read_text(encoding="utf-8")) == {
        "status": "pass",
        "license": {"status": "allow", "reason": "explicit-policy"},
        "markdown": {"checked": 1, "issues": []},
        "python": {"checked": 1, "issues": []},
    }


def test_ReportsMismatchAndLocationsWithoutContents(tmp_path: Path) -> None:
    """A failed report retains each check and does not include declaration or source text."""

    root = Initialize(tmp_path, {
        "pyproject.toml": '[project]\nlicense = "Unexpected-License"\n',
        "README.md": DRIFTING_TABLE,
        "src/module.py": "PRIVATE_SOURCE = ;\n",
    })
    report = tmp_path / "report.json"

    process = Run(root, report, "Apache-2.0")

    assert process.returncode == 1, process.stderr
    contents = report.read_text(encoding="utf-8")
    assert json.loads(contents) == {
        "status": "fail",
        "license": {"status": "unknown", "reason": "unconfigured-atoms"},
        "markdown": {"checked": 1, "issues": ["README.md"]},
        "python": {"checked": 1, "issues": [{"path": "src/module.py", "line": 1, "column": 18}]},
    }
    assert "Unexpected-License" not in contents + process.stderr
    assert "PRIVATE_SOURCE" not in contents + process.stderr
    assert (root / "README.md").read_text(encoding="utf-8") == DRIFTING_TABLE


@pytest.mark.parametrize("metadata,reason", [
    ({}, "pyproject-absent"),
    ({"pyproject.toml": '[project]\nname = "sample"\n'}, "license-absent"),
])
def test_DocsOnlyReportLicenseNotAssessed(
    tmp_path: Path, metadata: dict[str, str], reason: str,
) -> None:
    """Documentation counts as coverage and a missing declaration has a separate state."""

    root = Initialize(tmp_path, {**metadata, "README.md": "# Intro\n"})
    report = tmp_path / "report.json"

    process = Run(root, report)

    assert process.returncode == 0, process.stderr
    assert json.loads(report.read_text(encoding="utf-8"))["license"] == {
        "status": "not_assessed", "reason": reason,
    }


@pytest.mark.parametrize("files,allowed", [
    ({}, ("Apache-2.0",)),
    ({"pyproject.toml": '[project]\nlicense = "Apache-2.0"\n'}, ()),
    ({"pyproject.toml": "[project\nPRIVATE_TOML"}, ("Apache-2.0",)),
    ({"README.md": "# Intro\n"}, ("Apache-2.0 OR MIT",)),
])
def test_InvalidOrUncoveredRunProducesNoReport(
    tmp_path: Path, files: dict[str, str], allowed: tuple[str, ...],
) -> None:
    """An incomplete check fails without publishing a result or printing TOML contents."""

    root = Initialize(tmp_path, files)
    report = tmp_path / "report.json"

    process = Run(root, report, *allowed)

    assert process.returncode == 2, process.stderr
    assert not report.exists()
    assert "PRIVATE_TOML" not in process.stderr


def test_RejectsTrackedFileReplacedWithSymlink(tmp_path: Path) -> None:
    """A tracked source currently pointing outside the checkout is unavailable."""

    root = Initialize(tmp_path, {"module.py": "name = 'tracked'\n"})
    report = tmp_path / "report.json"
    outside = tmp_path / "outside.py"
    outside.write_text("name = 'outside'\n", encoding="utf-8")
    source = root / "module.py"
    source.unlink()

    try:
        source.symlink_to(outside)

    except (OSError, NotImplementedError):
        pytest.skip("This installation does not allow symlinks")

    assert Run(root, report).returncode == 2
    assert not report.exists()


def test_ExistingAndInProjectReportsAreRejected(tmp_path: Path) -> None:
    """A prior report stays untouched, and validation never writes into the subject."""

    root = Initialize(tmp_path, {"README.md": "# Intro\n"})
    report = tmp_path / "report.json"
    report.write_text("existing\n", encoding="utf-8")
    inside = root / "report.json"

    assert Run(root, report).returncode == 2
    assert report.read_text(encoding="utf-8") == "existing\n"
    assert Run(root, inside).returncode == 2
    assert not inside.exists()


def test_UntrackedPyprojectIsNotAnAllowResult(tmp_path: Path) -> None:
    """An untracked declaration does not substantiate a license match."""

    root = Initialize(tmp_path, {"module.py": "name = 'tracked'\n"})
    (root / "pyproject.toml").write_text('[project]\nlicense = "Apache-2.0"\n', encoding="utf-8")
    report = tmp_path / "report.json"

    assert Run(root, report, "Apache-2.0").returncode == 0
    contents = json.loads(report.read_text(encoding="utf-8"))
    assert contents["license"] == {"status": "not_assessed", "reason": "pyproject-untracked"}
    assert contents["python"] == {"checked": 1, "issues": []}


def test_MissingTrackedPyprojectFailsAnOtherwiseCoveredProject(tmp_path: Path) -> None:
    """A tracked declaration that disappeared from the working tree is an input failure."""

    root = Initialize(tmp_path, {"README.md": "# Intro\n", "pyproject.toml": "[project]\n"})
    (root / "pyproject.toml").unlink()
    report = tmp_path / "report.json"

    assert Run(root, report).returncode == 2
    assert not report.exists()


def test_UnrelatedGitEnvironmentDoesNotChangeScope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller's Git index setting cannot change which checkout's sources get checked."""

    root = Initialize(tmp_path, {"README.md": "# Intro\n"})
    monkeypatch.setenv("GIT_INDEX_FILE", os.fspath(tmp_path / "missing-index"))
    report = tmp_path / "report.json"

    assert Run(root, report).returncode == 0
    assert json.loads(report.read_text(encoding="utf-8"))["markdown"]["checked"] == 1


def test_CompileTimeSyntaxErrorCannotPass(tmp_path: Path) -> None:
    """A module-level return fails even though an AST can be constructed."""

    root = Initialize(tmp_path, {"source.py": "return 1\n"})
    report = tmp_path / "report.json"
    result = Run(root, report)

    assert result.returncode == 1, result.stderr
    issue, = json.loads(report.read_text(encoding="utf-8"))["python"]["issues"]
    assert issue["line"] == 1 and issue["path"] == "source.py"


@pytest.mark.skipif(os.name == "nt", reason="Windows disallows control characters in file names")
def test_LiteralCarriageReturnInMarkdownFilename(tmp_path: Path) -> None:
    """Keep the original file name intact in NUL-delimited Git output."""

    name = "chapter\rnotes.md"
    root = Initialize(tmp_path, {name: DRIFTING_TABLE})
    report = tmp_path / "report.json"
    result = Run(root, report)

    assert result.returncode == 1, result.stderr
    assert json.loads(report.read_text(encoding="utf-8"))["markdown"]["issues"] == [name]
