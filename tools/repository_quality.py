# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Run 1337 Code Pulse on tracked files without executing the checked project."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import warnings
from collections.abc import Iterator, Sequence
from pathlib import Path

TRUSTED_ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path[:0] = [str(TRUSTED_ROOT / "src"), str(TRUSTED_ROOT)]

from fuzzy1337.license_policy import EvaluateLicenseExpression, LicensePolicy  # noqa: E402
from tools.markdown_tables import AlignMarkdown, ReadMarkdown  # noqa: E402


class QualityInputError(ValueError):
    """Provide a fixed diagnostic that does not contain project data."""


def CheckedDirectory(path: Path) -> Path:
    """Return an absolute directory after checking every component without following links."""

    absolutePath = path.absolute()

    for component in (*reversed(absolutePath.parents), absolutePath):
        if not stat.S_ISDIR(component.lstat().st_mode):
            raise QualityInputError("A required directory is symbolic or unavailable.")

    return Path(os.path.abspath(absolutePath))


def RequireRegularFile(path: Path) -> None:
    """Require a regular source file under real directories before reading it."""

    CheckedDirectory(path.parent)

    if not stat.S_ISREG(path.lstat().st_mode):
        raise QualityInputError("A required source file is symbolic or unavailable.")


def ConfigureGit(projectRoot: Path) -> None:
    """Select Git outside the subject and use the same local-only settings in both checks."""

    os.chdir(TRUSTED_ROOT)
    searchPaths = []

    for directory in os.get_exec_path():
        path = Path(directory)

        if path.is_absolute() and not path.resolve().is_relative_to(projectRoot):
            searchPaths.append(directory)

    git = shutil.which("git", path=os.pathsep.join(searchPaths)) if searchPaths else None

    if git is None or Path(git).resolve().is_relative_to(projectRoot):
        raise QualityInputError("A Git executable outside the project is required.")

    for key in tuple(os.environ):
        if key.startswith("GIT_"):
            del os.environ[key]

    os.environ.update({
        "PATH": str(Path(git).absolute().parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.fsmonitor",
        "GIT_CONFIG_VALUE_0": "false",
        "GIT_OPTIONAL_LOCKS": "0",
    })


def GitOutput(root: Path, *arguments: str) -> bytes:
    """Run a read-only Git query and keep Git messages private."""

    return subprocess.run(
        ["git", *arguments], cwd=root, capture_output=True, check=True,
    ).stdout


def TrackedSources(root: Path, *patterns: str) -> Iterator[Path]:
    """Yield only index-resolved source paths with regular working-tree files."""

    entries = GitOutput(root, "ls-files", "--stage", "-z", "--", *patterns).split(b"\0")[:-1]

    for entry in entries:
        metadata, name = entry.split(b"\t", 1)
        mode, _, stage = metadata.split()
        relativePath = Path(os.fsdecode(name))

        if mode not in {b"100644", b"100755"} or stage != b"0" or (
            relativePath.anchor or ".." in relativePath.parts
        ):
            raise QualityInputError("Tracked sources require regular, resolved Git entries.")

        path = root / relativePath
        RequireRegularFile(path)

        yield path


def CheckLicense(root: Path, policy: LicensePolicy | None) -> dict[str, object]:
    """Compare only the root pyproject declaration to explicitly configured atoms."""

    metadata = root / "pyproject.toml"

    if metadata not in TrackedSources(root, ":(top,glob)pyproject.toml"):
        present = metadata.exists(follow_symlinks=False)
        reason = "pyproject-untracked" if present else "pyproject-absent"

        return {"status": "not_assessed", "reason": reason}

    with metadata.open("rb") as stream:
        project = tomllib.load(stream).get("project", {})

    if not isinstance(project, dict):
        raise QualityInputError("The pyproject project section must be a table.")

    if "license" not in project:
        return {"status": "not_assessed", "reason": "license-absent"}

    if policy is None:
        raise QualityInputError("A license declaration requires explicit --allow-license atoms.")

    decision = EvaluateLicenseExpression(project["license"], policy)

    return {"status": decision["status"], "reason": decision["reason"]}


def CheckPython(root: Path) -> tuple[int, list[dict[str, object]]]:
    """Compile tracked Python without running it and retain only locations for syntax findings."""

    sources = tuple(TrackedSources(root, "*.py"))
    issues: list[dict[str, object]] = []

    for path in sources:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                compile(path.read_bytes(), "<tracked source>", "exec", dont_inherit=True)

        except SyntaxError as error:
            issues.append({"path": path.relative_to(root).as_posix(), "line": error.lineno,
                           "column": error.offset})

    return len(sources), issues


def WriteReport(output: Path, report: dict[str, object]) -> None:
    """Publish a complete report exclusively, including when several checks run concurrently."""

    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        prepared = Path(directory) / "report.json"
        prepared.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        os.link(prepared, output)


def CheckPulse(root: Path, executable: Path | None, limit: int | None) -> dict[str, object]:
    """Use a trusted Ruff installation and only regular files in the subject index."""

    from tools.code_pulse import Analyze

    if limit is not None and not 1 <= limit <= 100:
        raise QualityInputError("Choose --max-complexity between 1 and 100.")

    if executable is None or not executable.is_absolute():
        raise QualityInputError("Provide the absolute path to a trusted --ruff executable.")

    RequireRegularFile(executable)

    if executable.resolve().is_relative_to(root) or not os.access(executable, os.X_OK):
        raise QualityInputError("Ruff must be executable and installed outside the project.")

    sources = tuple(TrackedSources(
        root, "*.py", "*.json", "*.toml", "*.yaml", "*.yml", "*.ini", "*.properties",
        "*.env", "*.env.*",
    ))

    try:
        return Analyze(root, sources, executable, limit or 10)

    except RuntimeError:
        raise QualityInputError("Code Pulse could not complete its offline checks.") from None


def Main(arguments: Sequence[str] | None = None) -> int:
    """Write a pass or fail report for covered checks, or return 2 for an incomplete run."""

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-license", action="append", metavar="ATOM")
    parser.add_argument("--code-pulse", action="store_true",
                        help="Include Python and UTF-8 configuration checks")
    parser.add_argument("--ruff", type=Path, help="Absolute path to trusted Ruff 0.17.6")
    parser.add_argument("--max-complexity", type=int, help="McCabe limit 1 to 100 (default 10)")
    options = parser.parse_args(arguments)

    try:
        if not (sys.flags.isolated and sys.flags.no_site):
            raise QualityInputError("Start this command with python -IS.")

        if not options.code_pulse and (options.ruff or options.max_complexity is not None):
            raise QualityInputError("Ruff options require --code-pulse.")

        root = CheckedDirectory(options.project_root)
        output = CheckedDirectory(options.output.parent) / options.output.name

        if output.is_relative_to(root) or output.exists(follow_symlinks=False):
            raise QualityInputError("Choose a fresh report path outside the project.")

        gitMode = (root / ".git").lstat().st_mode

        if not (stat.S_ISDIR(gitMode) or stat.S_ISREG(gitMode)):
            raise QualityInputError("The project root requires regular Git worktree metadata.")

        policy = None

        if options.allow_license:
            try:
                policy = LicensePolicy("repository-quality", allowed=tuple(options.allow_license))

            except ValueError:
                raise QualityInputError("Invalid --allow-license atoms.") from None

        ConfigureGit(root)

        gitScope = GitOutput(root, "rev-parse", "--is-inside-work-tree", "--show-prefix")

        if gitScope.splitlines() != [b"true", b""]:
            raise QualityInputError("The project root must be a Git worktree root.")

        licenseResult = CheckLicense(root, policy)
        documents = tuple(TrackedSources(root, "*.md"))
        markdownCount = len(documents)
        markdownIssues = []

        for path in documents:
            text = ReadMarkdown(path)

            if AlignMarkdown(text) != text:
                markdownIssues.append(path.relative_to(root).as_posix())

        pythonCount, pythonIssues = CheckPython(root)

        failed = (licenseResult["status"] in {"deny", "unknown"}
                  or bool(markdownIssues) or bool(pythonIssues))
        report: dict[str, object] = {
            "license": licenseResult,
            "markdown": {"checked": markdownCount, "issues": markdownIssues},
            "python": {"checked": pythonCount, "issues": pythonIssues},
        }
        covered = bool(markdownCount or pythonCount or licenseResult["status"] != "not_assessed")

        if options.code_pulse:
            pulse = CheckPulse(root, options.ruff, options.max_complexity)
            report["pulse"] = pulse
            failed = failed or bool(pulse["issues"])
            covered = covered or bool(pulse["checked"])

        if not covered:
            raise QualityInputError("No declared license, tracked Markdown or tracked Python."
                                    if not options.code_pulse else "No supported tracked inputs.")

        WriteReport(output, {"status": "fail" if failed else "pass", **report})

    except QualityInputError as error:
        print(f"1337 Code Pulse: {error}", file=sys.stderr)

        return 2

    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        print("1337 Code Pulse: could not read project inputs or write the report.",
              file=sys.stderr)

        return 2

    return int(failed)


if __name__ == "__main__":
    raise SystemExit(Main())
