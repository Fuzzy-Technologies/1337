# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Analyze explicitly selected source files and return redacted findings."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import warnings
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import TypedDict

_RUFF_RULES = ("B006", "B008", "B023", "C901", "F401", "F811", "F821", "F841")
_COMPLEXITY = re.compile(r"\(([0-9]+) > ([0-9]+)\)$")
_RUFF_ARGUMENT_BUDGET = 24_000
_RUFF_TIMEOUT = 60
_SECRET_KEY = re.compile(
    r"(?:^|_)(?:password|passwd|passphrase|secret|token|api_key|access_key|private_key|"
    r"signing_key|encryption_key|access_key_id)$",
)
_KEY_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_CONFIG_ENTRY = re.compile(r"""
    (?:^\s*(?:export[ \t]+|-[ \t]+)?|(?<=[{,])\s*)
    (?P<quote>["']?)(?P<key>[\w.-]+)(?P=quote)\s*[:=]\s*
    (?P<value>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\$\{\{[^}]+\}\}|\$\{[^}]+\}|
        (?![\s"'\[{#;])[^,#;}]+)
""", re.VERBOSE)
_PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
_PLACEHOLDER = re.compile(r"""
    ^(?:\$\{[^{}]+\}|\$\{\{.+\}\}|\$\([^)]+\)|\$[\w]+|\{\{.+\}\}|<[^<>]+>|%[\w]+%|
        env:[\w]+|!env(?:_var)?\s+[\w]+|[*xX]+)$
    |^(?:your|example|sample|dummy|placeholder|replace[_ -]?me|change[_ -]?me|redacted|
        fake|mock|test|synthetic)(?:$|[-_ .:/])
    |(?:\b|_)(?:example|placeholder|redacted)(?:\b|_)
    |EXAMPLE$
""", re.IGNORECASE | re.VERBOSE)
_CREDENTIAL_INSTRUCTION = re.compile(
    r"^(?:configure|enter|provide|replace|review|rotate|set|use)\s+(?:an?|the|this|your)\s+"
    r".*\b(?:credentials?|keys?|passphrases?|passwords?|secrets?|tokens?)\b",
    re.IGNORECASE | re.DOTALL,
)


class _Issue(TypedDict):
    """Store approved finding metadata only."""

    rule: str
    path: str
    line: int
    value: int | None
    related: str | None
    related_line: int | None  # External report key.


def _Finding(
    rule: str, path: str, line: int, value: int | None = None,
    related: tuple[str, int] | None = None,
) -> _Issue:
    """Create a finding containing only the rule, locations and score."""

    return {
        "rule": rule, "path": path, "line": line, "value": value,
        "related": related[0] if related else None,
        "related_line": related[1] if related else None,
    }


def _RuffBatches(paths: Sequence[Path]) -> Iterator[list[Path]]:
    """Batch explicit filenames within a conservative command-line size budget."""

    batch: list[Path] = []
    size = 0

    for path in paths:
        argumentSize = len(os.fsencode(path)) + 3

        if batch and size + argumentSize > _RUFF_ARGUMENT_BUDGET:
            yield batch
            batch = []
            size = 0

        batch.append(path)
        size += argumentSize

    if batch:
        yield batch


def _RuffIssues(
    root: Path, paths: Sequence[Path], ruff: Path, maxComplexity: int,
) -> Iterator[_Issue]:
    """Read Ruff findings without retaining its diagnostic text or fixes."""

    arguments = [
        str(ruff), "check", "--isolated", "--no-cache", "--no-respect-gitignore",
        "--no-fix", "--ignore-noqa", "--target-version", "py313", "--output-format", "json",
        "--select", ",".join(_RUFF_RULES), "--config",
        f"lint.mccabe.max-complexity = {maxComplexity}", "--",
    ]

    for batch in _RuffBatches(paths):
        names = {str(path): path.relative_to(root).as_posix() for path in batch}
        process = subprocess.run(
            [*arguments, *names], cwd=root, env={}, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=_RUFF_TIMEOUT, check=False,
        )

        if process.returncode not in (0, 1):
            raise ValueError

        diagnostics = json.loads(process.stdout)

        if not isinstance(diagnostics, list) or bool(diagnostics) != bool(process.returncode):
            raise ValueError

        for diagnostic in diagnostics:
            if not isinstance(diagnostic, dict):
                raise ValueError

            filename = diagnostic.get("filename")
            location = diagnostic.get("location")
            code = diagnostic.get("code")

            if not isinstance(filename, str) or filename not in names:
                raise ValueError

            line = location.get("row") if isinstance(location, dict) else None

            if type(line) is not int or line < 1:
                raise ValueError

            if code not in _RUFF_RULES:
                raise ValueError

            if code == "C901":
                message = diagnostic.get("message")
                match = _COMPLEXITY.search(message) if isinstance(message, str) else None

                if match is None or not int(match[2]) == maxComplexity < int(match[1]):
                    raise ValueError

                yield _Finding("python-complexity", names[filename], line, int(match[1]))

            else:
                yield _Finding(f"ruff-{code}", names[filename], line)


def _LooksSecret(key: str, literal: str) -> bool:
    """Recognize plausible credentials and skip placeholders and instructional copy."""

    words = _KEY_BOUNDARY.sub("_", key).lower().replace("-", "_").replace(".", "_")
    value = literal.strip()

    if len(value) < 8 or not _SECRET_KEY.search(words) or _PLACEHOLDER.search(value):
        return False

    return not (value.endswith((".", "!", "?")) and _CREDENTIAL_INSTRUCTION.match(value))


def _ConfigSecretLines(text: str) -> Iterator[int]:
    """Inspect simple quoted or unquoted values in common text configuration formats."""

    for line, content in enumerate(text.splitlines(), start=1):
        if content.lstrip().startswith(("#", ";", "//")):
            continue

        if _PRIVATE_KEY_HEADER.search(content):
            yield line
            continue

        for match in _CONFIG_ENTRY.finditer(content):
            value = match["value"].strip()

            if value.startswith(("'", '"')):
                value = value[1:-1]

            if _LooksSecret(match["key"], value):
                yield line
                break


def _FieldName(target: ast.AST) -> str:
    """Return a literal assignment target name when statically available."""

    if isinstance(target, ast.Name):
        return target.id

    if isinstance(target, ast.Attribute):
        return target.attr

    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
        return target.slice.value if isinstance(target.slice.value, str) else ""

    return ""


def _PythonFields(node: ast.AST) -> Iterator[tuple[str, ast.AST]]:
    """Yield named values without evaluating expressions or importing subject code."""

    if isinstance(node, ast.Assign):
        for target in node.targets:
            yield _FieldName(target), node.value

    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        yield _FieldName(node.target), node.value

    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                yield key.value, value

    elif isinstance(node, ast.keyword) and node.arg is not None:
        yield node.arg, node.value


def _PythonSecretLines(nodes: Sequence[ast.AST]) -> set[int]:
    """Return redacted locations for literal values and private key headers."""

    lines: set[int] = set()

    for node in nodes:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _PRIVATE_KEY_HEADER.search(node.value):
                lines.add(node.lineno)

        for key, value in _PythonFields(node):
            if isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes)):
                literal = value.value if isinstance(value.value, str) else value.value.decode(
                    "utf-8", errors="replace",
                )

                if _LooksSecret(key, literal):
                    lines.add(value.lineno)

    return lines


def _DuplicateIssues(
    nodes: Sequence[ast.AST], path: str, originals: dict[bytes, tuple[str, int]],
) -> Iterator[_Issue]:
    """Compare nontrivial function bodies and suppress redundant nested findings."""

    functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    for node in nodes:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if ast.get_docstring(node, clean=False) is not None:
                node.body = node.body[1:]

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(node)

    coveredThrough = 0

    for function in sorted(functions, key=lambda node: node.lineno):
        if function.lineno <= coveredThrough:
            continue

        body = ast.Module(body=function.body, type_ignores=[])
        bodyNodes = list(ast.walk(body))
        statements = sum(
            isinstance(node, ast.stmt) and not (
                isinstance(node, ast.Pass)
                or isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            )
            for node in bodyNodes
        )

        if statements < 3 or len(bodyNodes) < 14:
            continue

        fingerprint = hashlib.sha256(ast.dump(body).encode()).digest()
        original = originals.get(fingerprint)

        if original is None:
            originals[fingerprint] = (path, function.lineno)

        else:
            yield _Finding("python-duplicate", path, function.lineno, related=original)
            coveredThrough = function.end_lineno or function.lineno


def _ReadPython(contents: bytes) -> ast.Module | None:
    """Skip syntax errors already owned by the syntax check and suppress compiler warnings."""

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(contents, filename="<tracked source>")
            compile(tree, "<tracked source>", "exec", dont_inherit=True)

    except SyntaxError:
        return None

    return tree


def _Collect(
    root: Path, sources: Sequence[Path], ruff: Path, maxComplexity: int,
) -> list[_Issue]:
    """Collect locations from validated source files and a trusted Ruff executable."""

    pythonPaths: list[Path] = []
    originals: dict[bytes, tuple[str, int]] = {}
    issues: list[_Issue] = []

    for source in sorted(sources, key=lambda path: path.relative_to(root).as_posix()):
        relative = source.relative_to(root).as_posix()
        contents = source.read_bytes()
        secretLines: Iterable[int]

        if source.suffix == ".py":
            tree = _ReadPython(contents)

            if tree is None:
                secretLines = _ConfigSecretLines(contents.decode("utf-8-sig", errors="replace"))

            else:
                pythonPaths.append(source)
                nodes = list(ast.walk(tree))
                secretLines = _PythonSecretLines(nodes)
                issues.extend(_DuplicateIssues(nodes, relative, originals))

        else:
            secretLines = _ConfigSecretLines(contents.decode("utf-8-sig"))

        issues.extend(_Finding("possible-secret", relative, line) for line in secretLines)

    issues.extend(_RuffIssues(root, pythonPaths, ruff, maxComplexity))
    return sorted(issues, key=lambda item: (item["path"], item["line"], item["rule"]))


def Analyze(
    root: Path, sources: Sequence[Path], ruff: Path, maxComplexity: int,
) -> dict[str, object]:
    """Analyze absolute, regular tracked paths from the caller without running project code."""

    if not ruff.is_absolute() or type(maxComplexity) is not int or maxComplexity < 0:
        raise RuntimeError("Invalid code pulse settings.")

    try:
        issues = _Collect(root, sources, ruff, maxComplexity)

    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        issues = None

    if issues is None:
        raise RuntimeError("Could not analyze code pulse inputs or run Ruff.")

    return {"checked": len(sources), "issues": issues, "max_complexity": maxComplexity}
