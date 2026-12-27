# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify the code pulse on synthetic, offline source and diagnostic fixtures."""

import json
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from tools import code_pulse

_RUFF = Path.cwd() / "fake-ruff"
_MARKER = "Q7" + "v9Ks28Z"
_ERROR = r"^Could not analyze code pulse inputs or run Ruff\.$"


def _Write(root: Path, name: str, contents: str) -> Path:
    """Write synthetic source at a path under the test root."""

    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")
    return path


def _StubRuff(
    monkeypatch: pytest.MonkeyPatch, output: list[dict[str, object]],
) -> list[tuple[list[str], dict[str, object]]]:
    """Record Ruff invocations with predetermined synthetic responses."""

    calls: list[tuple[list[str], dict[str, object]]] = []

    def Run(arguments: list[str], **options: object) -> subprocess.CompletedProcess[bytes]:
        """Emit mock JSON diagnostics without running Ruff."""

        calls.append((arguments, options))
        return subprocess.CompletedProcess(
            arguments, int(bool(output)), json.dumps(output).encode(),
        )

    monkeypatch.setattr(subprocess, "run", Run)
    return calls


def _Diagnostic(path: Path, code: str, line: int, message: str) -> dict[str, object]:
    """Build a synthetic diagnostic with identifying data that must be discarded."""

    return {
        "filename": str(path), "code": code, "location": {"row": line, "column": 1},
        "message": message, "fix": {"message": _MARKER},
    }


def test_MapsOnlySelectedRuffFindings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify all supported Ruff mappings, score extraction, redaction and argument boundaries."""

    sources = [_Write(tmp_path, name, "pass\n") for name in ("b.py", "a.py")]
    rules = ["F401", "F811", "F821", "F841", "B006", "B008", "B023", "C901"]
    diagnostics = [
        _Diagnostic(sources[0], code, index, f"`HiddenName` {_MARKER} (12 > 10)")
        for index, code in enumerate(rules, start=1)
    ]
    calls = _StubRuff(monkeypatch, diagnostics[::-1])
    result = code_pulse.Analyze(tmp_path, sources, _RUFF, 10)

    assert result == {"checked": 2, "max_complexity": 10, "issues": [
        {"rule": f"ruff-{code}" if code != "C901" else "python-complexity", "path": "b.py",
         "line": index, "value": 12 if code == "C901" else None,
         "related": None, "related_line": None}
        for index, code in enumerate(rules, start=1)
    ]}
    [(arguments, options)] = calls
    assert arguments[0] == str(_RUFF)
    assert arguments[arguments.index("--") + 1:] == [str(path) for path in sources[::-1]]
    assert {"--isolated", "--no-cache", "--no-respect-gitignore", "--no-fix", "--ignore-noqa"} <= (
        set(arguments)
    )
    assert arguments[arguments.index("--config") + 1] == "lint.mccabe.max-complexity = 10"
    assert options["env"] == {}
    assert options["stderr"] == subprocess.DEVNULL


def test_SkipsInvalidPythonAndNeverRunsSubjectCode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """Leave syntax diagnostics to compilation and still inspect simple literal assignments."""

    invalid = _Write(tmp_path, "invalid.py", f'api_key = "{_MARKER}"\ndef invalid(\n')
    invalidScope = _Write(tmp_path, "invalid_scope.py", "return 1\n")
    valid = _Write(tmp_path, "subject.py", "raise AssertionError('execution must never occur')\n")
    calls = _StubRuff(monkeypatch, [])

    result = code_pulse.Analyze(tmp_path, [invalid, invalidScope, valid], _RUFF, 10)

    assert result == {"checked": 3, "max_complexity": 10, "issues": [
        {"rule": "possible-secret", "path": "invalid.py", "line": 1,
         "value": None, "related": None, "related_line": None},
    ]}
    assert calls[0][0][-1:] == [str(valid)]
    assert capsys.readouterr() == ("", "")


def test_MatchesExactNontrivialBodiesOnce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ignore docstrings and trivial bodies and suppress redundant nested clones."""

    inner = "    def Nested(value):\n        first = value + 1\n        second = first * 2\n"
    outer = inner + "        return second\n    return Nested(value)\n"
    first = _Write(tmp_path, "a.py", "def Original(value):\n    'first description'\n" + outer)
    copy = _Write(tmp_path, "b.py", "def Copy(value):\n    'second description'\n" + outer)
    variant = _Write(tmp_path, "c.py", "def Original(value):\n" + outer.replace(" * 2", " * 3"))
    trivial = _Write(tmp_path, "d.py", "def A(value):\n    return value\ndef B(v):\n    return v\n")
    _StubRuff(monkeypatch, [])

    result = code_pulse.Analyze(tmp_path, [copy, variant, trivial, first], _RUFF, 10)

    assert result["issues"] == [
        {"rule": "python-duplicate", "path": "b.py", "line": 1, "value": None,
         "related": "a.py", "related_line": 1},
    ]


@pytest.mark.parametrize(("name", "contents", "lines"), [
    ("config.json", '{"api_key": "VALUE", "password": "<replace-me>"}\n', [1]),
    ("config.toml", 'api_key = "VALUE"\nprivate_key = "${KEY_FROM_ENV}"\n', [1]),
    ("config.yml", "token: ${{ github.token }}\napiKey: VALUE\n", [2]),
    ("config.yaml", "token:    ${{ secrets.KEY }}\nsecret:    {{ config.secret }}\n", []),
    ("config.ini", "[settings]\npassword=VALUE\n; password=VALUE\n", [2]),
    ("service.env.example", "export APP_PASSWORD=VALUE\nOTHER_PASSWORD=your-password\n", [1]),
    ("config.properties", "spring.datasource.password: VALUE\n# password=VALUE\n", [1]),
    ("config.py", '''
apiKey = "VALUE"
config = {"client_secret": "VALUE", "password": "${APP_PASSWORD}"}
config["access_token"] = b"VALUE"
config.private_key: str = "VALUE"
config.Set(auth_token="VALUE", other_key="VALUE")
password = config.FromEnv("APP_PASSWORD")
''', [2, 3, 4, 5, 6]),
    ("config.py", '''
helpText = {
    "possible-secret": "Review the possible embedded secret privately. "
                       "Rotate it if genuine."
}
passphrase = "tesseract thimble river copper"
''', [6]),
    ("config.yaml", "private_key: |\n  -----BEGIN OPENSSH " + "PRIVATE KEY-----\n", [2]),
])
def test_FindsRedactedLiteralLocations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, contents: str, lines: list[int],
) -> None:
    """Detect only likely hardcoded literals across supported sources with no value leakage."""

    source = _Write(tmp_path, name, contents.replace("VALUE", _MARKER))
    _StubRuff(monkeypatch, [])

    result = code_pulse.Analyze(tmp_path, [source], _RUFF, 10)

    assert result == {"checked": 1, "max_complexity": 10, "issues": [
        {"rule": "possible-secret", "path": name, "line": line,
         "value": None, "related": None, "related_line": None} for line in lines
    ]}


@pytest.mark.parametrize("response", [
    lambda path: (2, _MARKER.encode()),
    lambda path: (1, _MARKER.encode()),
    lambda path: (1, b'[]'),
    lambda path: (0, json.dumps([_Diagnostic(path, "F401", 1, _MARKER)]).encode()),
    lambda path: (1, json.dumps([
        _Diagnostic(path.parent / "outside.py", "F401", 1, _MARKER),
    ]).encode()),
    lambda path: (1, json.dumps([_Diagnostic(path, "F401", 0, _MARKER)]).encode()),
    lambda path: (1, json.dumps([_Diagnostic(path, "C901", 1, _MARKER)]).encode()),
    lambda path: (1, json.dumps([_Diagnostic(path, "invalid-syntax", 1, _MARKER)]).encode()),
])
def test_FailsClosedOnToolErrorsWithoutSecrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    response: Callable[[Path], tuple[int, bytes]],
) -> None:
    """Treat failed or inconsistent tool responses as incomplete with a fixed diagnostic."""

    path = _Write(tmp_path, "module.py", "pass\n")

    def Run(arguments: list[str], **_options: object) -> subprocess.CompletedProcess[bytes]:
        """Return a malformed diagnostic or a synthetic tool failure."""

        status, stdout = response(path)
        return subprocess.CompletedProcess(arguments, status, stdout, stderr=_MARKER.encode())

    monkeypatch.setattr(subprocess, "run", Run)

    with pytest.raises(RuntimeError, match=_ERROR) as error:
        code_pulse.Analyze(tmp_path, [path], _RUFF, 10)

    assert error.value.__context__ is None
    assert error.value.__cause__ is None
    assert capsys.readouterr() == ("", "")


def test_RejectsMissingToolAndUnreadableInput(tmp_path: Path) -> None:
    """Fail closed when required files cannot be opened, using an identical redacted error."""

    path = _Write(tmp_path, "module.py", "pass\n")

    for source in (path, tmp_path / "missing.py"):
        with pytest.raises(RuntimeError, match=_ERROR):
            code_pulse.Analyze(tmp_path, [source], tmp_path / "missing-ruff", 10)
