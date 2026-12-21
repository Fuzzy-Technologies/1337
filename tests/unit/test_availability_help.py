# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify that unavailable capabilities are explained only as static help."""

from io import StringIO

import pytest

from fuzzy1337.cli import GetCommandRegistry, Main
from fuzzy1337.shell import InteractiveShell


def test_AvailabilityHelpIsStaticAndSeparate(capsys, monkeypatch, tmp_path):
    """Show the same notice in both interfaces without dispatch or output files."""

    def RejectDispatch(*args, **kwargs):
        """Fail if help starts a product operation."""

        raise AssertionError("Static help dispatched a product operation")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(InteractiveShell, "RunLocalCommand", RejectDispatch)
    output = StringIO()
    shell = InteractiveShell(stdin=StringIO(), stdout=output)
    prior = shell.State
    shell.onecmd("help availability")
    notice = output.getvalue().strip()

    assert notice.startswith("Unavailable in this release")
    assert notice.count("Not implemented") == 3
    for label in ("Extended web assessments", "Automated authenticated API checks",
                  "Interactive attack-path showcase"):
        assert any(line.strip().startswith(label) and line.endswith("Not implemented")
                   for line in notice.splitlines()), f"Missing unavailable status for {label}"

    assert "Saved report graphs remain available for offline review." in notice
    assert "No result is produced" in notice
    assert "Do not count unavailable checks as passed" in notice
    assert Main(["help", "availability"]) == 0
    assert capsys.readouterr().out.strip() == notice
    assert Main(["help"]) == 0
    summary = capsys.readouterr().out.strip()
    assert "1337 help availability" in summary and summary.endswith(notice)

    with pytest.raises(SystemExit) as result:
        Main(["--help"])

    assert result.value.code == 0
    assert capsys.readouterr().out.strip().endswith(notice)
    output.seek(0)
    output.truncate()
    shell.onecmd("help")
    assert "help availability" in output.getvalue()
    assert output.getvalue().strip().endswith(notice)
    assert shell.State == prior
    assert not list(tmp_path.iterdir()), "Help must not produce evidence or reports"
    assert GetCommandRegistry().Resolve("availability") is None
    assert "availability" not in shell.completenames("avail")


@pytest.mark.parametrize("arguments", [
    ["availability"], ["help", "availability", "extra"], ["help", "availability", "--json"],
])
def test_HelpDoesNotRegisterAnAction(arguments, capsys):
    """Reject unsupported invocations without a successful command result."""

    with pytest.raises(SystemExit) as result:
        Main(arguments)

    assert result.value.code == 2
    assert not capsys.readouterr().out
