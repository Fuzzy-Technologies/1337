# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Protect the portable quality workflow's checkout and reporting boundaries."""

import re
from pathlib import Path

from tests.workflow_fixture import ReadWorkflow

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/1337-repository.yml"


def test_OneReadOnlyWorkflowChecksItselfAndCallers():
    """Both entry points use a pinned checker separate from the analyzed tree."""

    template = ReadWorkflow(WORKFLOW)
    events = template.get("on", template.get(True))
    assert set(events) == {"pull_request", "workflow_call"}
    assert events["workflow_call"]["inputs"]["allowed-license"]["required"] is True
    assert template["permissions"] == {"contents": "read"}
    subject, checker, runtime, check, upload, gate = template["jobs"]["quality"]["steps"]

    for step in (subject, checker, runtime, upload):
        assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"])

    assert subject["with"] == {"path": "project", "persist-credentials": False}
    assert checker["with"]["repository"] == "Fuzzy-Technologies/1337"
    assert checker["with"]["path"] == "checker"
    assert checker["with"]["persist-credentials"] is False
    assert re.fullmatch(r"[a-f0-9]{40}", checker["with"]["ref"])
    assert "python -IS checker/tools/repository_quality.py" in check["run"]
    assert '--project-root "$GITHUB_WORKSPACE/project"' in check["run"]
    assert "${{" not in check["run"]
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["path"] == "${{ runner.temp }}/1337-quality.json"
    assert upload["with"]["if-no-files-found"] == "error"
    assert gate["if"] == "steps.check.outputs.status != '0'"
    assert "exit 1" in gate["run"]
