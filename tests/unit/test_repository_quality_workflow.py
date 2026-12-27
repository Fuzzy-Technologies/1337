# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Protect the portable quality workflow's checkout and reporting boundaries."""

import re
from pathlib import Path

from tests.workflow_fixture import ReadWorkflow

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/1337-repository.yml"


def test_BaseCheckRemainsReadOnlyAndReusable() -> None:
    """Both entry points use a pinned checker separate from the analyzed tree."""

    template = ReadWorkflow(WORKFLOW)
    events = template.get("on", template.get(True))
    assert set(events) == {"pull_request", "workflow_call"}
    assert template["name"] == "1337 Code Pulse"
    assert events["pull_request"] == {
        "branches": ["develop", "main", "master"],
        "types": ["opened", "synchronize", "reopened"],
    }
    assert events["workflow_call"]["inputs"] == {
        "allowed-license": {
            "description": "One SPDX license atom allowed by the caller",
            "required": True,
            "type": "string",
        },
    }
    assert template["permissions"] == {"contents": "read"}
    base = template["jobs"]["quality"]
    assert "if" not in base
    subject, checker, runtime, check, upload, gate = base["steps"]

    for step in (subject, checker, runtime, upload):
        assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"])

    assert subject["with"] == {"path": "project", "persist-credentials": False}
    assert checker["with"]["repository"] == "Fuzzy-Technologies/1337"
    assert checker["with"]["path"] == "checker"
    assert checker["with"]["persist-credentials"] is False
    assert re.fullmatch(r"[a-f0-9]{40}", checker["with"]["ref"])
    assert "python -IS checker/tools/repository_quality.py" in check["run"]
    assert '--project-root "$GITHUB_WORKSPACE/project"' in check["run"]
    assert 'if [[ "$status" != 0 && "$status" != 1 ]]; then' in check["run"]
    assert 'print("## 1337 Code Pulse · Base checks")' in check["run"]
    assert "${{" not in check["run"]
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert upload["with"]["path"] == "${{ runner.temp }}/1337-quality.json"
    assert upload["with"]["if-no-files-found"] == "error"
    assert gate["if"] == "steps.check.outputs.status != '0'"
    assert "exit 1" in gate["run"]


def test_ExtendedCheckIsAdvisoryAndOnlyRunsForThisWorkflowsPullRequests() -> None:
    """Keep the advisory job out of callers and propagate action errors."""

    advisory = ReadWorkflow(WORKFLOW)["jobs"]["code-pulse"]
    assert advisory["if"].split(" && ") == [
        "github.event_name == 'pull_request'",
        "github.repository == 'Fuzzy-Technologies/1337'",
        "startsWith(github.workflow_ref, "
        "'Fuzzy-Technologies/1337/.github/workflows/1337-repository.yml@')",
    ]
    assert advisory["permissions"] == {"contents": "read"}
    assert "continue-on-error" not in advisory
    checkout, action = advisory["steps"]
    assert checkout["uses"] == "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    assert checkout["with"] == {"persist-credentials": False}
    assert action["uses"] == (
        "Fuzzy-Technologies/1337-action@e0d15c7c7d020427fe13bd4e36ef88eec031082c"
    )
    assert action["with"] == {
        "allowed-license": "Apache-2.0",
        "fail-on-findings": "false",
        "upload-sarif": "false",
    }
    assert "continue-on-error" not in action
