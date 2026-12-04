# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check Docker lifecycle review validation without changing the existing import profile."""

from __future__ import annotations

import json

import pytest

from fuzzy1337.model import LocalModelStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.runtime_helpers import Arguments, Context, Run


@pytest.mark.parametrize(("field", "value"), [
    ("RestartCount", -1),
    ("RestartCount", 2 ** 53),
    ("RestartCount", False),
    ("RestartCount", 1.0),
    ("RestartCount", "SYNTHETIC_REJECTED_COUNT"),
    ("Restarting", "SYNTHETIC_REJECTED_FLAG"),
    ("Paused", 1),
    ("OOMKilled", {"detail": "SYNTHETIC_REJECTED_FLAG"}),
])
def test_DockerLifecycleRefusesMalformedDiagnosticsIndependentlyOfV1Import(
    tmp_path, field, value,
):
    """Fields ignored by v1 remain importable and replayable, even when review rejects them."""

    context = Context(tmp_path)
    root, _, _, _, source = context
    records = json.loads(source.read_bytes())
    target = records[0] if field == "RestartCount" else records[0]["State"]
    target[field] = value
    source.write_text(json.dumps(records), encoding="utf-8")
    status, imported = Run(Arguments(context))
    assert status == 0 and imported["workspace_commit"] == "confirmed", (
        "V1 import must keep its original admission semantics"
    )
    savedModel = LocalModelStore(root).Open()
    savedWorkspace = LocalWorkspaceStore(root).Open()
    status, review = Run(["review-docker-lifecycle", str(root), "--evidence",
                          imported["evidence_id"]])
    assert status == 4 and review == {
        "schema_version": 1,
        "command": "runtime.review-docker-lifecycle",
        "status": "failed",
        "inventory": None,
        "failure": "integrity",
    }, "Malformed selected diagnostics must produce a fixed refusal without source details"
    status, replayed = Run(Arguments(context, evidence_id=imported["evidence_id"]))
    assert status == 0 and replayed["created"] == replayed["updated"] == 0, (
        "Selected diagnostics must remain outside original replay changes"
    )
    assert LocalModelStore(root).Open() == savedModel, "Review or replay changed the saved model"
    assert LocalWorkspaceStore(root).Open() == savedWorkspace, (
        "Review or replay changed the saved workspace"
    )


def test_DockerLifecycleHelpAndHumanSummaryExposeOnlyTheReviewSelectionAndCount(tmp_path):
    """Operators can discover the route, and the human output omits original diagnostics."""

    status, helpText = Run(["review-docker-lifecycle", "--help"], json_output=False)
    assert status == 0 and "review-docker-lifecycle WORKSPACE --evidence sha256:MANIFEST" in (
        helpText
    ), "Static help must document the exact selected manifest"
    context = Context(tmp_path)
    status, imported = Run(Arguments(context))
    assert status == 0, "Legacy originals without extra diagnostics stay admissible"
    args = ["review-docker-lifecycle", str(context[0]), "--evidence", imported["evidence_id"]]
    status, review = Run(args)
    assert status == 0 and [row["lifecycle"] for row in review["inventory"]["containers"]] == [
        {
            "reported_restart_count": None,
            "reported_restarting": None,
            "reported_paused": None,
            "reported_oom_killed": None,
        },
    ] * 2, "Older inspect data without these optional fields must keep all diagnostics unknown"
    status, summary = Run(args, json_output=False)
    assert status == 0 and summary == (
        "runtime.review-docker-lifecycle: succeeded\ncontainers: 2\n"
    ), "The human command must keep a bounded safe summary"
