# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Pure demo approval, path, parser and partial-publication failure contracts."""

from __future__ import annotations

import json
from io import StringIO

import pytest

from fuzzy1337 import demo
from fuzzy1337.demo_commands import RunDemoCommands
from fuzzy1337.report_commands import ReportFailure


@pytest.mark.parametrize("arguments", [[], ["remote", "root"], ["local"],
                                       ["local", "root", "--token=synthetic-secret"]])
@pytest.mark.parametrize("json_output", [False, True])
def test_ParserRejectsWithoutEchoingRejectedArguments(arguments, json_output) -> None:
    """Malformed command diagnostics cannot retain a secret-shaped rejected argument."""

    output = StringIO()
    assert RunDemoCommands(arguments, output, json_output=json_output) == 2, (
        "Malformed demo arguments must return configuration status two."
    )
    assert "synthetic-secret" not in output.getvalue(), (
        "Rejected secret-shaped arguments must not enter diagnostics."
    )

    if json_output:
        assert json.loads(output.getvalue())["failure"] == "configuration", (
            "JSON parse rejection must retain its configuration category."
        )


def test_SavedWebDemoRequiresTheExactPersistedScanForReports(tmp_path) -> None:
    """Exercise the bundled workflow through the command and reject a mismatched replay."""

    from fuzzy1337.web_saved_scan_report import ReopenSavedWebScan

    root = tmp_path / "saved-response-output"
    output = StringIO()
    assert RunDemoCommands(["saved-web", str(root)], output, json_output=True) == 0, (
        "The bundled offline command must reach verified report publication."
    )
    outcome = json.loads(output.getvalue())
    assert outcome["finding_count"] == 7 and outcome["evidence_verified"] is True, (
        "Canonical findings and retained evidence must both contribute to completion."
    )
    scan = json.loads((root / "scan-summary.json").read_bytes())
    receipt = {name: outcome[name] for name in (
        "workspace_revision", "model_revision", "evidence_record_id",
        "finding_count", "observation_count",
    )}
    differentCounts = {**scan, "counts": {**scan["counts"], "observations": 0}}
    differentReceipt = {**receipt, "finding_count": 0}

    for selected, acknowledgement in ((differentCounts, receipt), (scan, differentReceipt)):
        with pytest.raises(demo.DemoFailure, match="reopen"):
            ReopenSavedWebScan(root / "workspace", selected, acknowledgement)

    from fuzzy1337.web_saved_overview import BuildSavedWebOverview

    first, second, *remainder = scan["inputs"]
    reordered = [
        {**first, "input_sha256": second["input_sha256"]},
        {**second, "input_sha256": first["input_sha256"]},
        *remainder,
    ]
    unrelated = [{**first, "input_sha256": "1" * 64}, second, *remainder]

    for substituted in (reordered, unrelated):
        with pytest.raises(ValueError, match="verified scan and matching receipt"):
            BuildSavedWebOverview({**scan, "inputs": substituted}, receipt, bundledDemo=True)


def test_SavedWebDemoKeepsInvalidOutputAndInterruptionDistinct(tmp_path, monkeypatch) -> None:
    """Present refusal or cancellation without exposing selected paths or claiming completion."""

    from fuzzy1337 import demo_saved_web

    def Interrupt(*args, **kwargs) -> None:
        """Interrupt publishing the selected synthetic originals."""

        raise ReportFailure("cancelled", 130)

    monkeypatch.setattr(demo_saved_web, "PublishReport", Interrupt)
    marker = "private-location-marker"
    cases = (
        (tmp_path / "missing-parent" / marker, (), 2, "failed", "configuration"),
        (tmp_path / (marker + "-approved"), ("--approve-safe-http",), 2, "failed", "configuration"),
        (tmp_path / marker, (), 130, "cancelled", "inputs"),
    )

    for root, options, status, state, phase in cases:
        output = StringIO()
        assert RunDemoCommands(["saved-web", str(root), *options], output, json_output=True) == (
            status
        ), "Keep offline refusal and interrupted publication as distinct statuses."
        rendered = output.getvalue()
        outcome = json.loads(rendered)
        assert marker not in rendered and outcome["command"] == "demo.saved-web" and (
            outcome["state"], outcome["phase"]
        ) == (state, phase), "Only the fixed cancellation or configuration outcome is reportable."
        assert not (root / "workspace").exists(), (
            "Invalid or interrupted output must not publish a completed workspace."
        )


def test_NewPhysicalRootValidationDoesNotCreateIt(tmp_path) -> None:
    """Valid path selection is separate from the later exclusive ownership acquisition."""

    root = tmp_path / "fresh root"
    assert demo.RequireNewDemoRoot(root) == root.absolute(), (
        "Valid selection must return the exact absolute physical root."
    )
    assert not root.exists(), (
        "Pure path validation must not acquire the output directory."
    )


@pytest.mark.parametrize("published", [False, True])
def test_ArtifactPublicationFailureRetainsOwnerAcknowledgement(tmp_path, monkeypatch,
                                                              published) -> None:
    """A lost post-link acknowledgement must not be converted into missing or successful output."""

    def Fail(destination, payload) -> None:
        """Raise the report owner's fixed publication failure with its actual acknowledgement."""

        raise ReportFailure("publication", published=published)

    monkeypatch.setattr(demo, "PublishReport", Fail)
    artifacts = []

    with pytest.raises(ReportFailure) as caught:
        demo.SaveDemoArtifact(tmp_path, "receipt.json", {"actual": True}, artifacts)

    assert caught.value.published is published, (
        "Publication failure must preserve the report owner acknowledgement."
    )
    assert artifacts == (["receipt.json"] if published else []), (
        "Only confirmed published material may enter the artifact index."
    )


@pytest.mark.parametrize("name", ["existing", "embedded\ncontrol", "../traversal"])
def test_DemoRejectsAmbiguousOrExistingDestinations(tmp_path, name):
    """Refuse a previously owned path or ambiguous name before publishing any demo artifact."""

    (tmp_path / "existing").mkdir()
    with pytest.raises(demo.DemoFailure, match="configuration"):
        demo.RequireNewDemoRoot(tmp_path / name)
