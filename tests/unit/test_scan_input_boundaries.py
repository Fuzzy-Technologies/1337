# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Offline CLI checks for operator consent, refusal classification and private diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fuzzy1337 import native_configuration_workflow, native_image_workflow
from fuzzy1337.artifact_policy import ArtifactDenialReason, ArtifactDeniedError
from fuzzy1337.cli import Main
from fuzzy1337.native_configuration_material import NativeConfigurationMaterialError
from fuzzy1337.native_image_observation import NativeImageObservationError


def ArtifactArguments(root: Path, action: str, profile: str) -> list[str]:
    """Supply explicit but nonexistent paths so unit checks cannot launch a selected tool."""

    arguments = ["scan", action, str(root / "workspace"), "--profile", profile,
                 "--owner", "operator:local", "--read-consent-reference", "consent:read",
                 "--executable", str(root / "private-tool")]
    if action == "image":
        return [*arguments, "--archive", "private-archive.tar"]

    return [*arguments, "--type", "dockerfile", "--logical-path", "Dockerfile",
            "--source", str(root / "private-source")]


@pytest.mark.parametrize(("action", "profile", "options"), [
    ("image", "synthetic", []),
    ("image", "native", ["--plan"]),
    ("image", "native", ["--cache-directory", "cache", "--plan", "--material", "private-data"]),
    ("image", "native", ["--cache-directory", "cache", "--scope", "local", "--plan"]),
    ("image", "native", ["--cache-directory", "cache", "--plan", "--approve-safe-image"]),
    ("image", "native", ["--cache-directory", "cache", "--plan", "--report-format", "json"]),
    ("config", "synthetic", []),
    ("config", "native", ["--plan", "--producer", "private-data"]),
    ("config", "native", ["--policy", "private-policy"]),
    ("config", "native", ["--plan", "--approve-safe-configuration"]),
    ("config", "native", ["--plan", "--events-json"]),
])
def test_ArtifactCommandRejectsAmbiguousSelectionBeforeWorkspace(
    tmp_path, capsys, action, profile, options,
):
    """Reject incomplete or ambiguous selections without creating state or showing private input."""

    with pytest.raises(SystemExit) as failure:
        Main([*ArtifactArguments(tmp_path, action, profile), *options])

    captured = capsys.readouterr()
    assert failure.value.code == 2 and not captured.out, "Invalid selections must fail in parsing"
    assert "Invalid command arguments" in captured.err and "private-" not in captured.err, (
        "Parser errors must exclude private path material"
    )
    assert list(tmp_path.iterdir()) == [], "A refused command must not create workspace state"


@pytest.mark.parametrize("action", ["config", "image"])
@pytest.mark.parametrize(("reason", "code", "exitCode"), [
    ("material", "provider", 4),
    (ArtifactDenialReason.AUTHORITY_DENIED, "authorization", 3),
    (ArtifactDenialReason.STORAGE, "storage", 4),
])
def test_NativeArtifactPlanRetainsReadConsentAndSanitizesRefusal(
    tmp_path, monkeypatch, capsys, action, reason, code, exitCode,
):
    """A read-only plan keeps source consent distinct from scope and presents typed refusals."""

    module = native_configuration_workflow if action == "config" else native_image_workflow
    planner = "PlanNativeConfigurationScan" if action == "config" else "PlanNativeImageScan"
    materialError = (NativeConfigurationMaterialError if action == "config"
                     else NativeImageObservationError)
    observed = []

    async def Refuse(root, owner, selection, **options):
        """Refuse the request at the SDK boundary, before any provider or acquisition starts."""

        observed.append((root, owner, selection.read_consent.actor_ref,
                         selection.read_consent.record_ref, options["scope_id"],
                         options["policy_provider"]))
        assert options["timeout_seconds"] == 30, "The plan must retain its bounded timeout"
        if reason == "material":
            raise materialError("private-provider-detail")

        raise ArtifactDeniedError(reason)

    monkeypatch.setattr(module, planner, Refuse)
    arguments = ArtifactArguments(tmp_path, action, "native")
    if action == "image":
        arguments.extend(["--cache-directory", "cache"])
    assert Main([*arguments, "--plan", "--json"]) == exitCode, "The CLI changed the refusal status"
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert observed == [(tmp_path / "workspace", "operator:local", "operator:local",
                         "consent:read", None, None)], "Read consent cannot imply policy authority"
    assert result["state"] == "failed" and result["failure"]["code"] == code, (
        "Unavailable material, denied authority and uncertain storage have distinct classifications"
    )
    assert not captured.err and "private-" not in captured.out, "Private material was reflected"
    assert list(tmp_path.iterdir()) == [], "A failed read-only plan wrote workspace state"


def test_PrivateCaCliRefusesMalformedTrustMaterialBeforePersistingAnyJob(tmp_path, capsys):
    """The public CLI must bind TLS material before a request or any durable workspace update."""

    root = str(tmp_path / "workspace")
    target = "https://127.0.0.1:1/health"
    assert Main(["workspace", "create", root, "--id", "local", "--name", "Local"]) == 0, (
        "Initialize the ordinary workspace through its public entry point"
    )
    assert Main(["scope", "create", root, "--id", "tls", "--allow-url", target]) == 0, (
        "Register the exact endpoint without granting implicit authority"
    )
    capsys.readouterr()
    assert Main(["workspace", "open", root, "--json"]) == 0, "Read the initial workspace state"
    before = json.loads(capsys.readouterr().out)
    status = Main(["scan", "quick", root, "--scope", "tls", "--owner", "operator:local",
                   "--target", target, "--tls-ca-der", "private-malformed-value", "--json"])
    captured = capsys.readouterr()
    assert status == 2 and json.loads(captured.out)["failure"]["code"] == "invalid_configuration", (
        "An invalid CA must be rejected before starting a job"
    )
    assert not captured.err and "private-" not in captured.out, "Invalid CA input was reflected"
    assert Main(["workspace", "open", root, "--json"]) == 0, "The original workspace must reopen"
    assert json.loads(capsys.readouterr().out) == before, "A rejected TLS selection changed state"
