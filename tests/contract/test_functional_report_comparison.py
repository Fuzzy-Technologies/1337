# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check the offline comparison of two independently selected functional reports."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from fuzzy1337.functional_metrics import (
    BuildReport,
    FunctionalRun,
    OracleCheck,
    RawEvidence,
    RunStatus,
    ScenarioOracle,
    SerializeReport,
)
from tools import functional_coverage
from tools.functional_coverage import BuildCoverage, BuildProfileInventory, CoverageSource
from tools.functional_coverage import Main as CoverageMain

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/compare_functional_reports.py"
SPEC = importlib.util.spec_from_file_location("compare_functional_reports", TOOL)
assert SPEC is not None and SPEC.loader is not None, "Comparison tool source is unavailable"
comparison = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = comparison
SPEC.loader.exec_module(comparison)

SCANNER = "native.web-check"
PROFILE = "owned.synthetic.v1"
BEFORE = comparison.Selection("baseline-1", PROFILE)
AFTER = comparison.Selection("candidate-2", PROFILE)
COVERAGE_COMMAND = (sys.executable, "-m", "tools.functional_coverage")


def Oracle(**changes):
    """Declare complete independent positive, negative and non-applicable checks."""

    oracle = ScenarioOracle("owned.case", "owned", "target-v1", "owned-oracle-v1", (
        OracleCheck("positive", "web.positive", True),
        OracleCheck("negative", "web.negative", False),
        OracleCheck("irrelevant", "web.irrelevant", None, applicable=False),
    ), complete=True, required_evidence=("stdout", "stderr"))
    return replace(oracle, **changes)


def Run(selection, detections=(), **changes):
    """Supply exact synthetic run facts for one selected release."""

    run = FunctionalRun("owned.case", SCANNER, selection.release_id, RunStatus.COMPLETED,
        1.25, detections, evidence=(RawEvidence("stdout", "text/plain", "original\n"),))
    return replace(run, **changes)


def Report(scenarios, runs):
    """Serialize reports through the unchanged functional metrics producer."""

    return SerializeReport(BuildReport(scenarios, runs)).encode("utf-8")


def Compare(before_oracle, after_oracle, before_run, after_run, *, after=AFTER):
    """Compare one selected scenario and expose its exact scenario row."""

    left = Report((before_oracle,), (before_run,) if before_run else ())
    right = Report((after_oracle,), (after_run,) if after_run else ())
    return comparison.CompareReports(left, right, SCANNER, BEFORE, after)["scenarios"][0]


def CoverageFixture():
    """Build a small inert catalog and independently selected saved records."""

    exposed = Oracle(identifier="owned.exposed", checks=(
        OracleCheck("marker", "marker", True),
        OracleCheck("other", "other", None, applicable=False),
    ))
    fixed = replace(exposed, identifier="owned.fixed",
                    checks=(OracleCheck("marker", "marker", False),))
    decoy = replace(fixed, identifier="owned.decoy")
    broken = replace(fixed, identifier="owned.broken")
    unknown = replace(exposed, identifier="owned.unknown", complete=False,
                      checks=(OracleCheck("marker", "marker", None),))
    missing = replace(exposed, identifier="planned.case", target_pack="planned")
    catalog = Report((exposed, fixed, decoy, broken, unknown, missing), ())
    native = Report((exposed, fixed, decoy, broken, unknown, missing), (
        Run(BEFORE, ("marker", "other"), scenario_id=exposed.identifier),
        Run(BEFORE, scenario_id=fixed.identifier),
        Run(BEFORE, ("partial",), scenario_id=broken.identifier, status=RunStatus.CRASHED),
        Run(BEFORE, scenario_id=unknown.identifier),
    ))
    providerId = "provider.probe"
    provider = Report((exposed, fixed, decoy, broken), (
        Run(BEFORE, ("marker",), scanner_id=providerId, scenario_id=decoy.identifier),
        Run(BEFORE, scanner_id=providerId, scenario_id=broken.identifier,
            status=RunStatus.TIMED_OUT),
    ))

    return catalog, native, provider, providerId


def test_CoverageCliSeparatesSelectedTracksAndPreservesOriginalBytes(tmp_path):
    """Run the saved-report CLI on inert records and retain every evidence boundary."""

    catalog, native, provider, providerId = CoverageFixture()
    sources = {"catalog": catalog, "native": native, "provider": provider}

    for name, source in sources.items():
        (tmp_path / name).write_bytes(source)

    nativeArgs = ["--selection", str(tmp_path / "native"), "native", SCANNER,
                  BEFORE.release_id, PROFILE]
    providerArgs = ["--selection", str(tmp_path / "provider"), "provider", providerId,
                    BEFORE.release_id, PROFILE]
    invocation = [*COVERAGE_COMMAND, str(tmp_path / "catalog")]
    process = subprocess.run(invocation + providerArgs + nativeArgs,
                             capture_output=True, check=True)
    reversedProcess = subprocess.run(invocation + nativeArgs + providerArgs,
                                     capture_output=True, check=True)
    result = json.loads(process.stdout)
    nativeTrack, providerTrack = result["selections"]
    nativeCases = {item["scenario_id"]: item for item in nativeTrack["scenarios"]}
    providerCases = {item["scenario_id"]: item for item in providerTrack["scenarios"]}
    exposedResult = nativeCases["owned.exposed"]

    assert process.stdout == reversedProcess.stdout, "Selection order must not affect output."
    assert result["acceptance_verified"] is False, "Synthetic records cannot verify acceptance."
    assert result["catalog_sha256"] == hashlib.sha256(catalog).hexdigest(), "Bind catalog bytes."
    assert [item["declared_track"] for item in result["selections"]] == ["native", "provider"], (
        "Native and provider tracks require separate output."
    )
    assert nativeTrack["report_sha256"] == hashlib.sha256(native).hexdigest(), "Bind native bytes."
    assert providerTrack["report_sha256"] == hashlib.sha256(provider).hexdigest(), "Bind provider."
    assert exposedResult["finite_counts"] == {"tp": 1, "fp": 0, "fn": 0, "tn": 0}, (
        "Score only the finite expected positive."
    )
    assert exposedResult["detected_checks"] == ["marker", "other"], "Keep saved observations."
    assert exposedResult["unexpected_detections"] == ["other"], "Keep the out-of-oracle result."
    assert {check["identifier"]: check["detected"] for check in exposedResult["checks"]} == {
        "marker": True, "other": None,
    }, "Only an applicable check can have a coverage detection."
    assert exposedResult["retained_evidence"]["missing_roles"] == ["stderr"], (
        "Evidence retention has its own field independent of scoring eligibility."
    )
    assert nativeCases["owned.fixed"]["finite_counts"]["tn"] == 1, "Preserve the fixed control."
    assert nativeCases["owned.decoy"]["run_state"] == "not-run", "Provider work is not native work."
    assert providerCases["owned.decoy"]["finite_counts"]["fp"] == 1, "Preserve provider decoy FP."
    assert nativeCases["owned.broken"]["run_state"] == "crashed", "Preserve a broken target run."
    assert nativeCases["owned.broken"]["detected_checks"] == ["partial"], "Preserve observations."
    assert nativeCases["owned.broken"]["checks"][0]["detected"] is None, "Keep absence unknown."
    assert providerCases["owned.broken"]["run_state"] == "timed-out", "Preserve provider timeout."
    assert providerCases["owned.broken"]["finite_counts"] is None, "Timeout is not a true negative."
    assert nativeCases["owned.unknown"]["score_reason"] == "incomplete-oracle", "Keep oracle state."
    assert nativeCases["owned.unknown"]["checks"][0]["detected"] is None, "Keep unknown detection."
    assert nativeCases["planned.case"]["run_state"] == "not-run", "Preserve planned coverage."
    assert providerCases["planned.case"]["oracle_state"] == "absent-scenario", "Mark absence."
    assert providerCases["planned.case"]["run_state"] == "unknown", "No declaration means unknown."
    assert b"original\\n" not in process.stdout, "Coverage must omit raw evidence contents."
    assert all((tmp_path / name).read_bytes() == source for name, source in sources.items()), (
        "Original report bytes must remain intact."
    )


@pytest.mark.parametrize(("change", "state"), [
    ({"target_version": "2"}, "target-mismatch"),
    ({"provenance": "other"}, "oracle-mismatch"),
])
def test_CoverageKeepsMismatchedRunEvidenceOutsideCatalogScoring(change, state):
    """Preserve a saved observation without assigning it to incompatible catalog checks."""

    oracle = Oracle()
    extra = Oracle(identifier="unlisted.case")
    catalog = Report((oracle,), ())
    raw = Report((replace(oracle, **change), extra), (Run(BEFORE, ("positive",)),))
    source = CoverageSource("native", SCANNER, BEFORE, raw)
    selection = BuildCoverage(catalog, (source,))["selections"][0]
    case = selection["scenarios"][0]

    assert case["oracle_state"] == case["score_reason"] == state, "Preserve mismatch reason."
    assert case["run_state"] == "completed", "Compatibility does not change run state."
    assert case["detected_checks"] == ["positive"], "Preserve the original source observations."
    assert case["finite_counts"] is None, "Incompatible runs cannot receive finite counts."
    assert all(check["detected"] is None for check in case["checks"]), "Do not cross-credit checks."
    assert selection["unlisted_scenario_ids"] == ["unlisted.case"], "List extra declarations."


def test_CoverageValidatesTrackSelectionAndBoundedFileInput(tmp_path, capsys):
    """Reject contradictory selections and untrusted input without printing source data."""

    catalog, native, _, _ = CoverageFixture()
    source = CoverageSource("native", SCANNER, BEFORE, native)

    with pytest.raises(ValueError, match="duplicate"):
        BuildCoverage(catalog, (source, source))

    with pytest.raises(ValueError, match="conflicting"):
        BuildCoverage(catalog, (source, replace(source, declaredTrack="provider")))

    with pytest.raises(ValueError, match="unsupported"):
        replace(source, declaredTrack="invalid")

    with pytest.raises(ValueError, match="no scenarios"):
        BuildCoverage(Report((), ()), (source,))

    with pytest.raises(ValueError, match="number of"):
        BuildCoverage(catalog, ())

    catalogPath = tmp_path / "catalog"
    catalogPath.write_bytes(catalog)
    malformed = tmp_path / "malformed"
    malformed.write_bytes(b'{"private-original": 1}')
    selection = ["--selection", str(malformed), "native", SCANNER, BEFORE.release_id, PROFILE]
    invalidExit = CoverageMain([str(catalogPath), *selection])
    invalid = capsys.readouterr()
    excessiveExit = CoverageMain([str(catalogPath), *(selection * 9)])
    excessive = capsys.readouterr()

    assert invalidExit == excessiveExit == 2, "Refuse invalid inputs."
    assert not invalid.out and not excessive.out, "Refusals must leave stdout empty."
    assert "private-original" not in invalid.err, "Refusals must omit contents."
    assert str(malformed) not in invalid.err, "Refusals must omit paths."


def test_CoverageInventoryUsesVersionedSourceAndOriginalHistoricalSelection(capsys):
    """Exercise the inventory CLI against the actual checked-in target and archive declarations."""

    inventory = BuildProfileInventory(ROOT)
    profiles = {item["profile_id"]: item for item in inventory["profiles"]}
    native = profiles["native.prometheus-juice-shop.v1"]
    provider = profiles["provider.nuclei-governed-juice-shop.v1"]
    caseSource = ROOT / native["oracle_source"]
    nativeGit = profiles["native.git-head-exposure.v1"]
    directory = profiles["native.directory-index.v1"]
    broken = next(case for case in directory["cases"] if case["case_id"] == "truncated")
    cohort = inventory["historical_cohorts"][native["cohort"]]
    guide = (ROOT / cohort["replay_guide"].split("#", 1)[0]).read_text(encoding="utf-8")
    assert CoverageMain(["--inventory"]) == 0, "The checkout inventory must be readable."
    captured = capsys.readouterr()

    assert captured.out == SerializeReport(inventory), "Expose the generated inventory."
    assert inventory["acceptance_verified"] is False, "Historical references do not verify bytes."
    assert all((ROOT / entry["limits_source"]).is_file() for entry in profiles.values()), (
        "Every registered profile must have a checked-in scope and limits reference."
    )
    assert native["cohort_track"] == "native-engine", "Preserve the accepted original native track."
    assert provider["cohort_track"] == "whole1337", "Keep original provider mode separate."
    assert native["oracle_sha256"] == hashlib.sha256(caseSource.read_bytes()).hexdigest(), (
        "Bind the inventory to the original bytes of the versioned benchmark oracle."
    )
    assert native["cases"] == provider["cases"], "Use one known oracle for both benchmark tracks."
    assert all(str(cohort[field]) in guide for field in (
        "workflow_run_id", "workflow_job_id", "artifact_id", "artifact_sha256", "head", "tree",
    )), "The inventory must select the documented original archive and exact source tree."
    assert {case["case_id"]: case["expected_match"] for case in nativeGit["cases"]} == {
        "git-exposed": True, "git-fixed": False, "git-decoy": False, "git-redirect": False,
    }, "Keep positive, fixed, decoy and redirect declarations separate."
    assert broken["expected_assessed"] is False and broken["expected_match"] is None, (
        "A broken directory target is not an expected negative."
    )
    planned = {pack["target_pack"]: pack["native_run_state"] for pack in inventory["planned_packs"]}
    assert planned == {
        "external.webgoat": "not-run", "external.crapi": "not-run",
        "external.owasp-benchmark": "unknown",
    }, "Keep deferred applications and the separate evaluation explicit."


@pytest.mark.parametrize("observations", [
    pytest.param([], id="empty-group"),
    pytest.param([{"case": "unselected", "family": "other"}], id="empty-filtered-family"),
])
def test_CoverageInventoryRefusesPartialOracleSelections(
    tmp_path, monkeypatch, capsys, observations,
):
    """Keep a profile incomplete whenever a declared selector loses all its cases."""

    monkeypatch.setattr(functional_coverage, "__file__",
                        str(tmp_path / "tools/functional_coverage.py"))
    labs = tmp_path / "labs"
    labs.mkdir()
    oracle = labs / "owned-oracle.json"
    catalog = {
        "schema_version": 1,
        "profiles": [{
            "profile_id": PROFILE,
            "track": "contract",
            "scanner_id": "owned.example",
            "oracle_source": "labs/owned-oracle.json",
            "cases": [
                {"group": "controls", "id_fields": ["case"]},
                {"group": "observations", "family": "selected", "id_fields": ["case"]},
            ],
        }],
    }
    (labs / "scope-coverage.v1.json").write_text(json.dumps(catalog), encoding="utf-8")
    data = {"schema_version": 1, "controls": [{"case": "control"}], "observations": observations}
    oracle.write_text(json.dumps(data), encoding="utf-8")

    assert CoverageMain(["--inventory"]) == 2, "A matched control cannot hide a missing group."
    refusal = capsys.readouterr()
    assert refusal.out == "", "A refused inventory must leave stdout empty."
    assert refusal.err == "Invalid or unreadable checkout profile catalog.\n", (
        "A refusal must avoid printing the local oracle contents."
    )

    data["observations"] = [*observations, {"case": "observed", "family": "selected"}]
    oracle.write_text(json.dumps(data), encoding="utf-8")

    assert CoverageMain(["--inventory"]) == 0, "Restoring the selected family makes it complete."
    inventory = json.loads(capsys.readouterr().out)
    assert [case["case_id"] for case in inventory["profiles"][0]["cases"]] == [
        "control", "observed",
    ], "Keep every selected group and exclude unrelated families."


def test_CoverageInventoryCliRefusesAnAssessedFailure(tmp_path):
    """Keep a declared acquisition failure outside completed coverage expectations."""

    toolsPath = tmp_path / "tools"
    toolsPath.mkdir()

    for name in ("functional_coverage.py", "compare_functional_reports.py"):
        (toolsPath / name).write_bytes((ROOT / "tools" / name).read_bytes())

    labs = tmp_path / "labs"
    labs.mkdir()
    oracle = labs / "owned-oracle.json"
    catalog = {
        "schema_version": 1,
        "profiles": [{
            "profile_id": PROFILE,
            "track": "contract",
            "scanner_id": "owned.example",
            "oracle_source": "labs/owned-oracle.json",
            "cases": [{"group": "cases", "id_fields": ["id"], "expectation": "expected_match"}],
        }],
    }
    (labs / "scope-coverage.v1.json").write_text(json.dumps(catalog), encoding="utf-8")
    failure = {
        "id": "failed",
        "expected_match": False,
        "expected_error": "incomplete-acquisition",
        "assessed": True,
    }
    data = {"schema_version": 1, "cases": [{"id": "control", "expected_match": False}, failure]}
    oracle.write_text(json.dumps(data), encoding="utf-8")

    refused = subprocess.run([*COVERAGE_COMMAND, "--inventory"], cwd=tmp_path, check=False,
                             capture_output=True, text=True, timeout=30)

    assert refused.returncode == 2, "A declared error cannot also be an assessed negative."
    assert refused.stdout == "", "The refusal must leave stdout empty."
    assert refused.stderr == "Invalid or unreadable checkout profile catalog.\n", (
        "The refusal must avoid printing the local path or oracle contents."
    )

    failure["assessed"] = False
    oracle.write_text(json.dumps(data), encoding="utf-8")
    accepted = subprocess.run([*COVERAGE_COMMAND, "--inventory"], cwd=tmp_path, check=True,
                              capture_output=True, text=True, timeout=30)
    inventory = json.loads(accepted.stdout)
    control, failed = inventory["profiles"][0]["cases"]

    assert control["expected_assessed"] is True and control["expected_match"] is False, (
        "Keep the separate assessed control."
    )
    assert failed == {
        "case_id": "failed",
        "oracle_group": "cases",
        "expected_assessed": False,
        "expected_match": None,
        "expected_error": "incomplete-acquisition",
    }, "Keep the original declared error and an unknown match."


@pytest.mark.parametrize("observations", [
    pytest.param({"id": "control"}, id="group-is-object"),
    pytest.param([{"id": "control"}, 1], id="case-is-number"),
    pytest.param([{"id": "control", "expected_error": False}], id="failure-is-boolean"),
    pytest.param([{"id": "control", "expected_error": ""}], id="failure-is-empty"),
])
def test_CoverageInventoryRefusesMalformedOracleCases(
    tmp_path, monkeypatch, capsys, observations,
):
    """Refuse invalid case shapes and invalid reasons before publishing inventory."""

    monkeypatch.setattr(functional_coverage, "__file__",
                        str(tmp_path / "tools/functional_coverage.py"))
    labs = tmp_path / "labs"
    labs.mkdir()
    catalog = {
        "schema_version": 1,
        "profiles": [{
            "profile_id": PROFILE,
            "track": "contract",
            "scanner_id": "owned.example",
            "oracle_source": "labs/owned-oracle.json",
            "cases": [{"group": "cases", "id_fields": ["id"]}],
        }],
    }
    (labs / "scope-coverage.v1.json").write_text(json.dumps(catalog), encoding="utf-8")
    (labs / "owned-oracle.json").write_text(
        json.dumps({"schema_version": 1, "cases": observations}), encoding="utf-8",
    )

    assert CoverageMain(["--inventory"]) == 2, "Do not publish malformed cases."
    refusal = capsys.readouterr()
    assert refusal.out == "", "A refused inventory must leave stdout empty."
    assert refusal.err == "Invalid or unreadable checkout profile catalog.\n", (
        "The refusal must avoid printing the local oracle contents."
    )


@pytest.mark.parametrize(("track", "scannerId"), [
    ("native", SCANNER), ("provider", "provider.example"),
])
def test_CoverageCliReusesExactSavedReportComparison(tmp_path, capsys, track, scannerId):
    """Keep ordered saved comparison results and their original evidence boundaries."""

    oracle = Oracle()
    failed = replace(oracle, identifier="owned.failed")
    pending = replace(oracle, identifier="owned.pending")
    absent = replace(oracle, identifier="owned.absent")
    changed = replace(oracle, identifier="owned.changed")
    beforeOracles = (oracle, failed, pending, absent, changed)
    baseline = Report(beforeOracles, tuple(
        Run(BEFORE, ("positive",), scanner_id=scannerId, scenario_id=entry.identifier)
        for entry in beforeOracles
    ))
    candidate = Report((oracle, failed, pending, replace(changed, target_version="target-v2")), (
        Run(AFTER, ("negative",), scanner_id=scannerId),
        Run(AFTER, ("partial",), scanner_id=scannerId, scenario_id=failed.identifier,
            status=RunStatus.TIMED_OUT, duration_seconds=2.0),
        Run(AFTER, scanner_id=scannerId, scenario_id=changed.identifier),
        Run(AFTER, ("positive",), scanner_id="other.scanner", scenario_id=pending.identifier),
    ))
    beforePath = tmp_path / "baseline.json"
    afterPath = tmp_path / "candidate.json"
    beforePath.write_bytes(baseline)
    afterPath.write_bytes(candidate)
    arguments = [
        "--compare",
        "--selection", str(beforePath), track, scannerId, BEFORE.release_id, PROFILE,
        "--selection", str(afterPath), track, scannerId, AFTER.release_id, PROFILE,
    ]
    process = subprocess.run(
        [*COVERAGE_COMMAND, *arguments], capture_output=True, check=True, timeout=30,
    )
    result = json.loads(process.stdout)
    expected = comparison.CompareReports(baseline, candidate, scannerId, BEFORE, AFTER)

    assert result == {
        "kind": "functional-coverage-comparison",
        "schema_version": 1,
        "declared_track": track,
        "acceptance_verified": False,
        "comparison": expected,
    }, "Coverage must preserve the exact comparator result within its declared track."
    rows = {row["scenario_id"]: row for row in result["comparison"]["scenarios"]}
    assert rows[oracle.identifier]["state"] == "comparable", "Only the compatible pair is scored."
    assert rows[oracle.identifier]["candidate"]["finite_counts"] == {
        "tp": 0, "fp": 1, "fn": 1, "tn": 0,
    }, "Finite outcomes must come from the original observations."
    refused = {
        failed.identifier: ("incomplete-run", "timed-out"),
        pending.identifier: ("missing-run", "not-run"),
        absent.identifier: ("missing-scenario", "absent-scenario"),
        changed.identifier: ("target-mismatch", "completed"),
    }

    for identifier, (reason, state) in refused.items():
        row = rows[identifier]
        assert (row["reason"], row["candidate"]["state"]) == (reason, state), (
            "Retain the original execution state independently of the compatibility reason."
        )
        assert row["baseline"]["finite_counts"] is row["candidate"]["finite_counts"] is None, (
            "Incompatible or unexecuted pairs must withhold both sides' finite counts."
        )

    assert rows[failed.identifier]["candidate"]["detected_checks"] == ["partial"], (
        "Retain actual observations from an incomplete run."
    )
    assert rows[pending.identifier]["candidate"]["duration_seconds"] is None, (
        "A run from a different scanner cannot supply a duration for the selected scanner."
    )
    assert b"original\\n" not in process.stdout, "Comparison must omit raw evidence contents."
    assert beforePath.read_bytes() == baseline and afterPath.read_bytes() == candidate, (
        "Original reports must remain intact."
    )
    assert CoverageMain([*arguments[:-1], "owned.other.v1"]) == 0, (
        "A valid pair can declare incompatible profiles."
    )
    profileRows = json.loads(capsys.readouterr().out)["comparison"]["scenarios"]
    profileCase = next(row for row in profileRows if row["scenario_id"] == oracle.identifier)
    assert profileCase["reason"] == "profile-mismatch", "Keep the comparator's profile decision."
    assert profileCase["candidate"]["finite_counts"] is None, "Never score a profile mismatch."


@pytest.mark.parametrize(("track", "scannerId", "candidate"), [
    pytest.param("provider", SCANNER, "valid", id="cross-track"),
    pytest.param("native", "other.scanner", "valid", id="cross-scanner"),
    pytest.param("native", SCANNER, "absent", id="missing-file"),
    pytest.param("native", SCANNER, "invalid", id="malformed-file"),
])
def test_CoverageCompareCliRefusesMixedOrUnavailableSources(
    tmp_path, capsys, track, scannerId, candidate,
):
    """Reject invalid pair declarations or sources without emitting comparison measurements."""

    baseline = tmp_path / "baseline.json"
    baseline.write_bytes(Report((Oracle(),), (Run(BEFORE),)))
    privatePath = tmp_path / "candidate-original.json"

    if candidate == "valid":
        privatePath.write_bytes(Report((Oracle(),), (Run(AFTER, scanner_id=scannerId),)))

    elif candidate == "invalid":
        privatePath.write_bytes(b'{"private-original": 1}')

    status = CoverageMain([
        "--compare",
        "--selection", str(baseline), "native", SCANNER, BEFORE.release_id, PROFILE,
        "--selection", str(privatePath), track, scannerId, AFTER.release_id, PROFILE,
    ])
    captured = capsys.readouterr()

    assert status == 2 and not captured.out, "Refusals must leave stdout empty."
    assert "coverage comparison" in captured.err, "Identify the refused comparison mode."
    assert str(privatePath) not in captured.err, "Refusal must omit local paths."
    assert "private-original" not in captured.err, "Refusal must omit source contents."


@pytest.mark.parametrize(("count", "unexpected"), [
    (1, []), (3, []), (2, ["catalog.json"]), (2, ["--inventory"]),
])
def test_CoverageCompareRequiresAnExplicitPairWithoutCatalog(capsys, count, unexpected):
    """Refuse one-file comparisons, mixed modes and ambiguity about an external catalog."""

    selection = ["--selection", "report.json", "native", SCANNER, BEFORE.release_id, PROFILE]
    with pytest.raises(SystemExit) as error:
        CoverageMain(["--compare", *unexpected, *(selection * count)])

    captured = capsys.readouterr()
    assert error.value.code == 2 and not captured.out, "Invalid mode must leave stdout empty."
    assert "--compare" in captured.err, "Identify the invalid comparison argument."


def test_FiniteComparisonKeepsMissesAndFalsePositivesSeparateFromAnomalies():
    """Detect finite regressions while keeping duplicate and unknown detections out of counts."""

    oracle = Oracle()
    before = Run(BEFORE, ("positive", "positive", "irrelevant"))
    after = Run(AFTER, ("negative", "negative", "unknown"), duration_seconds=2.5)
    row = Compare(oracle, oracle, before, after)

    assert row["state"] == "comparable", "The exact oracle and selected profiles must join."
    assert row["reason"] is None, "Comparable runs do not have an incomparability reason."
    assert row["baseline"]["finite_counts"] == {"tp": 1, "fp": 0, "fn": 0, "tn": 1}, (
        "The baseline must count one true positive and one true negative."
    )
    assert row["candidate"]["finite_counts"] == {"tp": 0, "fp": 1, "fn": 1, "tn": 0}, (
        "The candidate must count one false positive and one false negative."
    )
    assert row["baseline"]["unexpected_detections"] == ["irrelevant"], (
        "A detection on a non-applicable check must stay outside finite counts."
    )
    assert row["candidate"]["unexpected_detections"] == ["unknown"], (
        "An undeclared detection must be reported separately from false positives."
    )
    assert row["candidate"]["missing_evidence"] == ["stderr"], "Identify the absent stderr role."
    assert row["candidate"]["evidence_completeness"] == 0.5, "One of two required roles is present."
    assert row["baseline"]["duration_seconds"] == 1.25, "Preserve the baseline scanner duration."
    assert row["candidate"]["duration_seconds"] == 2.5, "Preserve the candidate scanner duration."
    assert row["checks"] == [
        {"check_id": "negative", "baseline": "tn", "candidate": "fp", "change": "regressed"},
        {"check_id": "positive", "baseline": "tp", "candidate": "fn", "change": "regressed"},
    ], "Both regressed checks must retain their separate before and after outcomes."


@pytest.mark.parametrize(("after_detections", "verdicts"), [
    (("positive",), [("fp", "tn", "improved"), ("fn", "tp", "improved")]),
    (("negative",), [("fp", "fp", "unchanged"), ("fn", "fn", "unchanged")]),
])
def test_StableOrCorrectedMistakesStayVisible(after_detections, verdicts):
    """Keep exact per-check improvements and unchanged mistakes rather than a net score."""

    oracle = Oracle()
    row = Compare(oracle, oracle, Run(BEFORE, ("negative",)), Run(AFTER, after_detections))

    assert [(check["baseline"], check["candidate"], check["change"])
            for check in row["checks"]] == verdicts, (
        "Keep corrected mistakes distinct from unchanged mistakes by check."
    )


def test_CompatibleOracleIgnoresOnlyDeclarationOrder():
    """Match exactly equal oracle semantics even if record or evidence-role order changes."""

    oracle = Oracle()
    reordered = replace(oracle, checks=oracle.checks[::-1],
        required_evidence=oracle.required_evidence[::-1])
    row = Compare(oracle, reordered, Run(BEFORE), Run(AFTER))

    assert row["state"] == "comparable", "Declaration order must not prevent comparison."
    assert row["baseline"]["oracle_sha256"] == row["candidate"]["oracle_sha256"], (
        "Equivalent oracles must retain the same identity after reordering."
    )


@pytest.mark.parametrize(("oracle_change", "profile", "reason"), [
    ({"target_pack": "other"}, PROFILE, "target-mismatch"),
    ({"target_version": "target-v2"}, PROFILE, "target-mismatch"),
    ({"provenance": "changed-provenance"}, PROFILE, "oracle-mismatch"),
    ({"checks": (OracleCheck("positive", "web.positive", False),)}, PROFILE, "oracle-mismatch"),
    ({"checks": (OracleCheck("positive", "web.changed", True),)}, PROFILE, "oracle-mismatch"),
    ({"required_evidence": ("stdout",)}, PROFILE, "oracle-mismatch"),
    ({"complete": False}, PROFILE, "oracle-mismatch"),
    ({}, "owned.synthetic.v2", "profile-mismatch"),
])
def test_IncompatibleOracleOrProfileCannotSupplyComparisonCredits(oracle_change, profile, reason):
    """Refuse cross-definition accuracy while retaining each side's execution facts."""

    row = Compare(Oracle(), Oracle(**oracle_change), Run(BEFORE), Run(AFTER),
        after=comparison.Selection(AFTER.release_id, profile))

    assert row["state"] == "incomparable", "Incompatible inputs must not be scored as a pair."
    assert row["reason"] == reason, "Identify the exact incompatible oracle or profile property."
    assert row["checks"] == [], "Suppress paired check verdicts when the inputs are incompatible."
    assert row["baseline"]["finite_counts"] is row["candidate"]["finite_counts"] is None, (
        "Withhold finite counts on both sides of an incompatible comparison."
    )
    assert row["baseline"]["state"] == row["candidate"]["state"] == "completed", (
        "Oracle incompatibility must not rewrite either scanner's execution state."
    )


@pytest.mark.parametrize(("state", "oracle", "reason"), [
    (RunStatus.CRASHED, Oracle(), "incomplete-run"),
    (RunStatus.TIMED_OUT, Oracle(), "incomplete-run"),
    (RunStatus.COMPLETED, Oracle(complete=False), "incomplete-oracle"),
    (RunStatus.COMPLETED, Oracle(checks=()), "empty-oracle"),
])
def test_PartialOrQualitativeEvidenceDoesNotBecomeAccuracy(state, oracle, reason):
    """Report retained durations and failures without creating negative or passing results."""

    row = Compare(oracle, oracle, Run(BEFORE), Run(AFTER, status=state))

    assert row["reason"] == reason, "Identify the run or oracle condition that prevents scoring."
    assert row["candidate"]["state"] == state.value, "Preserve the original candidate run state."
    assert row["candidate"]["duration_seconds"] == 1.25, "Retain the observed partial duration."
    assert row["candidate"]["detected_checks"] == [], "Keep the observed empty detection list."
    assert row["candidate"]["finite_counts"] is None, "Withhold finite counts for ineligible runs."


def test_MissingScenarioAndMissingSelectedRunStayDistinct():
    """A nearby producer or release cannot substitute for a missing selected run."""

    oracle = Oracle()
    extra = Oracle(identifier="owned.absent")
    declared = Oracle(identifier="owned.unexecuted")
    left = Report((oracle, extra, declared), (Run(BEFORE),))
    right = Report((oracle, declared), (
        Run(AFTER, scanner_id="other.scanner"), Run(BEFORE, ("positive",)),
    ))
    rows = comparison.CompareReports(left, right, SCANNER, BEFORE, AFTER)["scenarios"]

    assert [(row["scenario_id"], row["reason"], row["candidate"]["state"]) for row in rows] == [
        ("owned.absent", "missing-scenario", "absent-scenario"),
        ("owned.case", "missing-run", "not-run"),
        ("owned.unexecuted", "missing-run", "not-run"),
    ], "Distinguish absent scenarios and missing selected runs in scenario order."
    assert all(row["candidate"]["duration_seconds"] is None for row in rows), (
        "Do not borrow a duration from another scanner or release."
    )
    assert all(row["candidate"]["finite_counts"] is None for row in rows), (
        "An absent candidate run must not create finite counts."
    )


def test_MatrixAndScoreClaimsCannotOverrideOriginalRecords():
    """Recompute verdicts from typed source records even if derived summaries disagree."""

    left = Report((Oracle(),), (Run(BEFORE, ("positive",)),))
    right = json.loads(Report((Oracle(),), (Run(AFTER, ("negative",)),)))
    right["matrix"] = {"columns": [None], "rows": [42]}
    right["runs"][0]["metrics"] = {"tp": 999, "fn": 0}
    result = comparison.CompareReports(left, SerializeReport(right).encode(), SCANNER,
        BEFORE, AFTER)

    assert result["scenarios"][0]["candidate"]["finite_counts"] == {
        "tp": 0, "fp": 1, "fn": 1, "tn": 0,
    }, "Recompute finite counts using the original oracle and run records."


@pytest.mark.parametrize("malformed", [
    b'{"schema_version":1,"schema_version":1}',
    b'{"schema_version":1,"pack_id":"native","cells":[]}',
    b'{"schema_version":2,"matrix":{"columns":[],"rows":[]},"runs":[],"scenarios":[]}',
    b'{"schema_version":true,"matrix":{"columns":[],"rows":[]},"runs":[],"scenarios":[]}',
    b'{"schema_version":1,"matrix":{"columns":[],"rows":[]},"runs":[],"scenarios":"text"}',
    b'{"schema_version":1,"matrix":{"columns":null,"rows":[]},"runs":[],"scenarios":[]}',
    b'{"schema_version":1,"matrix":{"columns":[],"rows":42},"runs":[],"scenarios":[]}',
    b'{"schema_version":1,"matrix":{"columns":[],"rows":[1e999]},"runs":[],"scenarios":[]}',
    b'{"schema_version":1,"matrix":{"columns":[],"rows":[NaN]},"runs":[],"scenarios":[]}',
    b'\xff',
])
def test_UnsupportedOrInvalidSourcesFailClosed(malformed):
    """Reject wrong report families, malformed values and unverifiable source bytes."""

    valid = Report((Oracle(),), (Run(AFTER),))

    with pytest.raises(ValueError):
        comparison.CompareReports(malformed, valid, SCANNER, BEFORE, AFTER)


@pytest.mark.parametrize("damage", ["scenario", "run", "undeclared", "status", "sequence"])
def test_MalformedTypedRecordsCannotBeUsed(damage):
    """Reject aliased scenarios, orphaned runs and malformed canonical record fields."""

    left = Report((Oracle(),), (Run(BEFORE),))
    right = json.loads(Report((Oracle(),), (Run(AFTER),)))

    if damage == "scenario":
        right["scenarios"] *= 2

    elif damage == "run":
        right["runs"] *= 2

    elif damage == "undeclared":
        right["runs"][0]["run"]["scenario_id"] = "other.case"

    elif damage == "status":
        right["runs"][0]["run"]["status"] = "skipped"

    else:
        right["runs"][0]["run"]["detected_checks"] = "positive"

    with pytest.raises(ValueError):
        comparison.CompareReports(left, SerializeReport(right).encode(), SCANNER, BEFORE, AFTER)


def test_ProfileMustDeclareAVersion():
    """Refuse a profile selection that supplies no exact versioned identity."""

    with pytest.raises(ValueError, match="version suffix"):
        comparison.Selection("candidate", "owned.synthetic")


def test_AggregateOracleBudgetRefusesBeforeScoring(monkeypatch):
    """Limit total checks even when each individual scenario is small."""

    left = Report((Oracle(), Oracle(identifier="owned.other")), (Run(BEFORE),))
    right = Report((Oracle(),), (Run(AFTER),))
    monkeypatch.setattr(comparison, "MAX_TOTAL_CHECKS", 5)

    with pytest.raises(ValueError, match="total check limit"):
        comparison.CompareReports(left, right, SCANNER, BEFORE, AFTER)


def test_OversizedInputAndNonregularFileRefuseBeforeComparison(tmp_path, monkeypatch):
    """The explicit local input boundary rejects directories and byte-budget excess."""

    report = Report((Oracle(),), (Run(BEFORE),))
    path = tmp_path / "report.json"
    path.write_bytes(report)
    monkeypatch.setattr(comparison, "MAX_REPORT_BYTES", len(report) - 1)

    with pytest.raises(ValueError):
        comparison.ReadReport(path)

    with pytest.raises(ValueError):
        comparison.ReadReport(tmp_path)

    with pytest.raises(ValueError):
        comparison.DecodeReport(report, SCANNER, BEFORE)


def test_ReadReportRefusesSameSizeFileReplacement(tmp_path, monkeypatch):
    """Reject a different regular file installed after the selected path was inspected."""

    reportPath = tmp_path / "report.json"
    replacementPath = tmp_path / "replacement.json"
    oracle = Oracle()
    originalReport = Report((oracle,), (Run(BEFORE),))
    replacementReport = Report((oracle,), (Run(BEFORE, duration_seconds=2.25),))
    assert len(originalReport) == len(replacementReport), "Both reports must have the same size."
    reportPath.write_bytes(originalReport)
    replacementPath.write_bytes(replacementReport)
    lstat = Path.lstat

    def LstatAndReplace(path):
        """Capture the real metadata before replacing the selected file."""

        original = lstat(path)

        if path == reportPath:
            replacementPath.replace(reportPath)

        return original

    monkeypatch.setattr(Path, "lstat", LstatAndReplace)

    with pytest.raises(ValueError, match="report file changed before it was read"):
        comparison.ReadReport(reportPath)

    assert reportPath.read_bytes() == replacementReport, "The replacement must occupy the path."


def test_ReadReportRefusesSameSizeInPlaceUpdate(tmp_path, monkeypatch):
    """Reject a same-size update to the open report before the final metadata check."""

    reportPath = tmp_path / "report.json"
    originalReport = (
        b'{"schema_version":1,"scenarios":[],"runs":[],"matrix":{"columns":[],"rows":[]}}\n'
    )
    updatedReport = originalReport[:-1] + b" "
    reportPath.write_bytes(originalReport)
    originalStat = reportPath.stat()
    fstat = os.fstat
    openedCtime = originalStat.st_ctime_ns
    statCalls = 0

    def FstatWithReportUpdate(descriptor):
        """Overwrite the selected report immediately before its second metadata snapshot."""

        nonlocal openedCtime, statCalls
        metadata = fstat(descriptor)

        if not os.path.samestat(originalStat, metadata):
            return metadata

        statCalls += 1

        if statCalls == 1:
            openedCtime = metadata.st_ctime_ns

        if statCalls == 2:
            with reportPath.open("r+b") as stream:
                stream.write(updatedReport)

            # Force a distinct modification time even on filesystems with coarse timestamps.
            os.utime(reportPath, ns=(
                metadata.st_atime_ns, originalStat.st_mtime_ns - 2_000_000_000,
            ))
            metadata = fstat(descriptor)

            # Isolate the mtime check from unrelated ctime changes on the host.
            return os.stat_result(metadata, {
                "st_atime_ns": metadata.st_atime_ns,
                "st_mtime_ns": metadata.st_mtime_ns,
                "st_ctime_ns": openedCtime,
            })

        return metadata

    with monkeypatch.context() as readPatch:
        readPatch.setattr(comparison.os, "fstat", FstatWithReportUpdate)

        with pytest.raises(ValueError, match="^report file changed during the read$"):
            comparison.ReadReport(reportPath)

    finalStat = reportPath.stat()
    assert os.path.samestat(originalStat, finalStat), "The update must keep the original inode."
    assert finalStat.st_size == originalStat.st_size, "The update must keep the original size."
    assert finalStat.st_mtime_ns != originalStat.st_mtime_ns, "The modification time must change."
    assert reportPath.read_bytes() == updatedReport, "The same-size update must reach the file."


def test_ReadReportRefusesChangedCtimeWithStableSizeAndMtime(tmp_path, monkeypatch):
    """Refuse inconsistent descriptor metadata when only the reported ctime changes."""

    reportPath = tmp_path / "report.json"
    reportBytes = b"{}"
    reportPath.write_bytes(reportBytes)
    initial = reportPath.stat()
    fstat = os.fstat
    statCalls = 0

    def FstatWithChangedCtime(descriptor):
        """Change only the second ctime reported for the selected file."""

        nonlocal statCalls
        metadata = fstat(descriptor)

        if not os.path.samestat(initial, metadata):
            return metadata

        statCalls += 1

        if statCalls != 2:
            return metadata

        return os.stat_result(metadata, {
            "st_atime_ns": metadata.st_atime_ns,
            "st_mtime_ns": metadata.st_mtime_ns,
            "st_ctime_ns": metadata.st_ctime_ns + 1,
        })

    with monkeypatch.context() as readPatch:
        readPatch.setattr(comparison.os, "fstat", FstatWithChangedCtime)

        with pytest.raises(ValueError, match="^report file changed during the read$"):
            comparison.ReadReport(reportPath)

    assert statCalls == 2, "Both descriptor snapshots must be taken."
    assert reportPath.read_bytes() == reportBytes, "The fixture must preserve the source bytes."


def test_OfflineToolRunsDeterministicallyAndLeavesOriginalInputsUntouched(tmp_path):
    """Exercise the actual process boundary and its truthful malformed-input exit."""

    before = Report((Oracle(),), (Run(BEFORE, ("positive",)),))
    after = Report((Oracle(),), (Run(AFTER, ("negative",)),))
    left = tmp_path / "baseline.json"
    right = tmp_path / "candidate.json"
    left.write_bytes(before)
    right.write_bytes(after)
    commonArgs = [sys.executable, str(TOOL), str(left), str(right),
        "--baseline-release", BEFORE.release_id, "--candidate-release", AFTER.release_id,
        "--baseline-profile", PROFILE, "--candidate-profile", PROFILE]
    args = [*commonArgs, "--scanner", SCANNER]

    first = subprocess.run(args, cwd=ROOT, capture_output=True, check=True, timeout=10)
    second = subprocess.run(args, cwd=ROOT, capture_output=True, check=True, timeout=10)
    assert first.stdout == second.stdout, "Identical input bytes must produce identical JSON."
    assert json.loads(first.stdout)["baseline"]["report_sha256"] == (
        hashlib.sha256(before).hexdigest()
    ), "Bind the baseline SHA-256 to the original file bytes."
    assert json.loads(first.stdout)["candidate"]["report_sha256"] == (
        hashlib.sha256(after).hexdigest()
    ), "Bind the candidate SHA-256 to the original file bytes."
    assert left.read_bytes() == before and right.read_bytes() == after, (
        "A successful comparison must leave both input files unchanged."
    )
    assert b"original" not in first.stdout, "Source evidence content must not appear in output."

    invalid = b"private invalid input"

    for side, path, contents in (("baseline", left, before), ("candidate", right, after)):
        expected = f"The {side} report is invalid or unreadable.\n".encode()
        path.write_bytes(invalid)
        failure = subprocess.run(args, cwd=ROOT, capture_output=True, check=False, timeout=10)
        assert failure.returncode == 2 and not failure.stdout, (
            "Reject malformed input with exit status 2 and no partial JSON."
        )
        assert failure.stderr == expected, (
            "Identify the malformed side without disclosing the path or report contents."
        )
        assert path.read_bytes() == invalid, "A rejected input file must remain unchanged."

        path.unlink()
        failure = subprocess.run(args, cwd=ROOT, capture_output=True, check=False, timeout=10)
        assert failure.returncode == 2 and not failure.stdout, (
            "Reject a missing report with exit status 2 and no partial JSON."
        )
        assert failure.stderr == expected, (
            "Identify the missing side without disclosing the path."
        )
        assert not path.exists(), "The comparison must not recreate a missing report."
        path.write_bytes(contents)

    shared = subprocess.run([*commonArgs, "--scanner", "private invalid scanner"],
        cwd=ROOT, capture_output=True, check=False, timeout=10)
    assert shared.returncode == 2 and not shared.stdout, (
        "Reject an invalid shared scanner selection with no partial JSON."
    )
    assert shared.stderr == (
        b"Cannot compare the selected functional reports: invalid or unreadable input.\n"
    ), "A shared scanner selection failure must stay generic."

    for side, field, value in (
        ("baseline", "profile", "private.profile"),
        ("candidate", "release", "private release\n"),
    ):
        invalidSelection = args.copy()
        option = invalidSelection.index(f"--{side}-{field}")
        invalidSelection[option + 1] = value
        failure = subprocess.run(invalidSelection, cwd=ROOT, capture_output=True,
            check=False, timeout=10)
        assert failure.returncode == 2 and not failure.stdout, (
            "Reject an invalid side selection without emitting partial JSON."
        )
        assert failure.stderr == f"The {side} report selection is invalid.\n".encode(), (
            "Identify the rejected declaration without disclosing its value or the report path."
        )
        assert left.read_bytes() == before and right.read_bytes() == after, (
            "A selection refusal must leave both valid reports unchanged."
        )
