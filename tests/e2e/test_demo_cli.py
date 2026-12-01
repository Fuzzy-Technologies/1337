# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed offline example, portable evidence and saved-response comparison."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.findings import Finding, FindingSeverity
from fuzzy1337.model import LocalModelStore, ObjectKind
from tests.contract.reporting_fixture import Dom


def Files(root: Path) -> dict[str, bytes]:
    """Capture exact retained material bytes for no-clobber and offline-reopen assertions."""

    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


def test_SavedWebDemoConsoleReopensVerifiedKnownAnswersAfterRelocation(tmp_path) -> None:
    """Run the installed saved demo and reopen its exact evidence, Findings and reports offline."""

    from fuzzy1337.saved_web_demo_inputs import SavedWebDemoInputs

    root = tmp_path / "saved web demo"

    def Console(arguments: list[str], expected: int = 0) -> dict:
        """Invoke the same installed CLI from outside the source root."""

        result = subprocess.run([sys.executable, "-I", "-m", "fuzzy1337", *arguments, "--json"],
                                cwd=tmp_path, capture_output=True, text=True, timeout=20,
                                check=False)
        assert result.returncode == expected and not result.stderr, (result.stdout, result.stderr)

        return json.loads(result.stdout)

    arguments = ["demo", "saved-web", str(root)]
    outcome = Console(arguments)
    cases = (
        ("redirect", "assessed", {"https-downgrade": 1}),
        ("redirect", "assessed", {}),
        ("session", "assessed", {"missing-secure": 1, "missing-http-only": 1,
                                 "missing-explicit-same-site": 1, "cross-origin-submit": 1}),
        ("session", "assessed", {}),
        ("session", "unknown", {}),
        ("cache", "assessed", {"sensitive-cache-missing-no-store": 1,
                               "sensitive-cache-explicit-shared": 1}),
        ("cache", "assessed", {}),
    )
    selected = tuple(sorted((root / "inputs").iterdir()))
    assert [path.name for path in selected] == [f"{number:02}.json" for number in range(1, 8)], (
        "The demo must retain exactly its seven ordered source files."
    )
    raw = tuple(path.read_bytes() for path in selected)
    assert raw == SavedWebDemoInputs(), "The demo must retain the exact bundled input bytes."
    counts = {"assessed": 6, "unknown": 1, "observations": 7}
    scan = json.loads((root / "scan-summary.json").read_bytes())
    rows = [
        {"position": position, "profile": profile,
         "input_sha256": hashlib.sha256(data).hexdigest(), "status": status,
         "observations": observations}
        for position, (data, (profile, status, observations)) in enumerate(
            zip(raw, cases, strict=True), 1,
        )
    ]
    assert scan == {"schema_version": 1, "profile": "saved-http-posture.v1",
                    "source_kind": "operator-supplied", "inputs": rows, "counts": counts}, (
        "The saved summary must distinguish the eligible, clean and unknown fixture outcomes."
    )
    assert outcome["state"] == "completed" and outcome["command"] == "demo.saved-web", (
        "The installed saved-web command must report its actual completion."
    )
    assert outcome["counts"] == counts and outcome["source_kind"] == "operator-supplied", (
        "The command must identify the supplied basis and known-answer counts."
    )
    assert outcome["finding_count"] == outcome["observation_count"] == 7, (
        "The receipt must count sources and informational findings separately."
    )
    assert outcome["evidence_verified"] is True and (
        outcome["scan_summary"] == "scan-summary.json"
    ), (
        "The command must confirm evidence verification and publish the scan summary."
    )
    assert outcome["reports"] == ["reports/model.json", "reports/model.html"], (
        "The command must identify both standard report formats it published."
    )
    assert outcome["overview"] == "reports/overview.html", (
        "The command must list the separate human overview at its portable location."
    )
    overview = (root / outcome["overview"]).read_text(encoding="utf-8")
    parsed = Dom()
    parsed.feed(overview)
    parsed.close()
    visible = " ".join(" ".join(parsed.primary_text).split())
    origins = (
        "account.invalid · Source host for the account and sign-in pages",
        "identity.invalid · Declared destination of a sign-in form",
    )
    assert "Synthetic account portal" in visible and all(role in visible for role in origins), (
        "The overview must distinguish the recorded source from the declared form destination."
    )
    assert "Offline analysis of pre-redacted evidence." in visible, (
        "The overview must identify the scope of the offline assessment."
    )
    assert ("content", "dark") in parsed.attributes and (
        "aria-label", "Light theme",
    ) in parsed.attributes, "The portable overview must open dark and expose its theme control."
    scope = overview.split('id="scope"', 1)[1].split("</section>", 1)[0]
    assert dict(re.findall(r"<dt>([^<]+)</dt>\s*<dd>(\d+)</dd>", scope)) == {
        "Saved inputs": "7", "Assessed": "6", "Unknown": "1", "Findings": "7",
        "Policy observations": "7",
    }, "The scorecard must show the independently verified totals."
    outcomes = overview.split('id="outcomes"', 1)[1].split("</section>", 1)[0]
    legend = re.findall(r"</span>\s*([^<]+?)\s*<strong>(\d+)</strong>", outcomes)
    assert dict(legend) == {
        "Assessed, flagged": "3", "Assessed, no observation": "3", "Unknown": "1",
    }, "The outcome graphic must distinguish flagged, assessed without observations and unknown."
    sections = {"scope", "outcomes", "scenarios", "findings", "evidence"}
    anchors = [f"input-{position}" for position in range(1, 8)]
    assert sections <= set(parsed.ids) and [
        identifier for identifier in parsed.ids if identifier.startswith("input-")
    ] == anchors, "The standalone report must have navigable sections and seven ordered cases."
    fragments = [link[1:] for link in parsed.links if link.startswith("#")]
    assert sections.union(anchors) <= set(fragments) <= set(parsed.ids), (
        "The standalone report must link to each named section and case with resolvable fragments."
    )
    companyUrl = "https://fuzzy-technologies.com/"
    assert {link for link in parsed.links if not link.startswith("#")} == {companyUrl}, (
        "The company website must be the overview's only external link target."
    )
    modelHtml = (root / outcome["reports"][1]).read_text(encoding="utf-8")
    brandedLink = re.compile(rf'<a\b[^>]*\bhref="{re.escape(companyUrl)}"[^>]*>(.*?)</a>', re.S)

    for reportHeading in (overview.split("</header>", 1)[0], modelHtml.split("<h1", 1)[0]):
        brand = brandedLink.search(reportHeading)
        assert brand is not None and "Fuzzy Technologies" in brand.group(1), (
            "The linked company name must identify the report publisher."
        )

    expectedRows = (
        ("HTTPS-to-HTTP redirect", "Assessed, flagged"),
        ("Same-origin redirect", "Assessed, no observation"),
        ("Cross-origin sign-in form", "Assessed, flagged"),
        ("Same-origin sign-in form", "Assessed, no observation"),
        ("Unknown cookie applicability", "Unknown"),
        ("Public caching of a sensitive response", "Assessed, flagged"),
        ("No-store policy for a sensitive response", "Assessed, no observation"),
    )
    for anchor, (caption, status) in zip(anchors, expectedRows, strict=True):
        row = overview.split(f'id="{anchor}"', 1)[1].split("</tr>", 1)[0]
        assert caption in row and f">{status}</span>" in row, (
            f"{anchor} must identify its actual synthetic scenario and assessment outcome."
        )

    assert "details" in parsed.tags and all(name != "open" for name, _ in parsed.attributes), (
        "Technical evidence must be collapsed by default."
    )
    evidenceText = " ".join(parsed.text)
    evidenceValues = [outcome["evidence_record_id"], *(row["input_sha256"] for row in rows)]
    assert all(value in evidenceText and value not in visible for value in evidenceValues), (
        "The evidence disclosure must retain exact receipt and input digests."
    )
    assert "script" not in parsed.tags and '"schema_version"' not in evidenceText, (
        "The human overview must remain standalone and omit embedded model JSON."
    )
    before = Files(root)
    assert Console(arguments, expected=2)["state"] == "failed" and Files(root) == before, (
        "An existing result must retain its original bytes on replay."
    )

    moved = root.rename(tmp_path / "relocated demo")
    workspace = moved / "workspace"
    reopened = Console(["workspace", "open", str(workspace)])
    model = LocalModelStore(workspace).Open()
    evidence = LocalEvidenceStore(workspace / "evidence")
    acquisition = evidence.Get(outcome["evidence_record_id"])
    assert reopened["verified_evidence_records"] == 1, (
        "Reopening must verify the original derived evidence record."
    )
    assert not reopened["workspace"]["job_references"], (
        "Offline review starts no execution jobs."
    )
    assert reopened["model_revision"] == model.revision == outcome["model_revision"], (
        "The portable workspace must reopen the acknowledged model revision."
    )
    assert reopened["workspace"]["revision"] == outcome["workspace_revision"], (
        "Reopening must preserve the original workspace revision."
    )
    assert json.loads(evidence.Read(acquisition.reference)) == scan, (
        "A relocated workspace must still verify the derived redacted scan evidence."
    )
    sourceObservations = tuple(
        item for item in model.observations if item.kind == "saved-web-source"
    )
    sources = {item.subject_reference: item for item in sourceObservations}
    assert len(sourceObservations) == len(sources) == outcome["observation_count"], (
        "Every selected source must have exactly one source observation."
    )
    history = {
        item.subject_reference for item in model.observations if item.kind == "object-update"
    }
    assert history == {item.Reference() for item in model.objects}, (
        "Canonical history must still record every persisted object."
    )
    assert {item.attributes["input_sha256"] for item in sources.values()} == {
        row["input_sha256"] for row in rows
    }, (
        "The shared model must keep the exact digests of the selected inputs."
    )
    expected = {
        (position, f"native.saved-response.{code}")
        for position, (_, _, observations) in enumerate(cases, 1) for code in observations
    }
    findings = tuple(Finding.FromObject(item) for item in model.Objects(ObjectKind.FINDING))
    assert {(sources[item.subject_reference].attributes["position"], item.check_id)
            for item in findings} == expected, (
        "Each Finding must trace to the expected source position and posture code."
    )
    assert all(item.severity is FindingSeverity.INFORMATIONAL for item in findings), (
        "Supplied posture facts must have informational severity."
    )
    report = json.loads((moved / "reports/model.json").read_bytes())
    assert report["model"] == model.ToDict() and report["summary"]["findings"] == 7, (
        "The JSON report must represent the actual saved model and findings."
    )
    assert report["scan_completeness"] == "not-assessed" and report["execution_outcomes"] == [], (
        "The saved report must keep runtime coverage and execution unassessed."
    )
    integrity = report["evidence_integrity"]
    assert integrity["unverified_count"] == 0 and [
        item["sha256"] for item in integrity["checked_references"]
    ] == [acquisition.reference.sha256], (
        "Report integrity must point to the verified evidence."
    )

    for path, data in before.items():
        if not path.startswith("inputs/"):
            assert all(marker not in data for marker in (
                b"http://account.invalid/sign-in", b"https://identity.invalid/sign-in", b"<form",
            )), f"Retained projection exposed supplied URL or markup in {path}"

    assert Files(moved) == before, "Workspace reopening may not rewrite the portable result."

    for formatName in ("json", "html"):
        exported = moved / f"reports/reopened.{formatName}"
        Console(["report", "export", str(workspace), "--format", formatName,
                 "--output", str(exported)])
        assert exported.read_bytes() == before[f"reports/model.{formatName}"], (
            f"Standard {formatName.upper()} export must reproduce the exact retained bytes."
        )


def test_InstalledCacheComparisonUsesDemoFilesAndPreservesAssessmentBasis(tmp_path):
    """Compare the shipped sensitive-response fixtures and preserve honest cache coverage."""

    def Console(arguments, expected=0):
        """Exercise the installed command from outside the checkout and decode its one result."""

        launcher = "1337.exe" if sys.platform == "win32" else "1337"
        executable = Path(sys.executable).with_name(launcher)
        result = subprocess.run([str(executable), *arguments, "--json"], cwd=tmp_path,
                                capture_output=True, text=True, timeout=20, check=False)
        assert result.returncode == expected and not result.stderr, (result.stdout, result.stderr)

        return json.loads(result.stdout)

    demo = tmp_path / "demo"
    Console(["demo", "saved-web", str(demo)])
    baseline = demo / "inputs/06.json"
    candidate = demo / "inputs/07.json"
    destination = tmp_path / "cache.html"
    arguments = ["response", "compare-posture", str(baseline), str(candidate)]
    received = Console([*arguments, "--output-html", str(destination)])
    observations = {"sensitive-cache-missing-no-store": 1, "sensitive-cache-explicit-shared": 1}
    before = {"status": "assessed", "sensitive": True, "observations": observations}
    after = {"status": "assessed", "sensitive": True, "observations": {}}
    assert received["result"] == {"outcome": "changed", "checks": {"cache": {
        "outcome": "changed", "baseline": before, "candidate": after,
    }}}, "The shipped public-cache and no-store facts must compare as observed"
    report = destination.read_text(encoding="utf-8")

    for name, path in (("baseline", baseline), ("candidate", candidate)):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert received[name + "_sha256"] == digest and digest in report, (
            "Both report forms must identify the exact selected input bytes"
        )

    assert '<th scope="row">Missing no-store</th><td>Yes</td><td>No</td>' in report and (
        '<th scope="row">Explicit shared cache</th><td>Yes</td><td>No</td>' in report
    ), "HTML must display both cache measures in baseline/candidate order"
    assert Console([*arguments, "--output-html", str(destination)], 2)["output_published"] is (
        False
    ) and destination.read_text(encoding="utf-8") == report, "A repeat overwrote the existing file"

    for path, expected in ((baseline, observations), (candidate, {})):
        review = Console(["response", "review-posture", str(path)])
        assert set(review) == {"schema_version", "state", "review", "source_kind",
                               "input_sha256", "result"} and review["result"] == {
            "status": "assessed", "observations": list(expected),
        }, "The original version-one single-review result changed"

    variant = tmp_path / "variant.json"
    original = json.loads(baseline.read_bytes())
    changes = (
        (True, ["MAX-AGE=90", "PUBLIC"], "unchanged", "assessed", observations),
        (True, ["private", "public"], "unassessed", "unknown", None),
        (True, ["private-fixture-marker"], "unassessed", "unknown", None),
        (False, original["cache_control_values"], "unassessed", "assessed", None),
    )

    for index, (designation, fields, outcome, status, counts) in enumerate(changes):
        variant.write_text(json.dumps({**original, "sensitive": designation,
                                       "cache_control_values": fields}), encoding="utf-8")
        output = tmp_path / f"variant-{index}.html"
        result = Console([*arguments[:-1], str(variant), "--output-html", str(output)])
        section = result["result"]["checks"]["cache"]
        assert result["result"]["outcome"] == section["outcome"] == outcome and (
            section["candidate"] == {"sensitive": designation, "status": status,
                                     "observations": counts}
        ), "A different TTL, sensitivity selection or unknown policy changed the comparison basis"
        shown = output.read_text(encoding="utf-8")
        assert "private-fixture-marker" not in shown + json.dumps(result), (
            "Unrecognized policy text must stay out of both output formats"
        )

        if counts is None:
            display = "Unknown" if designation else "Not applicable"
            row = f'<th scope="row">Missing no-store</th><td>Yes</td><td>{display}</td>'
            assert row in shown, (
                "Unsupported or inapplicable observations were displayed as observed absences"
            )

    both = Console(["response", "compare-posture", str(variant), str(variant)])
    assert both["result"]["outcome"] == "unassessed", (
        "Two non-sensitive selections cannot establish sensitive-content posture"
    )
    missing = dict(original)
    del missing["sensitive"]
    variant.write_text(json.dumps(missing), encoding="utf-8")

    for path in (variant, demo / "inputs/01.json"):
        output = tmp_path / "refused.html"
        failure = Console([*arguments[:-1], str(path), "--output-html", str(output)], 2)
        assert failure["failure"]["code"] == "invalid_configuration" and not output.exists(), (
            "An absent designation or incompatible profile published an HTML comparison"
        )
