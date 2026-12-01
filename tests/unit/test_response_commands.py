# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Two-file comparisons over selected saved inputs and their verified redacted facts."""

from __future__ import annotations

import hashlib
import json
import re

import pytest

from fuzzy1337 import response_commands as commands
from fuzzy1337.cli import Main
from tests.contract.reporting_fixture import Dom


def test_ResponseCliComparesSavedPostureWithIndependentCoverage(tmp_path, capsys):
    """Preserve the machine contract and display independently assessed sections offline."""

    marker = "private-input-label"
    baseline = tmp_path / f"{marker}-baseline.json"
    candidate = tmp_path / f"{marker}-candidate.json"
    arguments = ["response", "compare-posture", str(baseline), str(candidate)]
    documentUrl = "https://example.invalid/" + marker
    redirect = {"schema_version": 1, "profile": "redirect", "status": 302,
        "source_url": documentUrl, "location_values": ["/login"]}
    secure = {"secure": True, "http_only": True, "same_site": "strict",
        "applicability": "applicable"}
    expired = {**secure, "secure": False, "applicability": "expired"}
    html = '<form method="post" action="/login"><input name="login" type="password"></form>'
    session = {"schema_version": 1, "profile": "session", "document_url": documentUrl,
        "html": html, "cookie_facts": [secure, expired]}
    cookieOnly = {**session, "document_url": None, "html": None}
    externalAction = f"https://identity.example.invalid/{marker}"
    cases = (
        ("downgrade", redirect, {**redirect, "location_values": ["http://example.invalid/login"]},
         "changed", {"redirect": "changed"}),
        ("ambiguous", redirect, {**redirect, "location_values": ["/login", "/account"]},
         "unassessed", {"redirect": "unassessed"}),
        ("reordered", session, {**session, "cookie_facts": [expired, secure]},
         "unchanged", {"cookies": "unchanged", "forms": "unchanged"}),
        ("partial", session, {**session, "cookie_facts": [{**secure, "applicability": "unknown"}],
                              "html": html.replace("/login", externalAction)},
         "changed", {"cookies": "unassessed", "forms": "changed"}),
        ("one-form-input", session, cookieOnly,
         "unassessed", {"cookies": "unchanged", "forms": "unassessed"}),
        ("unknown-form", session, {**session, "html": '<base href="/account">' + html},
         "unassessed", {"cookies": "unchanged", "forms": "unassessed"}),
        ("cookie-only", cookieOnly, {**cookieOnly, "cookie_facts": [{**secure, "secure": False}]},
         "changed", {"cookies": "changed"}),
    )
    results = {}
    companyUrl = "https://fuzzy-technologies.com/"
    brandedLink = re.compile(rf'<a\b[^>]*\bhref="{re.escape(companyUrl)}"[^>]*>(.*?)</a>', re.S)

    for name, first, second, expectedOutcome, expectedChecks in cases:
        firstBytes = json.dumps(first, indent=2).encode()
        secondBytes = json.dumps(second).encode()
        baseline.write_bytes(firstBytes)
        candidate.write_bytes(secondBytes)
        assert Main(arguments) == 0, (
            f"Comparing two valid observations must complete for {name}"
        )
        output = capsys.readouterr().out
        comparison = json.loads(output)
        assert comparison["review"] == "posture-comparison" and (
            comparison["state"], comparison["source_kind"], comparison["profile"]
        ) == ("completed", "operator-supplied", first["profile"]), (
            f"The comparison must label its original input basis for {name}"
        )
        assert (comparison["baseline_sha256"], comparison["candidate_sha256"]) == (
            hashlib.sha256(firstBytes).hexdigest(), hashlib.sha256(secondBytes).hexdigest()
        ), f"Both digests must bind the exact two input files for {name}"
        assert marker not in output and (
            baseline.read_bytes(), candidate.read_bytes()
        ) == (firstBytes, secondBytes), f"Keep the comparison read-only and redacted for {name}"
        result = comparison["result"]
        assert result["outcome"] == expectedOutcome and {
            key: check["outcome"] for key, check in result["checks"].items()
        } == expectedChecks, f"Each independent posture section must preserve coverage for {name}"
        results[name] = result["checks"]

        report = tmp_path / f"{name}.html"
        assert Main([*arguments, "--json", "--output-html", str(report)]) == 0, (
            f"A valid comparison must also publish the requested HTML for {name}"
        )
        console = capsys.readouterr()
        assert console.out == output and not console.err, (
            f"HTML publication must preserve the exact completed machine JSON for {name}"
        )
        rendered = report.read_text(encoding="utf-8")
        parsed = Dom()
        parsed.feed(rendered)
        parsed.close()
        visible = " ".join(parsed.primary_text)
        assert "Saved-response posture comparison" in visible and all(
            f'<th scope="col">{label}</th>' in rendered for label in ("Baseline", "Candidate")
        ), f"The report must identify which selected snapshot is which for {name}"
        brand = brandedLink.search(rendered.split("</header>", 1)[0])
        assert brand is not None and "Fuzzy Technologies" in brand.group(1), (
            "The linked company name must identify the report publisher."
        )
        assert {link for link in parsed.links if not link.startswith("#")} == {companyUrl} and all(
            link[1:] in parsed.ids for link in parsed.links if link.startswith("#")
        ), (
            "The comparison must link only to report fragments and the company website."
        )
        outcomes = {"overall": expectedOutcome, **expectedChecks}

        for section, outcome in outcomes.items():
            assert re.search(rf'id="{section}-outcome"[^>]*>\s*{outcome.title()}\s*<', rendered), (
                f"The {section} badge must report its independent outcome for {name}"
            )

        evidence = re.search(r'<details\b[^>]*\bid="evidence"[^>]*>(.*?)</details>', rendered, re.S)
        digests = (comparison["baseline_sha256"], comparison["candidate_sha256"])
        assert evidence is not None and "Input SHA-256" in evidence.group(1) and all(
            digest in evidence.group(1) and digest not in visible for digest in digests
        ) and evidence.group(1).index(digests[0]) < evidence.group(1).index(digests[1]), (
            f"Collapsed evidence must bind the original baseline and candidate bytes for {name}"
        )
        assert all(name != "open" for name, _ in parsed.attributes), (
            "Technical evidence must be collapsed by default."
        )
        assert ("content", "dark") in parsed.attributes and (
            "aria-label", "Light theme",
        ) in parsed.attributes, "The comparison must open dark and expose its theme control."
        externalTags = {"script", "iframe", "img", "form", "object", "embed", "link"}
        assert externalTags.isdisjoint(parsed.tags), (
            f"The report must remain inert and stand alone for {name}"
        )
        excluded = (marker, str(tmp_path), "example.invalid", "/login", "<form", "cookie_facts",
                    "location_values", "document_url", '"schema_version"')
        assert all(value not in rendered for value in excluded) and (
            baseline.read_bytes(), candidate.read_bytes()
        ) == (firstBytes, secondBytes), f"HTML must redact and preserve supplied data for {name}"

        if name == "downgrade":
            assert "Same-origin redirect" in visible and "HTTPS downgrade" in visible and (
                visible.index("Same-origin redirect") < visible.index("HTTPS downgrade")
            ), "The baseline redirect classification must precede the candidate downgrade."

        if name == "one-form-input":
            assert "Not supplied" in visible, "Missing candidate evidence must remain visible."

        if name == "partial":
            assert "Unknown cookie status" in visible and "Cross-origin submission" in visible, (
                "The assessed form observation must remain visible beside unknown cookie evidence."
            )
            repeated = tmp_path / "another output name.html"
            assert Main([*arguments, "--json", "--output-html", str(repeated)]) == 0, (
                "The same observations must publish to another selected path."
            )
            assert capsys.readouterr().out == output and (
                repeated.read_bytes() == report.read_bytes()
            ), (
                "A new destination must preserve both comparison JSON and exact report bytes."
            )

    assert results["downgrade"]["redirect"]["candidate"]["classification"] == "https_downgrade", (
        "The redirect comparison must retain the observed direction of transport change"
    )
    assert results["one-form-input"]["forms"]["candidate"] is None, (
        "A missing form observation must stay missing in the candidate summary"
    )
    assert results["partial"]["cookies"]["candidate"]["status_counts"]["unknown"] == 1 and (
        results["partial"]["forms"]["candidate"]["observation_counts"]["cross-origin-submit"] == 1
    ), "An independently observed form change must remain visible beside unknown cookies"
    assert results["reordered"]["cookies"]["baseline"]["status_counts"]["expired"] == 1 and (
        results["reordered"]["cookies"]["baseline"]["observation_counts"]["missing-secure"] == 0
    ), "Expired cookies must remain distinguishable without creating flag observations"


def test_ResponseCliComparisonRefusesMixedOrUnverifiedInput(tmp_path, capsys):
    """Refuse invalid inputs and occupied report paths with bounded diagnostics."""

    marker = "unverified-input-label"
    baseline = tmp_path / "baseline.json"
    candidate = tmp_path / f"{marker}.json"
    report = tmp_path / f"{marker}.html"
    arguments = ["response", "compare-posture", str(baseline), str(candidate), "--json"]
    baseline.write_text(json.dumps({"schema_version": 1, "profile": "redirect", "status": 302,
        "source_url": "https://example.invalid/", "location_values": ["/account"]}),
        encoding="utf-8")
    rejected = (
        (json.dumps({"schema_version": 1, "profile": "session", "document_url": None,
                     "html": None, "cookie_facts": []}), 2, "invalid_configuration"),
        (json.dumps({"schema_version": 1, "review": "redirect", "state": "completed",
                     "input_sha256": "a" * 64, "result": {"classification": marker}}),
         2, "invalid_configuration"),
        (None, 2, "invalid_configuration"),
    )

    for serialized, status, failure in rejected:
        if serialized is None:
            candidate.unlink(missing_ok=True)

        else:
            candidate.write_text(serialized, encoding="utf-8")

        assert Main(arguments) == status, "Invalid sources must fail before selecting an export."
        output = capsys.readouterr().out
        document = json.loads(output)
        assert marker not in output and document["state"] == "failed" and (
            document["failure"]["code"] == failure
        ), "Keep paths and supplied content out of the fixed comparison diagnostic"
        assert Main([*arguments, "--output-html", str(report)]) == status, (
            "Selecting an HTML destination must preserve refusal for invalid sources."
        )
        captured = capsys.readouterr()
        assert json.loads(captured.out)["failure"]["code"] == failure and not report.exists(), (
            "Rejected observations must not publish a report."
        )
        assert marker not in captured.out + captured.err, "Refusal must redact all selected paths."

    candidate.write_bytes(baseline.read_bytes())
    report.write_bytes(b"existing report bytes")
    assert Main([*arguments, "--output-html", str(report)]) == 2, (
        "A valid comparison must refuse publication to an occupied report path."
    )
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["state"] == "failed" and (
        document["failure"]["code"] == "invalid_configuration"
    ), (
        "An occupied path must produce the bounded configuration failure."
    )
    assert document["output_published"] is False and (
        report.read_bytes() == b"existing report bytes"
    ), (
        "An occupied report path must preserve the other writer's exact bytes."
    )
    assert marker not in captured.out + captured.err, "Publication refusal must redact its path."


def test_SavedResponsePostureComparisonRejectsInvalidReviewedFacts():
    """Reject inconsistent SDK results before they can contribute a summary or expose a value."""

    from fuzzy1337.web_posture_comparison import ComparePostureFacts

    marker = "unrecognized-fact"
    redirect = {"classification": "same_origin", "location_count": 1}
    row = {"position": 1, "status": "assessed", "observations": ["missing-secure"]}
    session = {"cookie_posture": {"cookies": [row]}, "form_posture": None}
    cases = (
        ("redirect", redirect, {**redirect, "classification": marker}),
        ("redirect", redirect, {**redirect, "location_count": 0}),
        ("session", session, {**session, "cookie_posture": {"cookies": [{**row,
            "observations": ["missing-secure", "missing-secure"]}]}}),
        ("session", session, {**session, "cookie_posture": {"cookies": [{**row,
            "observations": [marker]}]}}),
        ("session", session, {**session, "form_posture": {"status": marker, "forms": []}}),
    )

    for profile, baseline, malformed in cases:
        with pytest.raises(ValueError, match="response posture comparison received unsupported"):
            ComparePostureFacts(profile, baseline, malformed)


@pytest.mark.parametrize(("designation", "controls", "outcome", "known", "expected"), [
    (True, ["no-store"], "changed", True, {}),
    (True, ["s-maxage=10"], "unchanged", True,
     {"sensitive-cache-missing-no-store": 1, "sensitive-cache-explicit-shared": 1}),
    (True, [], "changed", True, {"sensitive-cache-missing-no-store": 1}),
    (True, ["private, public"], "unassessed", False, None),
    (False, ["public"], "unassessed", True, None),
])
def test_CacheComparisonBindsDesignationAndFactsToOneFileRead(
    tmp_path, monkeypatch, designation, controls, outcome, known, expected,
):
    """Bind both digests and sensitivity selections to bytes read before path replacement."""

    from fuzzy1337.web_saved_comparison_html import RenderSavedWebComparisonHtml

    baseline, candidate = tmp_path / "baseline.json", tmp_path / "candidate.json"
    original = {"schema_version": 1, "profile": "cache", "sensitive": True,
                "cache_control_values": ["public, max-age=30"]}
    previous = json.dumps(original).encode()
    current = json.dumps({**original, "sensitive": designation,
                          "cache_control_values": controls}).encode()
    baseline.write_bytes(previous)
    candidate.write_bytes(current)
    reads = []
    reader = commands.ReadArtifactFile

    def ReplaceAfterRead(path, *args, **kwargs):
        """Replace each selected file after its guarded read returns the original bytes."""

        retained = reader(path, *args, **kwargs)
        reads.append(path)
        path.write_bytes(b"original removed")

        return retained

    monkeypatch.setattr(commands, "ReadArtifactFile", ReplaceAfterRead)
    envelope = commands.CompareSuppliedResponsePosture(baseline, candidate)
    assert reads == [baseline, candidate] and envelope["baseline_sha256"] == (
        hashlib.sha256(previous).hexdigest()
    ) and envelope["candidate_sha256"] == hashlib.sha256(current).hexdigest(), (
        "Comparison reopened a mutable file or identified a different set of bytes"
    )
    result = envelope["result"]
    section = result["checks"]["cache"]
    assert result["outcome"] == section["outcome"] == outcome and section["candidate"] == {
        "sensitive": designation, "status": "assessed" if known else "unknown",
        "observations": expected,
    }, "The supported cache observations must have compatible designations and complete coverage"
    shown = RenderSavedWebComparisonHtml(envelope)
    assert b'aria-labelledby="cache-title"' in shown and b"max-age=" not in shown, (
        "The cache section must expose redacted facts only"
    )


def test_ResponseCliReviewsSavedPostureWithoutDisclosingInput(tmp_path, capsys):
    """Run both accepted posture profiles through the actual CLI and verify their redaction."""

    path = tmp_path / "saved-response.json"
    marker = "redaction-example-marker"
    redirect = {"schema_version": 1, "profile": "redirect", "status": 302,
        "source_url": "https://example.invalid/start",
        "location_values": ["http://example.invalid/" + marker]}
    session = {"schema_version": 1, "profile": "session",
        "document_url": "https://example.invalid/" + marker,
        "html": '<form action="http://example.invalid/" method="get">'
                '<input name="secret" type="password"></form>',
        "cookie_facts": [{"secure": False, "http_only": False, "same_site": "omitted",
                          "applicability": "applicable"}]}
    results = []

    for document in (redirect, session):
        raw = json.dumps(document).encode()
        path.write_bytes(raw)
        assert Main(["response", "review-posture", str(path)]) == 0, (
            "A valid explicitly selected posture input must run through the installed CLI grammar"
        )
        output = capsys.readouterr().out
        review = json.loads(output)
        assert review["source_kind"] == "operator-supplied" and review["input_sha256"] == (
            hashlib.sha256(raw).hexdigest()
        ), "A review must identify the exact bytes and supplied source basis"
        assert marker not in output and path.read_bytes() == raw, (
            "A posture review must neither disclose selected locator text nor modify input bytes"
        )
        results.append(review["result"])

    observedCookies = results[1]["cookie_posture"]["cookies"]
    observedForms = results[1]["form_posture"]["forms"]
    assert results[0]["classification"] == "https_downgrade", (
        "Saved HTTP redirect metadata must reach the same transport posture predicate"
    )
    assert "missing-secure" in observedCookies[0]["observations"] and {
        "http-submit", "password-in-get", "cross-origin-submit",
    }.issubset(observedForms[0]["observations"]), (
        "The shared CLI must preserve passive credential and cookie policy observations"
    )

    for rejected in (
        json.dumps({**redirect, "unknown_field": marker}),
        '{"schema_version":1,"profile":"redirect","profile":"' + marker + '"}',
    ):
        path.write_text(rejected, encoding="utf-8")
        assert Main(["response", "review-posture", str(path), "--json"]) == 2, (
            "Unexpected or duplicated fields must not be accepted as a posture input"
        )
        output = capsys.readouterr().out
        assert marker not in output and json.loads(output)["state"] == "failed", (
            "Configuration failure must not echo the selected bytes"
        )
