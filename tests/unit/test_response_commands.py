# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Shared explicit response CLI/shell contract over real canonical owners and controlled wire."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shlex
import socket
import sys
from types import SimpleNamespace

import pytest

from fuzzy1337 import owned_response_capture as parent
from fuzzy1337 import response_commands as commands
from fuzzy1337.adapters import SerializeContract
from fuzzy1337.cli import Main
from fuzzy1337.command_registry import COMMAND_REGISTRY
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.shell import InteractiveShell
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.contract.reporting_fixture import Dom
from tests.unit.test_owned_response_parent import AT, URL
from tests.unit.test_owned_response_parent import private_system as private_system
from tests.unit.test_owned_response_parent import runner as runner
from tests.unit.test_owned_response_workflow import owned as owned


def Arguments(root):
    """Declare explicit fixed inputs without discovering policy or supplying approval."""

    return ["response", "capture", str(root), "--target", URL, "--scope", "lab", "--owner",
            "operator:execution", "--policy", str(root / "explicit-policy.json")]


@pytest.fixture
def response_cli(owned, runner, monkeypatch):
    """Use the unchanged SDK with the controlled fixture's clock and already initialized loop."""

    (owned.root / "explicit-policy.json").write_text(
        SerializeContract(owned.authority[0].context.policy), encoding="utf-8")
    plan = commands.PlanOwnedResponseCapture
    capture = commands.RunOwnedResponseCapture

    def Plan(*args, **kwargs):
        """Delegate actual planning with the deterministic original decision clock."""

        return plan(*args, **kwargs, clock=lambda: AT)

    async def Capture(*args, **kwargs):
        """Delegate the real owner composition; no successful result is fabricated."""

        return await capture(*args, **kwargs, clock=lambda: AT)

    monkeypatch.setattr(commands, "PlanOwnedResponseCapture", Plan)
    monkeypatch.setattr(commands, "RunOwnedResponseCapture", Capture)
    monkeypatch.setattr(commands.asyncio, "run", runner.run)

    return owned


@pytest.mark.parametrize("flag", ["--target", "--scope", "--owner", "--policy"])
def test_CaptureRequiresAllIndependentInputsBeforeWorkspaceRead(tmp_path, flag):
    """Source scope, owner and policy cannot be replaced by approval or implicit defaults."""

    root = tmp_path / "absent"
    args = Arguments(root)
    index = args.index(flag)
    del args[index:index + 2]

    with pytest.raises(SystemExit) as caught:
        Main([*args, "--approve-safe-response-capture"])

    assert caught.value.code == 2 and not root.exists(), "Argument refusal precedes workspace I/O."


@pytest.mark.parametrize("extra", [["--plan", "--approve-safe-response-capture"],
    ["--plan", "--events-json"], ["--json", "--events-json"], ["--timeout", "30"],
    ["--header", "PRIVATE_SECRET_MARKER"], ["--executable", "other-runtime"]])
def test_AmbiguousPresentationAndRuntimeExtensionsNeverReachSource(tmp_path, capsys, extra):
    """The fixed recipe cannot accept generic flags, dynamic headers or mixed execution intent."""

    with pytest.raises(SystemExit) as caught:
        Main([*Arguments(tmp_path / "absent"), *extra])

    assert caught.value.code == 2 and "PRIVATE_SECRET_MARKER" not in capsys.readouterr().err, (
        "Unsupported input refusal must not echo potentially sensitive supplied values."
    )


@pytest.mark.parametrize("url", ["http://localhost:19008/zap-passive/missing",
    "http://127.0.0.1:019008/zap-passive/missing", "http://127.0.0.1:19008/zap-passive/missing?",
    "http://127.0.0.1:19008/zap-passive/../missing"])
def test_OriginalUrlSpellingRefusesBeforeMissingWorkspace(tmp_path, capsys, url):
    """Selection is validated before canonical target conversion can hide an alternate spelling."""

    assert Main([*Arguments(tmp_path / "absent"), "--target", url, "--plan", "--json"]) == 2, (
        "Invalid original target syntax must remain configuration refusal before workspace read."
    )
    assert json.loads(capsys.readouterr().out)["failure"]["code"] == "invalid_configuration", (
        "Invalid original target must not be relabelled as unrelated state storage failure."
    )


def test_CliPlanAndMissingApprovalNeverPersistOrAcquire(response_cli, capsys):
    """One nonexecuting plan and missing approval preserve the exact canonical source bases."""

    root = response_cli.root
    workspace = LocalWorkspaceStore(root).Open()
    model = LocalModelStore(root).Open()
    assert Main([*Arguments(root), "--plan", "--json"]) == 0, "Descriptive planning must be usable."
    plan = json.loads(capsys.readouterr().out)
    assert plan["state"] == "planned" and not plan["execution_authorized"], (
        "The CLI must never present a plan as a capability or execution grant."
    )
    assert Main([*Arguments(root), "--json"]) == 3, "Policy permission cannot approve the workflow."
    assert json.loads(capsys.readouterr().out)["failure"]["code"] == "authorization", (
        "Explicit approval refusal must remain distinct from storage failure."
    )
    assert LocalWorkspaceStore(root).Open() == workspace and (
        LocalModelStore(root).Open() == model
    ), (
        "Planning and denied workflow approval must not write model or workspace state."
    )
    assert not tuple(root.glob("owned-response-*")), "Neither route creates private capture work."


def test_ControlledCliUsesScopedPortableParentViewWithoutChangingGlobalPlatform(
    response_cli, monkeypatch, capsys,
):
    """A controlled unsupported-host view still needs the shared parent fixture before execution."""

    originalPlatform = sys.platform
    monkeypatch.setattr(parent, "sys", SimpleNamespace(platform="darwin",
                                                      executable=sys.executable))
    status = Main([*Arguments(response_cli.root), "--approve-safe-response-capture", "--json"])
    capsys.readouterr()
    assert status == 0, "The controlled CLI must request its shared portable parent fixture."
    assert sys.platform == originalPlatform, "Portable units cannot change global platform state."


@pytest.mark.parametrize("presentation", ["json", "events", "human"])
def test_SharedCliCaptureAndShellReplayPreserveOriginalAssociations(
    response_cli, capsys, presentation,
):
    """Actual SDK composition reaches CLI and shell without changing provider attribution."""

    root = response_cli.root
    extra = [] if presentation == "human" else [
        "--events-json" if presentation == "events" else "--json"]
    assert Main([*Arguments(root), "--approve-safe-response-capture", *extra]) == 0, (
        "The explicit product route must acknowledge real original source persistence."
    )
    output = capsys.readouterr().out

    if presentation == "human":
        assert "Response capture: completed" in output, "Human output describes source acquisition."
        source = next(item for item in LocalModelStore(root).Open().observations
                      if item.kind == "owned-response-source")
        receiptId = source.attributes["original_receipt_id"]

    else:
        rows = [json.loads(line) for line in output.splitlines()]
        summary = rows[-1]["summary"] if presentation == "events" else rows[-1]
        receiptId = summary["original_receipt_id"]
        assert summary["state"] == "completed" and summary["acquisition_outcome"] == "captured", (
            "Only complete guarded acquisition and persistence may produce completed capture."
        )
        assert len(summary["original_role_ids"]) == 7 and summary["stage_retained"], (
            "The summary preserves all original acknowledged IDs and honest staging state."
        )

    assert "Reviewed non-secret response." not in output, "Raw response cannot become a job event."
    sink = io.StringIO()
    shell = InteractiveShell(stdout=sink)
    shell.onecmd("response " + shlex.join(["replay", str(root), "--receipt", receiptId, "--json"]))
    replay = json.loads(sink.getvalue())
    assert replay["state"] == "verified" and replay["original_receipt_id"] == receiptId, (
        "The foreground shell must use the same original offline receipt verification route."
    )
    assert replay["original_job_id"] in LocalWorkspaceStore(root).Open().job_references, (
        "Historical replay must recover the original job, not create a replacement job."
    )


@pytest.mark.parametrize("extra", [["--scope", "lab"], ["--owner", "operator:execution"],
    ["--policy", "current.json"], ["--target", URL], ["--approve-safe-response-capture"]])
def test_HistoricalReplayRejectsCurrentAuthorityOrTargetInputs(tmp_path, extra):
    """Historical integrity verification cannot become an acquisition or renewed grant."""

    with pytest.raises(SystemExit) as caught:
        Main(["response", "replay", str(tmp_path), "--receipt", "sha256:" + "a" * 64, *extra])

    assert caught.value.code == 2, "Replay accepts no current runtime, target or authority."


def test_UnknownReplayAssociationRefusesInsteadOfInventingOriginalJob(response_cli, capsys):
    """A stored or supplied receipt address is not a known durable source association."""

    assert Main(["response", "replay", str(response_cli.root), "--receipt",
                 "sha256:" + "a" * 64, "--json"]) == 4, "Unknown custody fails integrity checks."
    document = json.loads(capsys.readouterr().out)
    assert document["failure"]["code"] == "integrity" and "original_job_id" not in document, (
        "Unknown original job attribution must remain unknown rather than synthesized."
    )


def test_ResponseHelpAndRegistryDistinguishAcquisitionFromOfflineHeaderCapability(capsys):
    """The namespace names implemented capabilities without claiming ZAP or a general web scan."""

    with pytest.raises(SystemExit) as caught:
        Main(["response", "--help"])

    helpText = capsys.readouterr().out
    descriptor = COMMAND_REGISTRY.Resolve("response")
    assert caught.value.code == 0 and all(action in helpText for action in (
        "capture", "replay", "check-headers", "replay-headers", "review-fallback", "review-posture",
        "compare-posture", "scan-saved",
    )), (
        "Every distinct source/check/replay operation must remain discoverable."
    )
    assert descriptor.capabilities == (
        "http.synthetic-response-capture", "http.owned-response-header-check"
    ), (
        "The policy capability registry must still describe the two policy-gated operations."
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


def test_ResponseCliScansOnlySelectedSavedInputsAndKeepsUnknownFacts(tmp_path, capsys, monkeypatch):
    """Prove ordered selected-input reduction and redaction at the actual offline CLI boundary."""

    def RejectNetwork(*args, **kwargs):
        """Reject any attempt to open a socket or resolve a target during saved review."""

        raise AssertionError("Selected saved review attempted network access")

    sourceMarker = "operator-file-label"
    bodyMarker = "operator-locator-sentinel"
    hostMarker = "selected-source.example.invalid"
    routeMarker = "operator-destination-sentinel"
    markupMarker = "operator-markup-sentinel"
    root = tmp_path / "saved result"
    cases = (
        ("redirect", {"status": 302, "source_url": f"https://{hostMarker}/{bodyMarker}",
                      "location_values": [f"/{routeMarker}"]}, "assessed", {}),
        ("session", {"document_url": f"https://{hostMarker}/{bodyMarker}",
                     "html": f"<p>{markupMarker}</p>", "cookie_facts": [
            {"secure": False, "http_only": None, "same_site": "unknown",
             "applicability": "applicable"},
        ]}, "unknown", {"missing-secure": 1}),
        ("cache", {"sensitive": True, "cache_control_values": ["public, max-age=60"]},
         "assessed", {"sensitive-cache-missing-no-store": 1, "sensitive-cache-explicit-shared": 1}),
    )
    sources = []
    rows = []

    for position, (profile, facts, status, observations) in enumerate(cases, 1):
        path = tmp_path / f"{sourceMarker}-{4 - position}.json"
        document = {"schema_version": 1, "profile": profile, **facts}
        raw = (json.dumps(document, indent=2) + "\n").encode()
        path.write_bytes(raw)
        sources.append((path, raw))
        rows.append({"position": position, "profile": profile,
                     "input_sha256": hashlib.sha256(raw).hexdigest(), "status": status,
                     "observations": observations})

    (tmp_path / "unselected.json").write_text("not a selected input", encoding="utf-8")
    arguments = ["response", "scan-saved", str(root), *(str(path) for path, _ in sources), "--json"]

    with monkeypatch.context() as offline:
        offline.setattr(socket, "socket", RejectNetwork)
        offline.setattr(socket, "create_connection", RejectNetwork)
        offline.setattr(socket, "getaddrinfo", RejectNetwork)
        assert Main(arguments) == 0, "The actual selected-input workflow must run offline."

    console = capsys.readouterr()
    outcome = json.loads(console.out)
    counts = {"assessed": 2, "unknown": 1, "observations": 3}
    assert (outcome["state"], outcome["command"], outcome["source_kind"]) == (
        "completed", "response.scan-saved", "operator-supplied",
    ), (
        "The selected-source CLI must identify its completed workflow and supplied basis."
    )
    assert outcome["counts"] == counts and outcome["observation_count"] == 3, (
        "Unknown selections must contribute to the source count and remain unknown."
    )
    assert outcome["finding_count"] == 3 and outcome["evidence_verified"] is True, (
        "Independently known findings must be retained and evidence-verified."
    )
    scan = json.loads((root / "scan-summary.json").read_bytes())
    assert scan["counts"] == counts and scan["inputs"] == rows, (
        "The scan must be computed from exactly the files selected by the operator."
    )
    workspace = LocalModelStore(root / "workspace").Open()
    assert len(workspace.Objects(ObjectKind.FINDING)) == 3, (
        "Every reported posture Finding must persist in the canonical model."
    )
    assert json.loads((root / "reports/model.json").read_bytes())["model"] == workspace.ToDict(), (
        "The standard JSON report must reflect the reopened canonical model."
    )
    assert (root / "reports/model.html").is_file() and not (root / "inputs").exists(), (
        "Selected inputs must produce the report without copying their source files."
    )
    assert outcome["reports"] == ["reports/model.json", "reports/model.html"] and (
        outcome["overview"] == "reports/overview.html"
    ), "The receipt must keep the overview separate from the standard export paths."
    overview = (root / outcome["overview"]).read_text(encoding="utf-8")
    parsed = Dom()
    parsed.feed(overview)
    parsed.close()
    visible = " ".join(" ".join(parsed.primary_text).split())
    assert "Selected saved responses" in visible and not any(
        marker in overview for marker in (
            "Synthetic account portal", "account.invalid", "identity.invalid", "cookie_facts",
        )
    ), "The generic overview must include the supplied scope without invented origin context."
    unknownRow = overview.split('id="input-2"', 1)[1].split("</tr>", 1)[0]
    assert "Unknown" in unknownRow and "Secure" in unknownRow, (
        "An independently known cookie Finding must stay visible on the unknown input."
    )
    findings = overview.split('id="findings"', 1)[1].split("</section>", 1)[0]
    assert 'href="#input-2"' in findings, (
        "The overview must link the independently observed Finding to its unknown source."
    )
    assert all(path.read_bytes() == raw for path, raw in sources), (
        "Scanning a selected input may not rewrite the original bytes."
    )
    retained = [path.read_bytes() for path in root.rglob("*") if path.is_file()]
    excluded = (sourceMarker, bodyMarker, hostMarker, routeMarker, markupMarker, str(tmp_path))
    assert not console.err and all(
        marker.encode() not in data for data in [console.out.encode(), *retained]
        for marker in excluded
    ), "The outcome and retained artifacts must omit source paths, URLs and supplied markup."


def test_ResponseCliRefusesUnverifiedSavedInputsBeforePublication(tmp_path, capsys):
    """Reject duplicate content, malformed documents and missing files without a partial result."""

    marker = "refused-source-sentinel"
    root = tmp_path / "result"
    original = tmp_path / f"{marker}-original.json"
    original.write_text(json.dumps({"schema_version": 1, "profile": "redirect", "status": 302,
                                    "source_url": "https://example.invalid/start",
                                    "location_values": ["/account"]}), encoding="utf-8")
    supplied = tmp_path / f"{marker}-other.json"
    cases = (
        original.read_bytes(),
        b'{"schema_version":1,"profile":"redirect","profile":"refused-source-sentinel"}',
        b'{"schema_version":1,"profile":"cache","sensitive":true,"cache_control_values":false}',
        None,
    )

    for data in cases:
        if data is None:
            supplied.unlink()

        else:
            supplied.write_bytes(data)

        arguments = ["response", "scan-saved", str(root), str(original), str(supplied), "--json"]
        assert Main(arguments) == 2, "An invalid second source invalidates the whole selection."
        captured = capsys.readouterr()
        assert json.loads(captured.out)["state"] == "failed" and not root.exists(), (
            "Admission failure must precede creating any output directory."
        )
        assert marker not in captured.out + captured.err, "Refusal may not echo source selections."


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


@pytest.mark.parametrize("repeatDestination", (False, True))
@pytest.mark.parametrize("joinedOption", (False, True))
def test_ResponseCliComparisonRejectsRepeatedOutputBeforeReading(
    tmp_path, capsys, monkeypatch, repeatDestination, joinedOption,
):
    """Reject every repeated HTML selector before observing inputs or publishing output."""

    def RefuseRead(*args, **kwargs):
        """Fail if ambiguous output selection reaches an original observation."""

        pytest.fail("A comparison with ambiguous output selection read an observation.")

    monkeypatch.setattr(commands, "ReviewSelectedResponse", RefuseRead)
    baseline = tmp_path / "private-baseline.json"
    candidate = tmp_path / "private-candidate.json"
    first = tmp_path / "private-first.html"
    second = first if repeatDestination else tmp_path / "private-second.html"
    repeated = [f"--output-html={second}"] if joinedOption else ["--output-html", str(second)]
    arguments = ["response", "compare-posture", str(baseline), str(candidate), "--output-html",
                 str(first), *repeated, "--json"]

    assert Main(arguments) == 2, "A second HTML destination must refuse with exit 2."
    captured = capsys.readouterr()
    assert not captured.err and json.loads(captured.out) == {
        "schema_version": 1,
        "state": "failed",
        "failure": {"code": "invalid_configuration",
                    "message": "Owned response command could not complete"},
    }, "The refusal must retain the fixed configuration diagnostic without paths."
    assert not any(tmp_path.iterdir()), "No comparison artifacts may be published on refusal."


@pytest.mark.parametrize("relativeBaseline", (False, True))
def test_ResponseCliComparisonReusesOneSnapshotForTheSameSelection(
    tmp_path, capsys, monkeypatch, relativeBaseline,
):
    """Use one exact observation for both roles when the same file is selected twice."""

    monkeypatch.chdir(tmp_path)
    source = tmp_path / "source.json"
    destination = tmp_path / "comparison.html"
    response = {"schema_version": 1, "profile": "redirect", "status": 302,
                "source_url": "https://example.invalid/account"}
    original = json.dumps({**response, "location_values": ["/login"]}).encode()
    replacement = json.dumps({**response, "location_values": []}).encode()
    source.write_bytes(original)
    reader = commands.ReadArtifactFile
    reads = []

    def ReplaceAfterFirstRead(path, *args, **kwargs):
        """Recreate an operator replacing the selected snapshot after its guarded read."""

        retained = reader(path, *args, **kwargs)
        reads.append(path)

        if len(reads) == 1:
            path.write_bytes(replacement)

        return retained

    monkeypatch.setattr(commands, "ReadArtifactFile", ReplaceAfterFirstRead)
    baseline = source.name if relativeBaseline else str(source)
    arguments = ["response", "compare-posture", baseline, str(source), "--output-html",
                 str(destination), "--json"]

    assert Main(arguments) == 0, "One stable snapshot must be sufficient for the two roles."
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    digest = hashlib.sha256(original).hexdigest()
    assert not captured.err and reads == [source], (
        "The same absolute selection must only be read once."
    )
    assert document["baseline_sha256"] == document["candidate_sha256"] == digest and (
        document["result"]["outcome"] == "unchanged"
    ), "Both roles and the outcome must describe the one observed source snapshot."
    assert destination.read_text(encoding="utf-8").count(digest) == 2, (
        "The standalone HTML must trace both roles to the one original digest."
    )
    assert source.read_bytes() == replacement, "The comparison may not modify the source."


def test_ResponseCliComparisonKeepsParentComponentsForTheFileGuard(tmp_path, capsys, monkeypatch):
    """Reject distinct traversal spellings even when they point to the earlier file."""

    monkeypatch.chdir(tmp_path)
    source = tmp_path / "source.json"
    nested = tmp_path / "nested"
    nested.mkdir()
    original = json.dumps({"schema_version": 1, "profile": "redirect", "status": 302,
        "source_url": "https://example.invalid/account", "location_values": ["/login"]}).encode()
    source.write_bytes(original)
    destination = tmp_path / "comparison.html"
    selected = (f"{nested.name}/../{source.name}", str(nested / ".." / source.name))

    for candidate in selected:
        arguments = ["response", "compare-posture", str(source), candidate, "--output-html",
                     str(destination), "--json"]
        assert Main(arguments) == 2, "A parent component must reach the guarded file refusal."
        captured = capsys.readouterr()
        assert not captured.err and json.loads(captured.out)["failure"]["code"] == (
            "invalid_configuration"
        ), "A guard refusal must keep the fixed configuration diagnostic."

    assert not destination.exists() and source.read_bytes() == original, (
        "Rejected path spellings cannot publish a report or change the original."
    )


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
