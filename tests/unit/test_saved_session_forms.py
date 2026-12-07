# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise source-bound session form and URL posture through the offline product route."""

from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.model import LocalModelStore, ModelProvenance
from fuzzy1337.requests import Endpoint, ProjectRequests, RequestTemplate, SessionReference
from fuzzy1337.response_commands import ReviewResponseObservationBytes
from fuzzy1337.web_saved_overview import BuildSavedWebOverview
from fuzzy1337.web_saved_overview_html import RenderSavedWebOverview
from fuzzy1337.web_saved_scan import BuildSavedWebScan, ValidateSavedWebScan
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

_TOKEN = "no-recognized-hidden-token-field"


def Source(html, contexts, url="https://account.example.test/profile"):
    """Build the selected response input with explicit per-form context in source order."""

    return json.dumps({"schema_version": 1, "profile": "session-form", "document_url": url,
                       "html": html, "form_contexts": contexts}).encode()


def Form(controls="", attributes='method="post" action="/update"'):
    """Build an independent static POST form with the exact selected controls."""

    return f"<form {attributes}>{controls}</form>"


@pytest.mark.parametrize("raw", [
    b'{"profile":"session","private-synthetic-marker":1,"private-synthetic-marker":2}',
    b'{"profile":"session-form","html":"private-synthetic-marker"',
    b'{"profile":"session-url","private-synthetic-marker":1}\xff',
], ids=["duplicate-name", "unfinished-json", "invalid-utf8"])
def test_RejectedSessionObservationDoesNotExposeDecoderInputs(raw):
    """Keep source fields, JSON text and original bytes out of public error diagnostics."""

    with pytest.raises(ValueError) as refusal:
        ReviewResponseObservationBytes(raw)

    assert refusal.value.args == ("response posture requires a bounded UTF-8 JSON object",), (
        "Malformed input must produce a fixed diagnostic"
    )
    assert type(refusal.value) is ValueError, "Invalid session input must raise a plain ValueError"
    assert refusal.value.__cause__ is None and refusal.value.__context__ is None, (
        "A chained parser error retains the selected observation"
    )


def test_SavedSessionFormFindingsRemainPrivateAndPortable(tmp_path, capsys, monkeypatch):
    """Match the independent cases then persist and reopen redacted findings without contact."""

    def NoContact(*args, **kwargs):
        """Refuse any attempt to acquire a response during review, persistence or export."""

        pytest.fail("The saved response workflow attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", NoContact)
    monkeypatch.setattr(socket, "socket", NoContact)
    sentinel = "synthetic-private-marker"
    positive = Form(f'<input type="hidden" name="unrelated" value="{sentinel}">')
    fixed = Form(f'<input type="hidden" name="csrf_token" value="{sentinel}">')
    disabled = Form('<input type="hidden" name="csrf_token" disabled>')
    source = tmp_path / "session-form.json"
    html = positive + fixed + positive + fixed + positive + disabled
    contexts = ["applicable", "applicable", "unrelated", "expired", "unknown", "applicable"]
    raw = Source(html, contexts)
    source.write_bytes(raw)

    assert Main(["response", "review-posture", str(source)]) == 0, "Passive form review failed"
    review = json.loads(capsys.readouterr().out)
    expected = [("assessed", [_TOKEN]), ("assessed", []), ("unrelated", []),
                ("expired", []), ("unknown", []), ("assessed", [_TOKEN])]
    assert review["result"] == {"status": "unknown", "forms": [
        {"position": index, "status": status, "observations": codes}
        for index, (status, codes) in enumerate(expected, 1)
    ]}, "Form relevance, token presence, or ambiguous identity was misclassified"
    assert review["input_sha256"] == hashlib.sha256(raw).hexdigest(), "Source identity changed"

    url = tmp_path / "session-url.json"
    url.write_text(json.dumps({"schema_version": 1, "profile": "session-url", "url_facts": [
        {"applicability": "applicable", "path_parameter_names": ["jsessionid"],
         "query_parameter_names": None}]}))
    root = tmp_path / "result"
    assert Main(["response", "scan-saved", str(root), str(source), str(url)]) == 0, (
        "Mixed saved posture did not reach persistence"
    )
    scan = json.loads(capsys.readouterr().out)
    assert scan["finding_count"] == 2, "Observed posture codes did not reach Findings"
    summary = json.loads((root / "scan-summary.json").read_bytes())
    assert summary["inputs"][0]["observations"] == {_TOKEN: 2}, (
        "Only the two applicable absent-token forms count"
    )
    assert summary["inputs"][1]["observations"] == {"session-parameter-in-path": 1}, (
        "A known path name was lost with the unknown query"
    )
    assert all(row["status"] == "unknown" for row in summary["inputs"]), (
        "Partial posture became a complete input"
    )
    moved = root.rename(tmp_path / "relocated")
    source.unlink()
    url.unlink()
    assert Main(["workspace", "open", str(moved / "workspace"), "--json"]) == 0, (
        "The relocated workspace did not reopen after source removal"
    )
    assert json.loads(capsys.readouterr().out)["verified_evidence_records"] == 1, (
        "The exact redacted batch was not independently verified"
    )

    for path in moved.rglob("*"):
        if path.is_file():
            assert not any(word in path.read_bytes() for word in (
                sentinel.encode(), b"account.example.test", b'csrf_token', b'jsessionid',
            )), "The retained workspace or report included original source fields"


@pytest.mark.parametrize("name", ["_csrf", "csrf_token", "csrfmiddlewaretoken",
                                  "__RequestVerificationToken", "csrf&#95;token"])
def test_SavedSessionFormRecognizesOnlyNamedEnabledHiddenControls(name):
    """Count field presence independent of its value, alongside unrelated inputs."""

    html = Form(f'<input type="HIDDEN" name="{name}">')
    result = ReviewResponseObservationBytes(Source(html, ["applicable"]))
    assert result["result"]["forms"][0]["observations"] == [], (
        "The supported named field was missed"
    )


@pytest.mark.parametrize(("html", "status", "codes"), [
    (Form('<input type="hidden" name="csrf_token2">'), "assessed", [_TOKEN]),
    (Form('<input type="text" name="csrf_token">'), "assessed", [_TOKEN]),
    (Form('<!-- <input type="hidden" name="csrf_token"> -->'), "assessed", [_TOKEN]),
    (Form('<input type="hidden" name="CSRF_TOKEN">'), "assessed", [_TOKEN]),
    (Form('<input type="hidden" name="&NoSuchName;">'), "unknown", []),
    (Form('<button formmethod="get">Submit</button>'), "unknown", []),
    (Form(attributes='method="post" action="http://account.example.test/"'), "unknown", []),
    (Form(attributes='method="post" action="https://different.example.test/"'), "unknown", []),
    (Form(attributes='method="get"'), "unknown", []),
])
def test_SavedSessionFormKeepsDeclaredProfileAndUncertainSubmitPaths(html, status, codes):
    """Distinguish supported absence from unknown control identity or submission behavior."""

    review = ReviewResponseObservationBytes(Source(html, ["applicable"]))
    assert review["result"] == {"status": status, "forms": [
        {"position": 1, "status": status, "observations": codes},
    ]}, "Unsupported context or unrelated markup produced an incorrect posture observation"


@pytest.mark.parametrize("html", [
    "<form>", "<script>document.write('disabled')</script>" + Form(),
    Form('<input type="hidden" name="csrf_token" form="other">'),
    "<fieldset disabled>" + Form() + "</fieldset>", "<form>" + Form() + "</form>",
])
def test_SavedSessionFormUnknownDocumentsProduceNoAbsenceClaim(html):
    """Unknown ownership and dynamic or incomplete documents cannot establish absence."""

    review = ReviewResponseObservationBytes(Source(html, ["applicable"]))
    assert review["result"] == {"status": "unknown", "forms": []}, (
        "Ambiguous document produced token-field evidence"
    )


@pytest.mark.parametrize(("html", "contexts"), [
    (Form(), ["guess"]), (Form(), [True]), (Form(), []), ("", ["applicable"]),
    (Form(), "applicable"), (Form() * 65, ["applicable"] * 65),
])
def test_SavedSessionFormRefusesUnmatchedOrOversizedContext(html, contexts):
    """Validate bounded per-form attribution before publishing a review or workspace."""

    with pytest.raises(ValueError, match="session form context"):
        ReviewResponseObservationBytes(Source(html, contexts))


def test_SavedSessionFormAcceptsInclusiveLimitAndEmptyDocument():
    """Report a complete operator-supplied empty document and every row at the finite limit."""

    for count in (0, 64):
        result = ReviewResponseObservationBytes(Source(Form() * count, ["applicable"] * count))
        assert result["result"]["status"] == ("assessed" if count else "not-applicable"), (
            "Empty forms must be inapplicable while supported rows are assessed"
        )
        assert len(result["result"]["forms"]) == count, "The review truncated supported forms"


@pytest.mark.parametrize(("profile", "section", "rows", "status"), [
    ("session-form", "forms", [("expired", [_TOKEN])], "assessed"),
    ("session-form", "forms", [("unknown", [_TOKEN])], "unknown"),
    ("session-form", "forms", [("unknown", [])], "assessed"),
    ("session-form", "forms", [("applicable", [])], "assessed"),
    ("session-form", "forms", [("assessed", ["unexpected"])], "assessed"),
    ("session-form", "forms", [("assessed", [_TOKEN, _TOKEN])], "assessed"),
    ("session-url", "urls", [("unrelated", ["session-parameter-in-query"])], None),
    ("session-url", "urls", [("unknown", ["session-parameter-in-query",
                                          "session-parameter-in-path"])], None),
    ("session-url", "urls", [], None),
])
def test_SavedSessionReducerRefusesImpossibleRows(profile, section, rows, status):
    """Reject forged states and arbitrary data at the public SDK persistence boundary."""

    result = {section: [
        {"position": index, "status": state, "observations": codes}
        for index, (state, codes) in enumerate(rows, 1)
    ]}

    if status is not None:
        result["status"] = status

    review = {"schema_version": 1, "state": "completed", "review": profile,
              "source_kind": "operator-supplied", "input_sha256": "a" * 64, "result": result}

    with pytest.raises(ValueError, match="saved web scan requires valid reviews"):
        BuildSavedWebScan((review,))


def test_SavedSessionValidatorRejectsOutOfProfileStoredObservations():
    """Reject directly supplied saved artifacts whose count exceeds the profile limit."""

    review = ReviewResponseObservationBytes(Source(Form(), ["applicable"]))
    scan = BuildSavedWebScan((review,))
    scan["inputs"][0]["observations"][_TOKEN] = 65
    scan["counts"]["observations"] = 65

    with pytest.raises(ValueError, match="saved web scan requires a complete redacted result"):
        ValidateSavedWebScan(scan)


def test_InapplicableInputsRemainDistinctFromUnknownAndFixedAfterReopen(tmp_path, capsys):
    """Preserve the applicability of each independently selected source in every saved output."""

    empty = Form()
    fixed = Form('<input type="hidden" name="_csrf">')
    irrelevant = {"schema_version": 1, "profile": "session-url", "url_facts": [{
        "applicability": "unrelated", "query_parameter_names": ["session_id"],
        "path_parameter_names": [],
    }]}
    raw = [Source(empty, ["expired"]), json.dumps(irrelevant).encode(),
           Source(empty, ["unknown"]), Source(fixed, ["applicable"])]
    sources = []

    for index, content in enumerate(raw):
        source = tmp_path / f"case-{index}.json"
        source.write_bytes(content)
        sources.append(str(source))

    report = tmp_path / "report"
    assert Main(["response", "scan-saved", str(report), *sources]) == 0, "Scan failed"
    receipt = json.loads(capsys.readouterr().out)
    expected = {"assessed": 1, "unknown": 1, "not-applicable": 2, "observations": 0}
    assert receipt["counts"] == expected, "The CLI counted expired or unrelated inputs as checked"

    for source in sources:
        Path(source).unlink()

    moved = report.rename(tmp_path / "moved")
    workspace = moved / "workspace"
    assert Main(["workspace", "open", str(workspace), "--json"]) == 0, "Workspace reopen failed"
    assert json.loads(capsys.readouterr().out)["verified_evidence_records"] == 1, (
        "Historical posture coverage failed integrity verification"
    )
    store = LocalEvidenceStore(workspace / "evidence")
    snapshot = json.loads(store.Read(store.Get(receipt["evidence_record_id"]).reference))
    assert snapshot["counts"] == expected and [row["status"] for row in snapshot["inputs"]] == [
        "not-applicable", "not-applicable", "unknown", "assessed",
    ], "Retained evidence confused inapplicability, incomplete checks and fixed controls"
    view = BuildSavedWebOverview(snapshot, receipt)
    assert [row["outcome"] for row in view["rows"]] == [
        "not-applicable", "not-applicable", "unknown", "no-observation",
    ], "Renderer mapped an inapplicable or unknown case onto an assessed negative"
    html = RenderSavedWebOverview(view)
    assert html == (moved / "reports" / "overview.html").read_bytes(), (
        "Reopened evidence changed the rendered outcome"
    )
    assert b"<dt>Not applicable</dt><dd>2</dd>" in html and (
        b"Not applicable <strong>2</strong>" in html
    ), "Human overview omitted the separate inapplicable metric or outcome count"


@pytest.mark.parametrize("profile", ["session", "session-form", "session-url", "cache"])
def test_InvalidInapplicableSummaryCannotRetainObservations(profile):
    """Prevent inconsistent combinations at the durable evidence boundary."""

    scan = BuildSavedWebScan((ReviewResponseObservationBytes(Source(Form(), ["expired"])),))
    scan["inputs"][0].update(profile=profile, observations={"no-recognized-hidden-token-field": 1})
    scan["counts"]["observations"] = 1

    with pytest.raises(ValueError, match="complete redacted result"):
        ValidateSavedWebScan(scan)


def test_PostureReviewResolvesOnlyRecordedSessionForTheSelectedGet(tmp_path, capsys, monkeypatch):
    """Read the recorded model declaration by exact template and document without authenticating."""

    root = tmp_path / "source-workspace"
    LocalWorkspaceStore(root).Create(WorkspaceConfiguration("Sample"), "review-workspace")
    model = LocalModelStore(root)
    state = model.Create()
    endpoint = Endpoint(state.workspace_id, "https://account.example.test", "/profile")
    sourceSession = SessionReference(state.workspace_id, "operator-session-marker")
    recorded = RequestTemplate(endpoint, session_reference=sourceSession)
    anonymous = RequestTemplate(endpoint)
    foreign = RequestTemplate(Endpoint(state.workspace_id, endpoint.origin, "/other"),
                              session_reference=sourceSession)
    provenance = (ModelProvenance("import", "test-run", "2026-01-01T10:00:00Z",
                                  "scope:source", "target:owned", "1"),)
    state, _ = state.Apply(objects=(ProjectRequests((recorded, anonymous), provenance=provenance),
                                    ProjectRequests((foreign,), provenance=provenance)))
    saved = model.Save(state, expected_revision=0)
    root = root.rename(tmp_path / "moved-model")
    modelPath = root / "state/model/model.json"
    originalModel = modelPath.read_bytes()
    source = tmp_path / "selection.json"
    raw = Source(Form(), ["unknown"])
    source.write_bytes(raw)

    def Refuse(*args):
        """Refuse remote lookup and live authentication during model selection."""

        pytest.fail("Historical declaration lookup attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", Refuse)
    monkeypatch.setattr(socket, "socket", Refuse)
    args = ["response", "review-posture", str(source), "--session-workspace", str(root),
            "--request-template"]
    assert Main([*args, recorded.Reference()]) == 0, "A stored session declaration was lost"
    result = json.loads(capsys.readouterr().out)
    assert result["input_sha256"] == hashlib.sha256(raw).hexdigest(), "Input digest changed"
    assert result["result"]["status"] == "unknown", "A template authenticated the supplied session"
    assert result["session_declaration"] == {
        "source": "stored-request-template", "model_revision": saved.revision,
        "endpoint_reference": endpoint.Identity().Reference(),
        "request_reference": recorded.Reference(),
        "session_reference": sourceSession.Reference(), "authentication": "unverified",
    }, "Output must identify the exact stored declaration without runtime claims"
    assert all(value not in json.dumps(result) for value in [
        sourceSession.session_id, state.workspace_id, endpoint.origin, str(root),
    ]), "Private source labels or paths reached the review"

    otherSession = SessionReference("different-workspace", sourceSession.session_id)
    other = RequestTemplate(Endpoint(otherSession.workspace_id, endpoint.origin, "/profile"),
                            session_reference=otherSession)

    for ref in (foreign.Reference(), other.Reference(), anonymous.Reference(),
                "request:" + "0" * 64, sourceSession.Reference(), "private-reference-marker"):
        assert Main([*args, ref]) == 2, "Unrelated or invented session evidence was accepted"
        refused = capsys.readouterr()
        leaked = any(key in refused.out for key in ("session_declaration", "private-reference"))
        assert not leaked, (
            "Refusal disclosed source fields or authenticated unverified evidence"
        )

    for url in ("https://account.example.test/other", "https://other.example.test/profile",
                "https://account.example.test/profile?x=private", "https://account.example.test/{id}"):
        source.write_bytes(Source(Form(), ["applicable"], url))
        assert Main([*args, recorded.Reference()]) == 2, (
            "A different source was bound to this review"
        )
        capsys.readouterr()

    assert modelPath.read_bytes() == originalModel, "Review changed the owning model"


@pytest.mark.parametrize("profile", ["cookie-only", "session-url", "wrong-flags"])
def test_SessionLinkRequiresBothSelectionsAndConcreteDocument(tmp_path, capsys, profile):
    """Fail closed without a source URL or both selecting arguments."""

    source = tmp_path / "selected.json"
    document = {"schema_version": 1, "profile": "session", "document_url": None, "html": None,
                "cookie_facts": []}

    if profile == "session-url":
        document = {"schema_version": 1, "profile": "session-url", "url_facts": [{
            "applicability": "unknown", "query_parameter_names": [], "path_parameter_names": [],
        }]}

    source.write_text(json.dumps(document))
    args = ["response", "review-posture", str(source), "--session-workspace", str(tmp_path)]

    if profile != "wrong-flags":
        args += ["--request-template", "request:" + "a" * 64]

    assert Main(args) == 2, "An incomplete or unbound selection was accepted"
    assert "session_declaration" not in capsys.readouterr().out, "A declaration was fabricated"
