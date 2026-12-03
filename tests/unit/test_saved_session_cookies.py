# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify saved session-cookie applicability, attribute combinations and redacted reports."""

from __future__ import annotations

import hashlib
import json
import socket

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.response_commands import ReviewResponseObservationBytes
from fuzzy1337.web_posture_comparison import ComparePostureFacts
from fuzzy1337.web_saved_comparison_html import RenderSavedWebComparisonHtml
from fuzzy1337.web_saved_scan import BuildSavedWebScan
from fuzzy1337.web_session_posture import AssessSessionCookiePosture

_COMBINATION = "same-site-none-without-secure"
_COOKIE = {"secure": False, "http_only": True, "same_site": "none", "applicability": "applicable"}


@pytest.mark.parametrize("changes,status,observations", [
    ({}, "assessed", ["missing-secure", _COMBINATION]),
    ({"secure": True}, "assessed", []),
    ({"secure": None}, "unknown", []),
    ({"same_site": "lax"}, "assessed", ["missing-secure"]),
    ({"same_site": "unknown"}, "unknown", ["missing-secure"]),
    ({"http_only": None}, "unknown", ["missing-secure", _COMBINATION]),
    ({"applicability": "expired"}, "expired", []),
    ({"applicability": "unrelated"}, "unrelated", []),
    ({"applicability": "unknown"}, "unknown", []),
])
def test_CookieCombinationRequiresExplicitFactsAndRelevantSession(changes, status, observations):
    """Count only facts independently established for an applicable session cookie."""

    result = AssessSessionCookiePosture([{**_COOKIE, **changes}])
    assert result["cookies"] == [{"position": 1, "status": status, "observations": observations}], (
        "A saved cookie must retain its supplied applicability, uncertainty and exact observations"
    )


@pytest.mark.parametrize("kind,status,codes", [
    ("cookies", "unrelated", ["missing-secure"]),
    ("forms", "unrelated", []),
    ("cookies", "assessed", [_COMBINATION]),
    ("cookies", "unknown", ["missing-secure", _COMBINATION, "invalid-same-site"]),
    ("cookies", "assessed", ["missing-secure", _COMBINATION, "missing-explicit-same-site"]),
])
def test_ComparisonRefusesInconsistentSavedCookieFacts(kind, status, codes):
    """An excluded row or contradictory derived facts cannot supply a comparison count."""

    row = {"position": 1, "status": status, "observations": codes}
    review = {"cookie_posture": {"cookies": []}, "form_posture": None}

    if kind == "forms":
        review["form_posture"] = {"status": "assessed", "forms": [row]}

    else:
        review["cookie_posture"] = {"cookies": [row]}

    with pytest.raises(ValueError, match="response posture comparison received unsupported facts"):
        ComparePostureFacts("session", review, review)


@pytest.mark.parametrize("kind,document_status,rows", [
    ("cookies", "assessed", [(1, "assessed", ["missing-secure"]), (1, "assessed", [])]),
    ("forms", "assessed", [(2, "assessed", ["http-document"]), (2, "assessed", [])]),
    ("cookies", "assessed", [(1, "assessed", ["missing-explicit-same-site", "invalid-same-site"])]),
    ("cookies", "assessed", [(1, "unknown", [
        "missing-secure", "missing-http-only", "missing-explicit-same-site",
    ])]),
    ("cookies", "assessed", [(1, "unknown", [
        "missing-secure", "missing-http-only", _COMBINATION,
    ])]),
    ("forms", "unknown", [(1, "unknown", ["http-document", "http-submit"])]),
    ("forms", "unknown", [(1, "unknown", ["password-in-get"])]),
    ("forms", "unknown", [(1, "unknown", ["cross-origin-submit"])]),
    ("forms", "assessed", [(1, "unknown", ["http-document"])]),
    ("forms", "unknown", [(1, "assessed", ["http-document", "http-submit"]), (3, "unknown", [])]),
    ("forms", "assessed", [(1, "assessed", ["http-document"])]),
    ("forms", "assessed", [(1, "assessed", ["http-submit"])]),
])
def test_SavedSessionReducersRefuseImpossibleSourceFacts(kind, document_status, rows):
    """Keep inconsistent source positions or posture claims out of both derived results."""

    facts = [{"position": position, "status": status, "observations": observations}
             for position, status, observations in rows]
    result = {"cookie_posture": {"cookies": []}, "form_posture": None}

    if kind == "cookies":
        result["cookie_posture"] = {"cookies": facts}

    else:
        result["form_posture"] = {"status": document_status, "forms": facts}

    with pytest.raises(ValueError, match="response posture comparison received unsupported facts"):
        ComparePostureFacts("session", result, result)

    review = {"schema_version": 1, "state": "completed", "review": "session",
              "source_kind": "operator-supplied", "input_sha256": "a" * 64, "result": result}

    with pytest.raises(ValueError, match="saved web scan requires valid reviews"):
        BuildSavedWebScan((review,))


def test_SavedSessionReducersPreserveIndependentPartialFormObservations():
    """Accept sparse form positions and the supported facts from partially known markup."""

    source = {
        "schema_version": 1, "profile": "session", "cookie_facts": [],
        "document_url": "http://example.invalid/account",
        "html": (
            '<form><input name="search"></form>'
            '<form method="post"><input name="sample" type="password"></form>'
            '<form method="dialog"><input name="sample" type="password"></form>'
        ),
    }
    review = ReviewResponseObservationBytes(json.dumps(source).encode())
    result = review["result"]
    forms = result["form_posture"]["forms"]
    assert [row["position"] for row in forms] == [2, 3], (
        "A decoy may leave a gap in the supported source positions"
    )

    comparison = ComparePostureFacts("session", result, result)
    assert comparison["checks"]["forms"]["outcome"] == "unassessed", (
        "One unknown form keeps the document comparison unassessed"
    )

    scan = BuildSavedWebScan((review,))
    assert scan["inputs"][0]["status"] == "unknown" and scan["inputs"][0]["observations"] == {
        "http-document": 2, "http-submit": 1,
    }, "The original document scheme and the one known submission must stay observable"


def test_SelectedCookieReviewComparisonAndScanStayOffline(tmp_path, capsys, monkeypatch):
    """Exercise original-byte review, comparison and persisted Findings through the shared CLI."""

    def RejectConnection(*args, **kwargs):
        """Reject any attempt to contact or resolve a target in a saved-only review."""

        raise AssertionError("A saved cookie workflow attempted network access")

    monkeypatch.setattr(socket.socket, "__init__", RejectConnection)
    monkeypatch.setattr(socket, "getaddrinfo", RejectConnection)
    marker = "private-source-sentinel"
    selection = (
        [_COOKIE, {**_COOKIE, "applicability": "unrelated"}],
        [{**_COOKIE, "secure": True}, {**_COOKIE, "applicability": "expired"}],
        [{**_COOKIE, "http_only": None}, {**_COOKIE, "applicability": "unknown"}],
    )
    paths = []
    digests = []

    for position, cookies in enumerate(selection, 1):
        path = tmp_path / f"{marker}-{position}.json"
        document = {"schema_version": 1, "profile": "session", "cookie_facts": cookies,
                    "document_url": None, "html": None}
        raw = json.dumps(document, indent=2).encode("ascii")
        path.write_bytes(raw)
        paths.append(str(path))
        digests.append(hashlib.sha256(raw).hexdigest())

    assert Main(["response", "review-posture", paths[0]]) == 0, "Saved cookie review failed"
    review = json.loads(capsys.readouterr().out)
    assert review["input_sha256"] == digests[0] and review["result"]["cookie_posture"] == {
        "cookies": [
            {"position": 1, "status": "assessed", "observations": ["missing-secure", _COMBINATION]},
            {"position": 2, "status": "unrelated", "observations": []},
        ],
    }, "Saved review must bind both ordered cookie rows to the exact selected input"

    report = tmp_path / "compare.html"
    assert Main(["response", "compare-posture", *paths[:2], "--output-html", str(report)]) == 0, (
        "The session comparison must export both old and new counts"
    )
    comparison = json.loads(capsys.readouterr().out)
    check = comparison["result"]["checks"]["cookies"]
    assert check["outcome"] == "changed" and check["baseline"]["status_counts"]["unrelated"] == 1, (
        "A known non-session record must retain its own comparison count"
    )
    assert check["candidate"]["status_counts"]["expired"] == 1, (
        "The expired record must retain its own comparison count"
    )
    assert (check["baseline"]["observation_counts"][_COMBINATION],
            check["candidate"]["observation_counts"][_COMBINATION]) == (1, 0), (
        "The combination count must show the change in the selected attributes"
    )
    rendered = report.read_text(encoding="utf-8")

    for label in ("Unrelated cookies", "SameSite=None without Secure"):
        assert f'{label}</th><td>1</td><td>0</td>' in rendered, (
            "Each new measure must display its own before and after counts"
        )

    # Earlier saved comparison envelopes have no counts for these two measures.
    for side in ("baseline", "candidate"):
        del check[side]["status_counts"]["unrelated"]
        del check[side]["observation_counts"][_COMBINATION]

    legacy = RenderSavedWebComparisonHtml(comparison).decode("utf-8")

    for label in ("Unrelated cookies", "SameSite=None without Secure"):
        assert f'{label}</th><td>Not recorded</td><td>Not recorded</td>' in legacy, (
            "A legacy schema-one comparison must not manufacture historical zero counts"
        )

    root = tmp_path / "scan"
    assert Main(["response", "scan-saved", str(root), *paths]) == 0, "Saved session scan failed"
    scan = json.loads(capsys.readouterr().out)
    rows = json.loads((root / "scan-summary.json").read_bytes())["inputs"]
    assert [row["input_sha256"] for row in rows] == digests and [
        (row["status"], row["observations"]) for row in rows
    ] == [
        ("assessed", {"missing-secure": 1, _COMBINATION: 1}), ("assessed", {}),
        ("unknown", {"missing-secure": 1, _COMBINATION: 1}),
    ], "Only applicable cookies can contribute known policy facts, even on partial inputs"
    model = LocalModelStore(root / "workspace").Open()
    assert scan["evidence_verified"] and len(model.Objects(ObjectKind.FINDING)) == 4, (
        "Known independent cookie observations must survive a workspace reopen"
    )
    overview = (root / scan["overview"]).read_text(encoding="utf-8")
    assert "SameSite=None without Secure" in overview, (
        "The human overview must describe the source of the new cookie Finding"
    )
    assert marker not in rendered and all(
        marker.encode() not in item.read_bytes() for item in root.rglob("*") if item.is_file()
    ), "Rendered and persisted evidence must exclude operator paths"
