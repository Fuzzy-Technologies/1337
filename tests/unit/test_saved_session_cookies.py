# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify saved session-cookie applicability, attribute combinations and redacted reports."""

from __future__ import annotations

import json
import socket

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.web_posture_comparison import ComparePostureFacts
from fuzzy1337.web_saved_comparison_html import RenderSavedWebComparisonHtml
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


def test_SelectedCookieComparisonStaysOffline(tmp_path, capsys, monkeypatch):
    """Exercise current and legacy cookie comparisons through the saved-input CLI."""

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

    for position, cookies in enumerate(selection, 1):
        path = tmp_path / f"{marker}-{position}.json"
        document = {"schema_version": 1, "profile": "session", "cookie_facts": cookies,
                    "document_url": None, "html": None}
        raw = json.dumps(document, indent=2).encode("ascii")
        path.write_bytes(raw)
        paths.append(str(path))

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

    assert marker not in rendered, "The comparison must keep local source names private."
