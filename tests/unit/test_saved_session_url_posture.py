# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify bounded session URL name observations through the saved response interface."""

from __future__ import annotations

import hashlib
import json
import socket

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.response_commands import ReviewResponseObservationBytes

_PRESENT = {"applicability": "applicable", "query_parameter_names": ["SESSION_ID"],
            "path_parameter_names": ["JSESSIONID"]}
_QUERY = "session-parameter-in-query"
_PATH = "session-parameter-in-path"


def Observation(rows):
    """Encode a selected session URL observation with the exact input fields."""

    return json.dumps({"schema_version": 1, "profile": "session-url", "url_facts": rows}).encode()


def test_SavedSessionUrlReviewPreservesApplicabilityAndPartialObservations(
    tmp_path, capsys, monkeypatch,
):
    """Report name presence only for relevant URLs and retain independent partial evidence."""

    def Refuse(*args, **kwargs):
        """Fail if the saved response interface attempts to connect or resolve a host."""

        pytest.fail("A saved session URL review attempted network access")

    monkeypatch.setattr(socket.socket, "__init__", Refuse)
    monkeypatch.setattr(socket, "getaddrinfo", Refuse)
    sample = "private-name-sentinel"
    decoy = {**_PRESENT, "query_parameter_names": ["sid", "session_ids", sample],
             "path_parameter_names": ["session_id", "jsessionid-backup"]}
    unknown = {**_PRESENT, "applicability": "unknown"}
    unrelated = {**_PRESENT, "applicability": "unrelated"}
    expired = {**_PRESENT, "applicability": "expired"}
    query = {**_PRESENT, "path_parameter_names": None}
    path = {**_PRESENT, "query_parameter_names": None}
    empty = {**_PRESENT, "query_parameter_names": [], "path_parameter_names": []}
    raw = Observation([_PRESENT, decoy, unknown, unrelated, expired, query, path, empty])
    source = tmp_path / "saved-session-url.json"
    source.write_bytes(raw)

    assert Main(["response", "review-posture", str(source)]) == 0, (
        "The existing offline CLI must accept the explicit session URL profile"
    )
    captured = capsys.readouterr()
    assert not captured.err and all(value not in captured.out for value in (
        sample, "SESSION_ID", "JSESSIONID", str(source), "parameter_names",
    )), "The CLI must retain neither provided parameter names nor selection paths"

    rows = [
        ("assessed", [_QUERY, _PATH]), ("assessed", []), ("unknown", []),
        ("unrelated", []), ("expired", []), ("unknown", [_QUERY]), ("unknown", [_PATH]),
        ("assessed", []),
    ]
    assert json.loads(captured.out) == {
        "schema_version": 1, "state": "completed", "review": "session-url",
        "source_kind": "operator-supplied", "input_sha256": hashlib.sha256(raw).hexdigest(),
        "result": {"urls": [{"position": position, "status": status, "observations": observations}
                            for position, (status, observations) in enumerate(rows, 1)]},
    }, "The posture envelope must identify the exact original bytes and each source position"
    assert source.read_bytes() == raw, "Offline review rewrote the original source"


@pytest.mark.parametrize("rows", [
    [], [_PRESENT] * 65, [None],
    [{**_PRESENT, "applicability": "active"}],
    [{**_PRESENT, "applicability": True}],
    [{**_PRESENT, "parameter_values": ["private-value-sentinel"]}],
    [{"applicability": "applicable", "path_parameter_names": []}],
    [{**_PRESENT, "query_parameter_names": "private-value-sentinel"}],
    [{**_PRESENT, "query_parameter_names": ["name"] * 33}],
    [{**_PRESENT, "path_parameter_names": [False]}],
    [{**_PRESENT, "path_parameter_names": ["x" * 65]}],
    [{**_PRESENT, "query_parameter_names": ["SESSION_ID", "display=private-value-sentinel"]}],
    [{**_PRESENT, "path_parameter_names": ["/account"]}],
    [{**_PRESENT, "path_parameter_names": ["sessi\u00f3n"]}],
])
def test_SavedSessionUrlReviewRejectsNonNameInputsWithFixedDiagnostics(rows):
    """Reject values, free-form URLs and omitted evidence fields at the saved input boundary."""

    with pytest.raises(ValueError, match="outside the redacted parameter-name profile") as error:
        ReviewResponseObservationBytes(Observation(rows))

    assert "private-value-sentinel" not in str(error.value), "Refusal exposed supplied data"


@pytest.mark.parametrize("name", [
    "sessionid", "SESSION_ID", "jsessionid", "PHPSESSID", "ASP.NET_SessionId",
])
def test_SavedSessionUrlReviewUsesTheDeclaredCaseInsensitiveQueryNames(name):
    """Recognize every declared query name without repeating it in the result."""

    result = ReviewResponseObservationBytes(Observation([
        {**_PRESENT, "query_parameter_names": [name], "path_parameter_names": []},
    ]))
    assert result["result"] == {
        "urls": [{"position": 1, "status": "assessed", "observations": [_QUERY]}],
    }, "The documented parameter-name profile drifted"


def test_SavedSessionUrlReviewAdmitsItsInclusiveBounds():
    """Accept the declared row and name bounds without truncating the last observation."""

    names = ["x" * 64] * 31 + ["JSESSIONID"]
    result = ReviewResponseObservationBytes(Observation([
        {**_PRESENT, "query_parameter_names": names, "path_parameter_names": []},
    ] * 64))
    rows = result["result"]["urls"]
    assert len(rows) == 64 and rows[-1] == {
        "position": 64, "status": "assessed", "observations": [_QUERY],
    }, "The last supported name and row must remain observable"


def test_SavedSessionUrlReviewRetainsSourceProvenanceInScanAndRefusesComparison(tmp_path, capsys):
    """Persist redacted URL findings through the saved scan while comparison stays unsupported."""

    source = tmp_path / "review-only.json"
    source.write_bytes(Observation([_PRESENT]))
    candidate = tmp_path / "candidate.json"
    candidate.write_bytes(Observation([{**_PRESENT, "applicability": "unrelated"}]))
    report = tmp_path / "comparison.html"
    workspace = tmp_path / "scan"
    assert Main(["response", "compare-posture", str(source), str(candidate), "--output-html",
                 str(report)]) == 2, "A review-only profile entered saved comparison"
    assert Main(["response", "scan-saved", str(workspace), str(source)]) == 0, (
        "The saved workspace did not accept the URL profile"
    )
    captured = capsys.readouterr()
    assert not report.exists() and workspace.is_dir() and not captured.err, (
        "Unsupported comparison must leave its report absent while the saved scan succeeds"
    )
