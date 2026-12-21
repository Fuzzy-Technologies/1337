# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Passive WebSocket session metadata review through exact retained local owners."""

from __future__ import annotations

import hashlib
import json
import socket
from dataclasses import replace

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.websocket_inventory import (
    CompareRetainedWebSocketInventory,
    DescribeWebSocketSession,
    ViewRetainedWebSocketInventory,
)
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration
from tests.api_import_helpers import Files

STAMP = "2026-12-03T08:00:00+00:00"
PRIVATE_MARKER = "discarded-session-placeholder"


def Frame(sequence=1, direction="client-to-server", frameClass="text"):
    """Supply one permitted inert frame declaration for the selected source."""

    return {"sequence": sequence, "direction": direction, "frame_class": frameClass}


def Session(frames, *, captureState="complete"):
    """Compose the closed schema-one session metadata document."""

    return {
        "schema_version": 1, "session_key": PRIVATE_MARKER,
        "capture_state": captureState, "frames": frames,
    }


def Provenance(workspaceId="websocket-owned", scopeReference="scope:owned"):
    """Supply benign declared acquisition attribution without endpoint information."""

    return EvidenceProvenance(
        workspaceId, scopeReference, "inventory.websocket-session", "metadata-v1",
        "owned-export-v3", STAMP, STAMP,
    )


def Retain(root, raw, *, role="websocket-session-metadata"):
    """Create real workspace/scope owners and acknowledge one exact source."""

    workspaceStore = LocalWorkspaceStore(root)
    workspace = workspaceStore.Create(WorkspaceConfiguration("Session review"), "websocket-owned")
    scope = LocalScopeStore(root).Create(ScopeSnapshot("owned", workspace.workspace_id))
    record = LocalEvidenceStore(root / "evidence").Put(
        raw, role, "application/json", Provenance(workspace.workspace_id, scope.Reference()),
    )
    workspaceStore.Save(replace(
        workspace, scope_references=(scope.Reference(),),
        evidence_record_references=(record.evidence_id,),
        evidence_references=(record.reference,),
    ))

    return record


def AddCapture(root, session):
    """Acknowledge one more benign capture with the existing evidence owner."""

    workspaceStore = LocalWorkspaceStore(root)
    workspace = workspaceStore.Open()
    raw = json.dumps(session).encode()
    record = LocalEvidenceStore(root / "evidence").Put(
        raw, "websocket-session-metadata", "application/json", Provenance(workspace.workspace_id),
    )
    workspaceStore.Save(replace(
        workspace,
        evidence_record_references=(*workspace.evidence_record_references, record.evidence_id),
        evidence_references=(*workspace.evidence_references, record.reference),
    ))

    return record


def test_WebSocketComparisonKeepsDifferenceOrderAndOriginalMetadata(tmp_path, capsys):
    """Compare only recorded frame coordinates through the normal offline command."""

    root = tmp_path / "owned"
    baseline = Retain(root, json.dumps(Session([Frame(), Frame(2), Frame(3)])).encode())
    comparison = AddCapture(root, Session([
        Frame(2, "server-to-client", "binary"), Frame(3), Frame(5, frameClass="close"),
    ], captureState="incomplete"))
    first = ViewRetainedWebSocketInventory(root, baseline.evidence_id)
    second = ViewRetainedWebSocketInventory(root, comparison.evidence_id)
    saved = Files(root)
    arguments = ["api", "review-websocket", str(root), "--evidence", baseline.evidence_id,
                 "--compare-evidence", comparison.evidence_id]

    assert Main([*arguments, "--json"]) == 0, "A verified pair could not be compared"
    output = capsys.readouterr().out
    result = json.loads(output)["inventory"]
    assert result["kind"] == "websocket-session-comparison" and (
        result["workspace_revision"] == first["workspace_revision"] == second["workspace_revision"]
        and result["identity"] == first["identity"] == second["identity"]
    ), "The comparison must keep the shared verified session and workspace identity"
    fields = ("source", "capture_state", "frame_count", "sequence_gaps")
    assert result["baseline"] == {field: first[field] for field in fields} and (
        result["comparison"] == {field: second[field] for field in fields}
    ), "Each original must retain its independent source, gap bounds and declared state"
    assert result["baseline_only"] == first["frames"][:1] and (
        result["comparison_only"] == second["frames"][2:]
    ), "A single-sided sequence must keep its original frame and pointer"
    assert result["disagreements"] == [{
        "sequence": 2, "changed_fields": ["direction", "frame_class"],
        "baseline": first["frames"][1], "comparison": second["frames"][0],
    }], "Compare frame properties at the same coordinate, independent of source pointer"
    assert PRIVATE_MARKER not in output and Files(root) == saved, (
        "Comparison must preserve owner bytes and omit the original session key"
    )
    assert Main(arguments) == 0 and capsys.readouterr().out == (
        "api.review-websocket: succeeded\n"
        "baseline_only: 1\ncomparison_only: 1\nshared: 2\ndisagreements: 1\n"
        "baseline_capture_state: complete\ncomparison_capture_state: incomplete\n"
    ), "The human summary must report selected sequence differences"

    identical = CompareRetainedWebSocketInventory(root, baseline.evidence_id, baseline.evidence_id)
    assert identical["shared_count"] == 3 and not any(identical[key] for key in (
        "baseline_only", "comparison_only", "disagreements",
    )), "The same manifest must produce an empty comparison"


def test_WebSocketHumanComparisonDistinguishesCaptureDeclarations(tmp_path, capsys):
    """Distinguish source declarations even when every observed frame agrees."""

    root = tmp_path / "owned"
    frames = [Frame(1), Frame(2)]
    baseline = Retain(root, json.dumps(Session(frames), indent=2).encode())
    complete = AddCapture(root, Session(frames))
    incomplete = AddCapture(root, Session(frames, captureState="incomplete"))
    saved = Files(root)
    common = ("api.review-websocket: succeeded\n"
              "baseline_only: 0\ncomparison_only: 0\nshared: 2\ndisagreements: 0\n")

    for selected, candidate, states in (
        (baseline, complete, ("complete", "complete")),
        (baseline, incomplete, ("complete", "incomplete")),
        (incomplete, baseline, ("incomplete", "complete")),
    ):
        args = ["api", "review-websocket", str(root), "--evidence", selected.evidence_id,
                "--compare-evidence", candidate.evidence_id]
        assert Main(args) == 0, "Both selected original captures must be reviewable"
        assert capsys.readouterr().out == (
            common + f"baseline_capture_state: {states[0]}\n"
            f"comparison_capture_state: {states[1]}\n"
        ), "Equal frame counts must not conceal different capture declarations or reverse sides"
        assert Main([*args, "--json"]) == 0, "The same selections must retain their JSON view"
        result = json.loads(capsys.readouterr().out)["inventory"]
        assert (
            result["baseline"]["capture_state"], result["comparison"]["capture_state"],
        ) == states and result["disagreement_count"] == 0, (
            "Capture state must remain independent from frame disagreements"
        )

    assert Files(root) == saved, "Review must preserve all registered owner files"


def test_WebSocketComparisonRefusesDifferentSessionsAndMismatchedBytes(tmp_path, capsys):
    """Require both exact originals to belong to the same declared scoped session."""

    root = tmp_path / "owned"
    baseline = Retain(root, json.dumps(Session([Frame()])).encode())
    unrelated = AddCapture(root, Session([Frame()]) | {"session_key": "unrelated-session"})
    comparison = AddCapture(root, Session([Frame(), Frame(2)]))
    args = ["api", "review-websocket", str(root), "--evidence", baseline.evidence_id,
            "--compare-evidence"]

    assert Main([*args, unrelated.evidence_id, "--json"]) == 4, (
        "Comparing different local sessions must fail"
    )
    unrelatedResult = json.loads(capsys.readouterr().out)
    assert unrelatedResult["failure"] == "session" and unrelatedResult["inventory"] is None, (
        "An unrelated session must produce no comparison"
    )

    (root / "evidence" / comparison.reference.locator).write_bytes(
        b"?" * comparison.reference.size_bytes,
    )
    assert Main([*args, comparison.evidence_id, "--json"]) == 4, (
        "An altered second original must fail evidence integrity"
    )
    invalid = json.loads(capsys.readouterr().out)
    assert invalid["failure"] == "integrity" and invalid["inventory"] is None, (
        "An altered source must never produce a partial comparison"
    )


def test_RetainedWebSocketViewPreservesIncompletenessAndOriginalCoordinates(tmp_path, monkeypatch):
    """Keep ordered sparse declarations attributed to their real record without transport."""

    root = tmp_path / "original"
    frames = [
        Frame(3, frameClass="text"), Frame(5, frameClass="continuation"),
        Frame(8, "server-to-client", "binary"), Frame(12, frameClass="ping"),
        Frame(13, "server-to-client", "pong"), Frame(15, "server-to-client", "close"),
    ]
    raw = json.dumps(Session(frames, captureState="incomplete")).encode()
    record = Retain(root, raw)
    before = Files(root)

    def RefuseSockets(*args):
        """Tripwire DNS or sockets in the pure local review."""

        pytest.fail("A retained session review attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseSockets)
    monkeypatch.setattr(socket, "socket", RefuseSockets)
    value = ViewRetainedWebSocketInventory(root, record.evidence_id)
    assert value["kind"] == "websocket-session", "Returned the wrong declaration type"
    assert value["capture_state"] == "incomplete" and value["frame_count"] == 6, (
        "A sparse retained observation must stay explicitly incomplete"
    )
    assert value["frames"] == [
        item | {"source_pointer": f"/frames/{index}"} for index, item in enumerate(frames)
    ], "Declared order, direction, class and original coordinates must survive projection"
    assert value["sequence_gaps"] == [
        {
            "first_missing_sequence": start,
            "last_missing_sequence": end,
            "preceding_frame_pointer": f"/frames/{index}",
            "following_frame_pointer": f"/frames/{index + 1}",
        }
        for start, end, index in [(4, 4, 0), (6, 7, 1), (9, 11, 2), (14, 14, 4)]
    ], "Interior gap ranges must stay in observation order with their exact source coordinates"
    source = value["source"]
    assert source["evidence_id"] == record.evidence_id and (
        source["sha256"] == hashlib.sha256(raw).hexdigest()
    ), "The view must carry both the exact acquisition and its original byte digest"
    assert source["source_version"] == "metadata-v1" and source["tool_version"] == (
        "owned-export-v3"
    ), "The source version and acquisition tool version must remain distinct"
    assert PRIVATE_MARKER not in json.dumps(value) and Files(root) == before, (
        "Review must preserve all owners and omit the original local session key"
    )


def test_WebSocketIdentityStableForTheSameLocalSession():
    """Bind the opaque declaration identity to the local workspace, scope and session key."""

    incomplete = json.dumps(Session([], captureState="incomplete")).encode()
    complete = json.dumps(Session([Frame()])).encode()
    first = DescribeWebSocketSession(incomplete, Provenance())
    second = DescribeWebSocketSession(complete, Provenance())
    changedScope = DescribeWebSocketSession(complete, Provenance(scopeReference="scope:other"))
    changedWorkspace = DescribeWebSocketSession(complete, Provenance(workspaceId="other-owned"))

    assert first["identity"] == second["identity"], "Closure or progress changed session identity"
    assert len({first["identity"], changedScope["identity"], changedWorkspace["identity"]}) == 3, (
        "Unrelated local scopes or workspaces must not share session identity"
    )
    assert first["frames"] == [] and first["capture_state"] == "incomplete", (
        "An empty incomplete source must never imply complete collection"
    )
    assert first["sequence_gaps"] == second["sequence_gaps"] == [], (
        "Empty and singleton records establish no interior gaps"
    )


def test_WebSocketReviewAcceptsTheExactDeclaredLimits():
    """Keep the maximum permitted frame count and sequence valid at the boundary."""

    complete = json.dumps(Session([Frame(index) for index in range(1, 1_025)])).encode()
    view = DescribeWebSocketSession(complete, Provenance())
    assert view["frame_count"] == 1_024, "A session at the supported frame budget was rejected"
    incomplete = json.dumps(Session([Frame((1 << 31) - 1)], captureState="incomplete")).encode()
    last = DescribeWebSocketSession(incomplete, Provenance())
    assert last["frames"][0]["sequence"] == (1 << 31) - 1, (
        "The maximum declared sequence was lost from an incomplete record"
    )
    assert view["sequence_gaps"] == last["sequence_gaps"] == [], (
        "Contiguous or single-frame evidence must not imply unobserved gaps"
    )


def test_WebSocketProductRouteCompactsWideSequenceGap(tmp_path, capsys):
    """Expose one bounded omission range through the product JSON route."""

    root = tmp_path / "owned"
    last = (1 << 31) - 1
    raw = json.dumps(Session([Frame(5), Frame(last)], captureState="incomplete")).encode()
    original = Retain(root, raw)
    saved = Files(root)
    arguments = ["api", "review-websocket", str(root), "--evidence", original.evidence_id, "--json"]

    assert Main(arguments) == 0, "A sparse retained capture failed offline review"
    inventory = json.loads(capsys.readouterr().out)["inventory"]
    assert inventory["capture_state"] == "incomplete" and inventory["frame_count"] == 2, (
        "Reporting a gap must not fill it with observations or imply a complete session"
    )
    assert inventory["sequence_gaps"] == [{
        "first_missing_sequence": 6,
        "last_missing_sequence": last - 1,
        "preceding_frame_pointer": "/frames/0",
        "following_frame_pointer": "/frames/1",
    }], "A wide sequence gap must require only one bounded record between its source frames"
    assert inventory["source"]["evidence_id"] == original.evidence_id and Files(root) == saved, (
        "Reporting a gap must preserve the original evidence and its owner bytes"
    )


def test_WebSocketProductRouteReplaysAfterRelocationAndRefusesTampering(tmp_path, capsys):
    """Exercise public command dispatch, relocation and fresh owner integrity checks."""

    root = tmp_path / "original"
    record = Retain(root, json.dumps(Session([Frame(), Frame(2)])).encode())
    arguments = ["api", "review-websocket", str(root), "--evidence", record.evidence_id]
    saved = Files(root)
    assert Main([*arguments, "--json"]) == 0, "WebSocket review route failed"
    before = capsys.readouterr().out
    moved = root.rename(tmp_path / "moved")
    arguments[2] = str(moved)
    assert Main([*arguments, "--json"]) == 0, "Relocated WebSocket review failed"
    assert capsys.readouterr().out == before and Files(moved) == saved, (
        "The original selection and projection must replay byte-for-byte after relocation"
    )
    assert Main(arguments) == 0, "Human session review summary failed"
    assert capsys.readouterr().out == (
        "api.review-websocket: succeeded\nframes: 2\ncapture_state: complete\n"
    ), "Human presentation must identify the route and declared capture state"
    (moved / "evidence" / record.reference.locator).write_bytes(b"?" * record.reference.size_bytes)
    assert Main([*arguments, "--json"]) == 4, "Tampered same-size original was accepted"
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and outcome["inventory"] is None, (
        "Failed byte integrity must yield no inventory"
    )


@pytest.mark.parametrize("record", [
    b"\xff", b"[" * 1500, b'{"a":1,"a":2}', b'{"a":NaN}', b"[]",
    Session([]) | {"endpoint": "https://placeholder.invalid/path"},
    Session([]) | {"credential": PRIVATE_MARKER},
    Session([]) | {"session_key": "wss://placeholder.invalid/session"},
    Session([]) | {"schema_version": True}, Session([]) | {"schema_version": 2},
    Session([]) | {"capture_state": "unknown"}, Session([]) | {"frames": None},
    Session([Frame(index) for index in range(1, 1_026)]),
    Session([None]), Session([Frame() | {"payload": PRIVATE_MARKER}]),
    Session([Frame(True)]), Session([Frame(0)], captureState="incomplete"),
    Session([Frame(1 << 31)], captureState="incomplete"),
    Session([Frame(2), Frame(1)], captureState="incomplete"),
    Session([Frame(1), Frame(1)], captureState="incomplete"),
    Session([Frame(1), Frame(3)]), Session([Frame(direction=["client-to-server"])]),
    Session([Frame(direction="observer")]), Session([Frame(frameClass={"kind": "text"})]),
    Session([Frame(frameClass="extension")]),
])
def test_WebSocketReviewRefusesMalformedOrUnredactedSources(tmp_path, capsys, record):
    """Fail closed on unexpected fields, syntax, sequences, class and bounds."""

    root = tmp_path / PRIVATE_MARKER
    raw = record if isinstance(record, bytes) else json.dumps(record).encode()
    original = Retain(root, raw)
    saved = Files(root)
    arguments = ["api", "review-websocket", str(root), "--evidence", original.evidence_id]
    assert Main([*arguments, "--json"]) == 4, "Invalid source yielded a session inventory"
    output = capsys.readouterr().out
    value = json.loads(output)
    assert value["failure"] == "session" and value["inventory"] is None, (
        "Invalid source must yield a fixed refusal without partial results"
    )
    assert PRIVATE_MARKER not in output and Files(root) == saved, (
        "A refusal must neither echo original values nor change the owned bytes"
    )


@pytest.mark.parametrize("raw", [
    b'{"note":"synthetic-private-websocket"', b'{"note":"synthetic-private-websocket"}\xff',
], ids=["malformed-json", "invalid-utf8"])
def test_WebSocketReviewDiscardsDecoderException(tmp_path, raw):
    """Keep the original session out of decoder causes and contexts exposed by the SDK."""

    root = tmp_path / "owned"
    original = Retain(root, raw)

    with pytest.raises(ValueError) as refusal:
        ViewRetainedWebSocketInventory(root, original.evidence_id)

    assert refusal.value.args == (
        "WebSocket record is outside the saved session metadata profile",
    ), (
        "A malformed session must retain its fixed SDK error"
    )
    assert refusal.value.__cause__ is None and refusal.value.__context__ is None, (
        "The original decoder error must not be reachable through the raised exception"
    )


@pytest.mark.parametrize("role,raw", [
    ("grpc-descriptor-set", b'{"file":[{}]}'),
    ("websocket-session-metadata", b" " * (256 * 1024 + 1)),
])
def test_WebSocketReviewPreflightsRoleAndSizeBeforeOriginalRead(tmp_path, monkeypatch, role, raw):
    """Keep other profiles and oversized originals outside the blob reader."""

    root = tmp_path / "original"
    original = Retain(root, raw, role=role)

    def RefuseRaw(*args):
        """Tripwire raw blob access before closed-profile admission."""

        pytest.fail("Unsuitable session source reached the original byte reader")

    monkeypatch.setattr(LocalEvidenceStore, "Read", RefuseRaw)
    with pytest.raises(EvidenceIntegrityError):
        ViewRetainedWebSocketInventory(root, original.evidence_id)


def test_WebSocketReviewRefusesScopeChangeDuringOriginalRead(tmp_path, monkeypatch):
    """Detect a validated scope revision change independently of workspace membership."""

    root = tmp_path / "original"
    original = Retain(root, json.dumps(Session([Frame()])).encode())
    read = LocalEvidenceStore.Read

    def ChangeScope(store, reference):
        """Advance the existing scope owner during original-byte verification."""

        raw = read(store, reference)
        scopes = LocalScopeStore(root)
        scopes.Save(scopes.Open("owned"))

        return raw

    monkeypatch.setattr(LocalEvidenceStore, "Read", ChangeScope)
    with pytest.raises(EvidenceIntegrityError, match="registration changed"):
        ViewRetainedWebSocketInventory(root, original.evidence_id)


def test_WebSocketReviewRefusesDisappearingManifestDuringOriginalRead(
    tmp_path, capsys, monkeypatch,
):
    """Require the selected acquisition manifest to remain available through review."""

    root = tmp_path / "original"
    original = Retain(root, json.dumps(Session([Frame()])).encode())
    digest = original.evidence_id.removeprefix("sha256:")
    manifest = root / "evidence" / "records" / f"{digest}.json"
    originalRead = LocalEvidenceStore.Read

    def RemoveManifest(store, reference):
        """Remove the receipt after verifying the registered session bytes."""

        raw = originalRead(store, reference)
        manifest.unlink()

        return raw

    monkeypatch.setattr(LocalEvidenceStore, "Read", RemoveManifest)
    assert Main([
        "--json", "api", "review-websocket", str(root), "--evidence", original.evidence_id,
    ]) == 4, "A removed acquisition manifest must invalidate the review"
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["inventory"] is None and outcome["failure"] == "integrity", (
        "A missing receipt must produce a fixed refusal without a session inventory"
    )
