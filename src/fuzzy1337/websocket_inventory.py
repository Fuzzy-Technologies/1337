# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bounded read-only WebSocket metadata from one retained session evidence record."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import cast

from fuzzy1337.api_commands import ReviewRetainedApiEvidence, ReviewRetainedApiEvidenceSelections
from fuzzy1337.evidence import EvidenceProvenance, RejectManifestConstant, UniqueManifestObject
from fuzzy1337.model import CanonicalModelJson

__all__ = ["CompareRetainedWebSocketInventory", "ViewRetainedWebSocketInventory"]

_ROLE = "websocket-session-metadata"
_SOURCE_ID = "inventory.websocket-session"
_MAX_BYTES = 256 * 1024
_MAX_FRAMES = 1_024
_MAX_SEQUENCE = (1 << 31) - 1
_SESSION_KEY = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_SESSION_FIELDS = frozenset({"schema_version", "session_key", "capture_state", "frames"})
_FRAME_FIELDS = frozenset({"sequence", "direction", "frame_class"})
_FRAME_CLASSES = frozenset({"continuation", "text", "binary", "close", "ping", "pong"})
_DIRECTIONS = frozenset({"client-to-server", "server-to-client"})
_COMPARISON_FIELDS = ("direction", "frame_class")
_INVALID_METADATA = "WebSocket record is outside the saved session metadata profile"


def DescribeWebSocketSession(raw: bytes, source: EvidenceProvenance) -> dict[str, object]:
    """Project the bounded metadata and original sequence coordinates of one session.

    Args:
        raw: Verified complete UTF-8 bytes within the retained profile's size ceiling.
        source: Acquisition provenance used to namespace the opaque declared session identity.

    Returns:
        A stable session identity, declared completeness and ordered frame metadata.
    """

    try:
        decoded = json.loads(
            raw.decode("utf-8"), object_pairs_hook=UniqueManifestObject,
            parse_constant=RejectManifestConstant,
        )

    except (ValueError, RecursionError):
        # Decoder exceptions can retain the complete original bytes or JSON text.
        decoded = None

    if type(decoded) is not dict or decoded.keys() != _SESSION_FIELDS:
        raise ValueError(_INVALID_METADATA)

    version = decoded["schema_version"]
    sessionKey = decoded["session_key"]
    captureState = decoded["capture_state"]
    frames = decoded["frames"]

    if (
        type(version) is not int or version != 1
        or type(sessionKey) is not str or _SESSION_KEY.fullmatch(sessionKey) is None
        or captureState not in ("complete", "incomplete")
        or type(frames) is not list or len(frames) > _MAX_FRAMES
    ):
        raise ValueError(_INVALID_METADATA)

    previous = 0
    recorded: list[dict[str, object]] = []
    sequenceGaps: list[dict[str, object]] = []

    for index, frame in enumerate(frames):
        if type(frame) is not dict or frame.keys() != _FRAME_FIELDS:
            raise ValueError(_INVALID_METADATA)

        sequence = frame["sequence"]
        direction = frame["direction"]
        frameClass = frame["frame_class"]

        if (
            type(sequence) is not int or not previous < sequence <= _MAX_SEQUENCE
            or (captureState == "complete" and sequence != previous + 1)
            or type(direction) is not str or direction not in _DIRECTIONS
            or type(frameClass) is not str or frameClass not in _FRAME_CLASSES
        ):
            raise ValueError(_INVALID_METADATA)

        if index > 0 and sequence > previous + 1:
            sequenceGaps.append({
                "first_missing_sequence": previous + 1,
                "last_missing_sequence": sequence - 1,
                "preceding_frame_pointer": f"/frames/{index - 1}",
                "following_frame_pointer": f"/frames/{index}",
            })

        previous = sequence
        recorded.append({
            "sequence": sequence, "direction": direction, "frame_class": frameClass,
            "source_pointer": f"/frames/{index}",
        })

    identity = hashlib.sha256(
        CanonicalModelJson([source.workspace_id, source.scope_reference, sessionKey]),
    ).hexdigest()

    return {
        "kind": "websocket-session",
        "identity": f"websocket:session:{identity}",
        "capture_state": captureState,
        "frame_count": len(recorded),
        "frames": recorded,
        "sequence_gaps": sequenceGaps,
    }


def ViewRetainedWebSocketInventory(workspaceRoot: Path, evidenceId: str) -> dict[str, object]:
    """Verify one registered WebSocket session metadata acquisition and report its sequence.

    Args:
        workspaceRoot: Explicit existing workspace that retains the selected original.
        evidenceId: Exact acknowledged manifest identity in sha256:<lowercase digest> form.

    Returns:
        Schema-one session inventory with the original metadata bytes identified by digest.

    Raises:
        EvidenceError: The selected evidence is missing, unregistered, or inconsistent.
        ValueError: A workspace, scope, or saved session violates the supported profile.
        OSError: An existing owner or source cannot be read.
    """

    return ReviewRetainedApiEvidence(
        workspaceRoot, evidenceId, role=_ROLE, sourceId=_SOURCE_ID, maximum=_MAX_BYTES,
        describe=DescribeWebSocketSession,
    )


def _FramesBySequence(inventory: dict[str, object]) -> dict[int, dict[str, object]]:
    """Index only the observed coordinates in a verified capture."""

    return {cast(int, frame["sequence"]): frame
            for frame in cast(list[dict[str, object]], inventory["frames"])}


def _ComposeSessionComparison(inventories: tuple[dict[str, object], ...]) -> dict[str, object]:
    """Compare only shared declared coordinates of the same selected local session."""

    baseline, comparison = inventories

    if baseline["identity"] != comparison["identity"]:
        raise ValueError("WebSocket captures declare different local sessions")

    oldFrames = _FramesBySequence(baseline)
    newFrames = _FramesBySequence(comparison)
    baselineOnly = [oldFrames[sequence] for sequence in sorted(oldFrames.keys() - newFrames)]
    comparisonOnly = [newFrames[sequence] for sequence in sorted(newFrames.keys() - oldFrames)]
    shared = oldFrames.keys() & newFrames.keys()
    disagreements = []

    for sequence in sorted(shared):
        old, new = oldFrames[sequence], newFrames[sequence]
        fields = [field for field in _COMPARISON_FIELDS if old[field] != new[field]]

        if fields:
            disagreements.append({
                "sequence": sequence,
                "changed_fields": fields,
                "baseline": old,
                "comparison": new,
            })

    captureFields = ("source", "capture_state", "frame_count", "sequence_gaps")

    return {
        "schema_version": 1,
        "kind": "websocket-session-comparison",
        "identity": baseline["identity"],
        "workspace_id": baseline["workspace_id"],
        "workspace_revision": baseline["workspace_revision"],
        "baseline": {field: baseline[field] for field in captureFields},
        "comparison": {field: comparison[field] for field in captureFields},
        "baseline_only_count": len(baselineOnly),
        "comparison_only_count": len(comparisonOnly),
        "shared_count": len(shared),
        "disagreement_count": len(disagreements),
        "baseline_only": baselineOnly,
        "comparison_only": comparisonOnly,
        "disagreements": disagreements,
    }


def CompareRetainedWebSocketInventory(
    workspaceRoot: Path, baselineId: str, comparisonId: str,
) -> dict[str, object]:
    """Compare declared observations from two acknowledged captures of one local session.

    Args:
        workspaceRoot: Existing workspace that acknowledges both selected captures.
        baselineId: Exact manifest identity of the baseline capture.
        comparisonId: Exact manifest identity of the comparison capture.

    Returns:
        Ordered coordinate differences and independently attributed capture metadata.

    Raises:
        EvidenceError: A selection is missing, unregistered, or inconsistent.
        ValueError: A capture falls outside the profile or declares a different session.
        OSError: An existing owner or source cannot be read.
    """

    return ReviewRetainedApiEvidenceSelections(
        workspaceRoot, (baselineId, comparisonId), role=_ROLE, sourceId=_SOURCE_ID,
        maximum=_MAX_BYTES, describe=DescribeWebSocketSession, compose=_ComposeSessionComparison,
    )
