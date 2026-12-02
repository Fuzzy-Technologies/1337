# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Retain redacted operator-supplied web posture in the existing local stores."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict, cast

from fuzzy1337.evidence import EvidenceProvenance, EvidenceRecord, LocalEvidenceStore
from fuzzy1337.findings import Finding, FindingSeverity
from fuzzy1337.model import (
    LocalModelStore,
    ModelDelta,
    ModelProvenance,
    ModelState,
    ObjectIdentity,
    ObjectKind,
    Observation,
    SecurityObject,
)
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.web_saved_scan import ValidateSavedWebScan
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration, WorkspaceLens

__all__ = ["PersistSavedWebScan"]

SAVED_WEB_WORKSPACE_ID = "saved-web-scan"
SAVED_WEB_SCOPE_ID = "saved-web-inputs"
SAVED_WEB_SOURCE_ID = "saved-web-scan"
SAVED_WEB_SOURCE_VERSION = "1"
SAVED_WEB_RESULT_ROLE = "saved-web-result"
SAVED_WEB_OBSERVATION_KIND = "saved-web-source"


class SavedWebInput(TypedDict):
    """Describe one already validated, redacted input row from the batch reducer."""

    position: int
    profile: str
    input_sha256: str
    status: str
    observations: dict[str, int]


def SavedWebScanEvidence(scan: dict[str, object]) -> bytes:
    """Encode the validated, redacted batch result as exact retained evidence bytes.

    Args:
        scan: Validated, redacted batch result with no original response material.

    Returns:
        Canonical ASCII JSON bytes without a trailing newline.
    """

    return json.dumps(
        ValidateSavedWebScan(scan), sort_keys=True, ensure_ascii=True, allow_nan=False,
        separators=(",", ":"),
    ).encode("ascii")


def ProjectSavedWebScan(
    scan: dict[str, object], record: EvidenceRecord,
) -> tuple[ModelState, ModelDelta]:
    """Derive the canonical archive model from the validated batch and its retained record.

    Args:
        scan: Validated, redacted saved-posture batch with fixed observation codes and counts.
        record: Verified evidence record for the exact canonical batch bytes.

    Returns:
        The proposed model and its single in-memory transition from an empty model.
    """

    snapshot = ValidateSavedWebScan(scan)
    original = record.provenance
    objects: list[SecurityObject] = []
    observations: list[Observation] = []

    for row in cast(list[SavedWebInput], snapshot["inputs"]):
        profile = row["profile"]
        identity = ObjectIdentity(original.workspace_id, ObjectKind.ASSET,
            f"saved-web-input:{row['position']}:{profile}:{row['input_sha256']}")
        reference = identity.Reference()
        provenance = ModelProvenance(
            original.source_id, record.evidence_id, original.finished_at,
            original.scope_reference, reference, original.source_version, (record.reference,),
        )
        attributes = {**row, "source_kind": "operator-supplied", "asset_type": "saved-web-input"}
        objects.append(SecurityObject(identity, attributes, (provenance,)))
        observations.append(Observation(
            SAVED_WEB_OBSERVATION_KIND, reference, attributes, provenance,
        ))

        for code, count in row["observations"].items():
            finding = Finding(
                reference, f"native.saved-response.{code}", profile,
                f"Operator-supplied {profile} posture result reports {code} (count {count}).",
                (provenance,), severity=FindingSeverity.INFORMATIONAL,
            )
            objects.append(finding.ToObject(original.workspace_id))

    return ModelState(original.workspace_id).Apply(
        objects=tuple(objects), observations=tuple(observations),
    )


def PersistSavedWebScan(workspaceRoot: Path, scan: dict[str, object]) -> dict[str, object]:
    """Create and reopen a new local workspace for an operator-supplied posture result.

    Args:
        workspaceRoot: Explicit absent child of an existing physical output directory.
        scan: Validated, redacted batch result produced by the saved-posture reducer.

    Returns:
        Verified revisions, evidence manifest ID, and explicit finding and source counts.

    Raises:
        ValueError: The redacted scan schema, supplied path or saved state fails validation.
        OSError: An owning store cannot create, save, or reopen its local state.
        EvidenceError: The immutable result evidence cannot be published or verified.
    """

    payload = SavedWebScanEvidence(scan)
    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaceStore.Create(
        WorkspaceConfiguration("Saved web posture", WorkspaceLens.DEVSECOPS),
        SAVED_WEB_WORKSPACE_ID,
    )
    scopeStore = LocalScopeStore(workspaceStore.root)
    # This empty scope provides report context with the default unknown authorization.
    scope = scopeStore.Create(ScopeSnapshot(SAVED_WEB_SCOPE_ID, workspace.workspace_id))
    evidenceStore = LocalEvidenceStore(workspaceStore.root / "evidence")
    retainedAt = datetime.now(UTC).isoformat()
    record = evidenceStore.Put(payload, SAVED_WEB_RESULT_ROLE, "application/json",
        EvidenceProvenance(workspace.workspace_id, scope.Reference(), SAVED_WEB_SOURCE_ID,
                           SAVED_WEB_SOURCE_VERSION, None, retainedAt, retainedAt))
    modelStore = LocalModelStore(workspaceStore.root)
    model, delta = ProjectSavedWebScan(json.loads(payload), record)
    modelStore.Create()
    modelStore.Save(model, expected_revision=delta.previous_revision)
    workspace = workspaceStore.Save(replace(workspace,
        scope_references=(scope.Reference(),),
        object_references=tuple(item.Reference() for item in model.objects),
        evidence_references=(record.reference,), evidence_record_references=(record.evidence_id,),
    ))

    if (
        workspaceStore.Open() != workspace or modelStore.Open() != model
        or scopeStore.Open(SAVED_WEB_SCOPE_ID) != scope
        or evidenceStore.Get(record.evidence_id) != record
        or evidenceStore.Read(record.reference) != payload
    ):
        raise ValueError("reopened saved web scan does not match the retained result")

    return {
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
        "evidence_record_id": record.evidence_id,
        "finding_count": len(model.Objects(ObjectKind.FINDING)),
        "observation_count": sum(item.kind == SAVED_WEB_OBSERVATION_KIND
                                 for item in model.observations),
    }
