# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Compare explicitly selected, retained owned responses within one saved basis."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from fuzzy1337.adapters.owned_content_response import Destination
from fuzzy1337.evidence import EvidenceError
from fuzzy1337.model import LocalModelStore, ModelState, ObjectKind
from fuzzy1337.owned_response_custody import _CONTENT_FAMILY
from fuzzy1337.owned_response_workflow import ReplayOwnedContentResponse
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

__all__ = ["ViewRetainedResponseFallback"]

_RECEIPT_ID = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class FallbackSource:
    """Keep verified original attribution and the bounded identity used for comparison."""

    origin: tuple[str, int]
    path: str
    scopeReference: str
    jobId: str
    bodySha256: str
    bodySize: int
    mediaType: str

    def BodyIdentity(self) -> tuple[str, int, str]:
        """Return original body identity independent of incidental response headers.

        Returns:
            The verified body digest, byte count, and admitted media type.
        """

        return self.bodySha256, self.bodySize, self.mediaType


def ReadFallbackSource(root: Path, workspace: WorkspaceState, model: ModelState,
                       receiptId: str) -> FallbackSource:
    """Reopen an acknowledged original through its content owner and join saved attribution.

    Args:
        root: Physical owning workspace path.
        workspace: Saved workspace basis for all selected originals.
        model: Saved model basis for all selected originals.
        receiptId: Independently selected original content receipt.

    Returns:
        Verified source attribution and admitted body identity for one comparison.
    """

    try:
        replay = ReplayOwnedContentResponse(root, receiptId)

    except (EvidenceError, OSError, ValueError):
        raise ValueError("selected retained content response could not be verified") from None

    if (
        replay.workspace_revision != workspace.revision
        or replay.model_revision != model.revision
        or any(item.reference not in workspace.evidence_references for item in replay.records)
    ):
        raise ValueError("selected retained content response differs from the saved basis")

    fact = next((item for item in model.observations if item.kind == _CONTENT_FAMILY.source_kind
        and item.attributes.get("original_receipt_id") == receiptId), None)
    body = next((item for item in replay.records
                 if item.reference.role == "owned-response-body"), None)
    mediaType = replay.source_facts.get("media_type")

    if fact is None or body is None or not isinstance(mediaType, str):
        raise ValueError("selected retained content response lacks a saved source association")

    scopeReference = body.provenance.scope_reference
    endpoint = next((item for item in model.objects
                     if item.Reference() == fact.subject_reference), None)

    if (
        endpoint is None
        or endpoint.identity.kind is not ObjectKind.ENDPOINT
        or fact.subject_reference not in workspace.object_references
        or fact.provenance.run_reference != replay.original_job_id
        or fact.attributes != replay.source_facts
        or scopeReference not in workspace.scope_references
        or scopeReference != fact.provenance.scope_reference
    ):
        raise ValueError("selected retained content response lacks a saved source association")

    address, port, path, _ = Destination(endpoint.identity.key)

    return FallbackSource((address, port), path, scopeReference, replay.original_job_id,
        body.reference.sha256, body.reference.size_bytes, mediaType)


def ViewRetainedResponseFallback(workspaceRoot: Path, firstMissingReceiptId: str,
                                 secondMissingReceiptId: str,
                                 candidateReceiptId: str) -> dict[str, object]:
    """Compare three selected original content captures offline, with two declared missing pages.

    Args:
        workspaceRoot: Existing saved workspace or its complete relocated copy.
        firstMissingReceiptId: Original receipt selected by the operator as a missing page.
        secondMissingReceiptId: Second original receipt selected as an independent missing page.
        candidateReceiptId: Original receipt selected for comparison against the two controls.

    Returns:
        Schema-one view with the original receipt IDs and saved workspace and model revisions.
        The outcome is `matches-fallback`, `differs-from-fallback`, or `unassessed`. The first
        two outcomes describe only exact original body identity and admitted media type. An empty
        control or disagreement between controls produces `unassessed` with a fixed reason.
        Differences carry no inference about resource existence or vulnerability.

    Raises:
        ValueError: A receipt, original association, or shared comparison basis was refused.
        OSError: A saved workspace or model snapshot cannot be opened.
    """

    receiptIds = (firstMissingReceiptId, secondMissingReceiptId, candidateReceiptId)

    if any(type(item) is not str or not _RECEIPT_ID.fullmatch(item) for item in receiptIds) or (
        len(set(receiptIds)) != len(receiptIds)
    ):
        raise ValueError("response fallback view requires three distinct original receipt IDs")

    workspaceStore = LocalWorkspaceStore(workspaceRoot)
    modelStore = LocalModelStore(workspaceStore.root)
    workspace = workspaceStore.Open()
    model = modelStore.Open()

    if workspace.workspace_id != model.workspace_id:
        raise ValueError("response fallback view saved owners differ")

    first, second, candidate = (
        ReadFallbackSource(workspaceStore.root, workspace, model, receiptId)
        for receiptId in receiptIds
    )

    if len({first.origin, second.origin, candidate.origin}) != 1 or (
        len({first.scopeReference, second.scopeReference, candidate.scopeReference}) != 1
    ):
        raise ValueError("response fallback view requires one original origin and scope")

    if len({first.path, second.path, candidate.path}) != 3 or (
        len({first.jobId, second.jobId, candidate.jobId}) != 3
    ):
        raise ValueError("response fallback view requires three distinct original paths and jobs")

    if workspaceStore.Open() != workspace or modelStore.Open() != model:
        raise ValueError("response fallback view saved basis changed during verification")

    outcome = "unassessed"
    reason = None

    if first.bodySize == 0 or second.bodySize == 0:
        reason = "empty-body"

    elif first.BodyIdentity() != second.BodyIdentity():
        reason = "unstable-baseline"

    else:
        outcome = ("matches-fallback" if first.BodyIdentity() == candidate.BodyIdentity()
                   else "differs-from-fallback")

    return {
        "schema_version": 1,
        "outcome": outcome,
        "reason": reason,
        "missing_receipt_ids": [firstMissingReceiptId, secondMissingReceiptId],
        "candidate_receipt_id": candidateReceiptId,
        "workspace_revision": workspace.revision,
        "model_revision": model.revision,
    }
