# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Owned runtime imports, retained reviews and scoped local Kubernetes observations."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime
from itertools import chain
from pathlib import Path
from types import MappingProxyType
from typing import Literal, Never, TextIO

from fuzzy1337.adapters import EvidenceReference
from fuzzy1337.adapters.contracts import RequireIdentifier
from fuzzy1337.artifact_inputs import (
    ArtifactReadConsent,
    MatchesArtifactReadIdentity,
    PhysicalIdentity,
)
from fuzzy1337.docker_inventory import ApplyVerifiedDockerInspect, DockerInventoryLimits
from fuzzy1337.evidence import (
    EVIDENCE_MANIFEST_MAX_BYTES,
    CheckStorageEntry,
    EvidenceError,
    EvidenceProvenance,
    EvidenceRecord,
    LocalEvidenceStore,
    ParseEvidenceManifest,
    RequireEvidenceDigest,
)
from fuzzy1337.kubernetes_inventory import ApplyVerifiedKubernetesList, KubernetesInventoryLimits
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelDelta,
    ModelProvenance,
    ModelState,
    ObjectKind,
    Observation,
    Relation,
    RequireModelReference,
    SecurityObject,
)
from fuzzy1337.policy import UtcNow
from fuzzy1337.report_commands import MAX_EXPORT_ACQUISITIONS, OpenReportInput
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    RequireWorkspaceInteger,
    RequireWorkspaceText,
    WorkspaceBusyError,
    WorkspaceConflictError,
    WorkspaceState,
)

_SOURCE_ID = "inventory.docker-inspect"
_SOURCE_VERSION = "owned-docker-container-inspect-v1"
_MAX_BYTES = DockerInventoryLimits().max_bytes
_PROFILES = MappingProxyType({
    "docker-inspect": (_SOURCE_ID, _SOURCE_VERSION, _MAX_BYTES),
    "kubernetes-list": ("inventory.kubernetes-list", "owned-kubernetes-list-v1",
                        KubernetesInventoryLimits().max_bytes),
})


class RuntimeFailure(RuntimeError):
    """Carry only a fixed local failure category, never rejected source or path values."""

    def __init__(self, category: str, status: int = 4) -> None:
        """Keep a trusted category and process status for one terminal outcome."""

        super().__init__(category)
        self.category = category
        self.status = status


class RuntimeArgumentParser(argparse.ArgumentParser):
    """Replace framework diagnostics that can echo filenames, consent or rejected values."""

    def Error(self, message: str) -> Never:
        """Reject invalid grammar without rendering argparse's untrusted diagnostic.

        Args:
            message: Unretained framework text, which may include source values.

        Returns:
            Never returns; the handler receives a fixed configuration failure.
        """

        raise RuntimeFailure("configuration", 2)

    error = Error


class RuntimeEvidenceStore(LocalEvidenceStore):
    """Bind the actual original reference to one selected profile before eager blob reads."""

    def __init__(self, root: Path, *, profile: str = "docker-inspect") -> None:
        """Retain one exact closed profile and its fixed original byte ceiling.

        Args:
            root: Existing owning workspace evidence directory.
            profile: Explicit profile; the legacy Internal constructor retains Docker semantics.
        """

        _, _, self.maximum = RuntimeProfile(profile)
        self.profile = profile
        super().__init__(root)

    def Read(self, reference: EvidenceReference) -> bytes:
        """Admit only the fixed profile role/media and its original one-MiB byte ceiling.

        Args:
            reference: Explicit or actually parsed original manifest content reference.

        Returns:
            Original verified selected-profile bytes without interpretation or retrieval.
        """

        self.CheckReference(reference)

        return super().Read(reference)

    def CheckReference(self, reference: EvidenceReference) -> None:
        """Check fixed role/media/size and actual physical ownership before any raw byte read.

        Args:
            reference: Exact original reference from a manifest or retained model provenance.
        """

        if type(reference) is not EvidenceReference or reference.role != self.profile or (
            reference.media_type != "application/json"
            or type(reference.size_bytes) is not int
            or not 1 <= reference.size_bytes <= self.maximum
        ):
            raise RuntimeFailure("integrity")

        RequireEvidenceDigest(reference.sha256)

        if reference.locator != "blobs/sha256/" + reference.sha256:
            raise RuntimeFailure("integrity")

        metadata = CheckStorageEntry(
            self.StoragePath(("blobs", "sha256", reference.sha256)), directory=False,
        )

        if metadata.st_nlink != 1 or metadata.st_size != reference.size_bytes:
            raise RuntimeFailure("integrity")

    def Get(self, evidence_id: str) -> EvidenceRecord:
        """Check the exact selected original manifest profile before the owner's eager blob read.

        Args:
            evidence_id: Explicit original SHA-256 manifest selection.

        Returns:
            Original record after unchanged manifest identity and complete raw-byte verification.
        """

        self.Manifest(evidence_id)

        return super().Get(evidence_id)

    def Manifest(self, evidence_id: str) -> EvidenceRecord:
        """Preflight the original identity/profile without reading any referenced raw blob.

        Args:
            evidence_id: Explicit selected original manifest identity.

        Returns:
            Exact parsed original record for caller-owned context checks before raw reads.
        """

        if type(evidence_id) is not str or not evidence_id.startswith("sha256:"):
            raise RuntimeFailure("integrity")

        RequireEvidenceDigest(evidence_id[7:])
        data = self.ReadStoredBytes(("records", evidence_id[7:] + ".json"),
                                    EVIDENCE_MANIFEST_MAX_BYTES)
        record = ParseEvidenceManifest(data)
        sourceId, sourceVersion, _ = RuntimeProfile(self.profile)

        if record.evidence_id != evidence_id or record.provenance.source_id != sourceId or (
            record.provenance.source_version != sourceVersion
            or record.provenance.execution is not None
            or record.provenance.invocation_sha256 is not None
        ):
            raise RuntimeFailure("integrity")

        self.CheckReference(record.reference)

        return record


def RuntimeProfile(profile: str) -> tuple[str, str, int]:
    """Return only fixed source identity and limits for an exact selected offline profile.

    Args:
        profile: Literal Docker inspect or Kubernetes List profile, without default inference.

    Returns:
        Fixed source ID, version and original byte ceiling.
    """

    if type(profile) is not str or profile not in _PROFILES:
        raise RuntimeFailure("configuration", 2)

    return _PROFILES[profile]


def PreflightKnownRuntimeReferences(state: ModelState, workspace: WorkspaceState,
                                    evidence: LocalEvidenceStore) -> None:
    """Bound known closed-profile originals and aliases before any generic retained raw read.

    Args:
        state: Current owning model, including custody after a lost workspace acknowledgement.
        workspace: Independently selected owner and retained manifest/raw references.
        evidence: Original evidence partition; unrelated roles keep their existing owner bounds.
    """

    entities: tuple[SecurityObject | Relation, ...] = (*state.objects, *state.relations)
    contexts = [provenance for item in entities for provenance in item.provenance]
    contexts.extend(item.provenance for item in state.observations)
    references = {*workspace.evidence_references,
                  *(item for context in contexts for item in context.evidence_references)}
    recordIds = set(workspace.evidence_record_references)
    custody: dict[str, list[Observation]] = {}

    for fact in state.observations:
        if fact.kind != "runtime-import-source":
            continue

        profile = fact.attributes.get("profile")
        evidenceId = fact.attributes.get("evidence_id")

        if type(profile) is not str or profile not in _PROFILES or type(evidenceId) is not str:
            raise RuntimeFailure("source-context")

        custody.setdefault(evidenceId, []).append(fact)
        recordIds.add(evidenceId)

    if len(recordIds) > MAX_EXPORT_ACQUISITIONS:
        raise RuntimeFailure("limit")

    for evidenceId in sorted(recordIds):
        if not evidenceId.startswith("sha256:"):
            raise RuntimeFailure("integrity")

        digest = evidenceId[7:]
        RequireEvidenceDigest(digest)
        record = ParseEvidenceManifest(evidence.ReadStoredBytes(
            ("records", digest + ".json"), EVIDENCE_MANIFEST_MAX_BYTES,
        ))

        if record.evidence_id != evidenceId:
            raise RuntimeFailure("integrity")

        reference, source = record.reference, record.provenance
        originalFacts = custody.get(evidenceId, [])

        if any(fact.attributes["profile"] != reference.role for fact in originalFacts):
            raise RuntimeFailure("source-context" if reference.role in _PROFILES else "integrity")

        if reference.role not in _PROFILES:
            continue

        sourceId, sourceVersion, _ = RuntimeProfile(reference.role)

        if source.workspace_id != workspace.workspace_id or source.source_id != sourceId or (
            source.source_version != sourceVersion or source.execution is not None
            or source.invocation_sha256 is not None
        ):
            raise RuntimeFailure("integrity")

        for fact in originalFacts:
            try:
                anchor = RequireRuntimeAnchor(state, reference.role, fact.subject_reference)
                provenance = ModelProvenance(sourceId, fact.provenance.run_reference,
                    source.finished_at, source.scope_reference, anchor, source.tool_version,
                    (reference,))
                SourceFact(state, record, provenance, None, profile=reference.role)

            except (RuntimeFailure, ValueError, TypeError):
                raise RuntimeFailure("source-context") from None

        RuntimeEvidenceStore(evidence.root, profile=reference.role).CheckReference(reference)
        references.add(reference)

    for reference in references:
        if reference.role not in _PROFILES:
            continue

        RuntimeEvidenceStore(evidence.root, profile=reference.role).CheckReference(reference)

        if any((item.sha256 == reference.sha256 or item.locator == reference.locator)
               and item != reference for item in references):
            raise RuntimeFailure("integrity")


def RequireRuntimeAnchor(state: ModelState, profile: str, reference: str) -> str:
    """Require the selected existing HOST or exact declared cluster ASSET before source reads.

    Args:
        state: Current validated owning snapshot, before evidence verification reads.
        profile: Exact closed selected profile.
        reference: Explicit canonical object reference, never an inferred target.

    Returns:
        Unchanged validated reference; no object or authority is created.
    """

    RuntimeProfile(profile)
    selected = RequireModelReference(reference)
    entity = next((item for item in state.objects if item.Reference() == selected), None)

    if profile == "docker-inspect":
        if entity is None or entity.identity.kind is not ObjectKind.HOST:
            raise RuntimeFailure("host", 2)

    else:
        if entity is None or entity.identity.kind is not ObjectKind.ASSET:
            raise RuntimeFailure("cluster", 2)

        clusterId = entity.attributes.get("cluster_id")

        if entity.attributes.get("asset_type") != "kubernetes-cluster" or (
            type(clusterId) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}", clusterId)
            or entity.identity.key != "kubernetes-cluster:" + clusterId
        ):
            raise RuntimeFailure("cluster", 2)

    return selected


def RuntimePath(path: Path) -> Path:
    """Require one explicit bounded physical path without resolving observed links.

    Args:
        path: Caller-selected existing workspace or single original file.

    Returns:
        Absolute lexical path after non-following parent directory checks.
    """

    value = str(path)

    if ".." in path.parts or len(value.encode("utf-8")) > 4096 or any(
        ord(character) < 32 or ord(character) == 127 for character in value
    ):
        raise RuntimeFailure("configuration", 2)

    selected = path.absolute()

    for parent in reversed(selected.parents):
        CheckStorageEntry(parent, directory=True)

    return selected


def ReadOwnedInspect(path: Path, consent: ArtifactReadConsent,
                     clock: Callable[[], datetime], *, maximum: int = _MAX_BYTES
                     ) -> tuple[bytes, str, str]:
    """Read exactly one consented original file while observing bounded size and stable metadata.

    Args:
        path: Explicit current caller-owned physical source, never a daemon socket or mount path.
        consent: Exact explicit actor/read-record references, not a signature or scan grant.
        clock: Owning UTC observation clock called immediately around the original file read.
        maximum: Positive original ceiling, never above the unchanged one-MiB file-read bound.

    Returns:
        Unmodified complete bounded bytes and actual local-read observation timestamps.

    Raises:
        RuntimeFailure: Consent, file type/link count, size or observed stability is refused.
        OSError: The selected physical file cannot be read or observed.
    """

    if type(consent) is not ArtifactReadConsent:
        raise RuntimeFailure("configuration", 2)

    consent = ArtifactReadConsent(consent.actor_ref, consent.record_ref)

    if type(maximum) is not int or not 1 <= maximum <= _MAX_BYTES:
        raise RuntimeFailure("configuration", 2)

    selected = RuntimePath(path)
    before = CheckStorageEntry(selected, directory=False)

    if before.st_nlink != 1:
        raise RuntimeFailure("configuration", 2)

    if not 1 <= before.st_size <= maximum:
        raise RuntimeFailure("limit")

    startedAt = clock().isoformat()

    with selected.open("rb") as stream:
        opened = os.fstat(stream.fileno())

        if opened.st_nlink != 1 or not MatchesArtifactReadIdentity(before, opened):
            raise RuntimeFailure("source-changed")

        raw = stream.read(maximum + 1)
        finishedAt = clock().isoformat()
        finished = os.fstat(stream.fileno())

    after = CheckStorageEntry(selected, directory=False)
    if finished.st_nlink != 1 or after.st_nlink != 1 or (
        PhysicalIdentity(before) != PhysicalIdentity(after)
        or PhysicalIdentity(opened) != PhysicalIdentity(finished)
        or not MatchesArtifactReadIdentity(after, finished)
        or len(raw) != before.st_size
    ):
        raise RuntimeFailure("source-changed")

    return raw, startedAt, finishedAt


def RuntimeParser() -> argparse.ArgumentParser:
    """Declare owned runtime imports, retained source reviews and scoped live observations.

    Returns:
        Internal parser for explicitly selected input, workload and authority.
    """

    parser = RuntimeArgumentParser(prog="1337 runtime", add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Explicit owned runtime selections:
  import docker-inspect WORKSPACE
    (--file FILE --owner ACTOR --read-consent-reference REFERENCE | --evidence sha256:MANIFEST)
    --host OBJECT_REFERENCE --scope SCOPE_ID --run RUN_REFERENCE
    --expected-revision MODEL_REVISION --expected-workspace-revision WORKSPACE_REVISION
    [--provider-version DECLARED_VERSION]
  import kubernetes-list WORKSPACE
    (--file FILE --owner ACTOR --read-consent-reference REFERENCE | --evidence sha256:MANIFEST)
    --cluster OBJECT_REFERENCE --scope SCOPE_ID --run RUN_REFERENCE
    --expected-revision MODEL_REVISION --expected-workspace-revision WORKSPACE_REVISION
    [--provider-version DECLARED_VERSION]
Retained evidence preserves original context and accepts no file-read or provider overrides.

Collect one registered container through an explicitly selected local Docker Unix socket.
  collect-docker WORKSPACE --container FULL_ID --host OBJECT_REFERENCE
    --docker EXECUTABLE --docker-sha256 SHA256 --socket SOCKET
    (--plan | --scope SCOPE_ID --policy POLICY --owner ACTOR --read-consent-reference REFERENCE
     --run RUN --expected-revision MODEL --expected-workspace-revision WORKSPACE_REVISION
     --approve-local-read)

Review an acknowledged original.
  review-docker-isolation WORKSPACE --evidence sha256:MANIFEST
  review-docker-lifecycle WORKSPACE --evidence sha256:MANIFEST
  review-kubernetes-rollout WORKSPACE --evidence sha256:MANIFEST
    [--kubeconfig FILE --context CONTEXT --namespace NAMESPACE --deployment NAME
     --policy FILE --scope SCOPE_ID]
  review-kubernetes-policy WORKSPACE --evidence sha256:LIST --delivery sha256:RECEIVER
    --ingress-log sha256:CONTROLLER --audit sha256:API
    [--scan-completion sha256:SCAN --repository-digest DIGEST --image-manifest sha256:OCI]

Observe an explicitly authorized local Kubernetes API.
  observe-kubernetes-resource WORKSPACE --cluster OBJECT_REFERENCE --kind KIND
    --name NAME [--namespace NAMESPACE] --kubeconfig FILE --context CONTEXT
    --policy FILE --scope SCOPE_ID [--configuration] [--evidence sha256:MANIFEST]
  inventory-kubernetes-namespace WORKSPACE --cluster OBJECT_REFERENCE --kind KIND
    --namespace NAME --limit 1..8 --kubeconfig FILE --context CONTEXT
    --policy FILE --scope SCOPE_ID [--configuration]""")
    actions = parser.add_subparsers(dest="action", required=True,
                                   parser_class=RuntimeArgumentParser)
    importer = actions.add_parser("import", add_help=False)
    importer.add_argument("profile", choices=tuple(_PROFILES))
    importer.add_argument("workspace", type=Path)
    selection = importer.add_mutually_exclusive_group(required=True)
    selection.add_argument("--file", type=Path)
    selection.add_argument("--evidence")

    anchor = importer.add_mutually_exclusive_group(required=True)
    anchor.add_argument("--host")
    anchor.add_argument("--cluster")

    for name in ("scope", "run"):
        importer.add_argument("--" + name, required=True)

    importer.add_argument("--expected-revision", type=int, required=True)
    importer.add_argument("--expected-workspace-revision", type=int, required=True)
    importer.add_argument("--owner")
    importer.add_argument("--read-consent-reference")
    importer.add_argument("--provider-version")

    rollout = actions.add_parser("review-kubernetes-rollout", add_help=False)
    rollout.add_argument("workspace", type=Path)
    rollout.add_argument("--evidence", required=True)
    rollout.add_argument("--kubeconfig", type=Path)
    rollout.add_argument("--policy", type=Path)

    for field in ("context", "scope", "namespace", "deployment"):
        rollout.add_argument("--" + field)

    retained = actions.add_parser("review-kubernetes-policy", add_help=False)
    retained.add_argument("workspace", type=Path)

    for field in ("evidence", "delivery", "ingress-log", "audit"):
        retained.add_argument("--" + field, required=True)

    for field in ("scan-completion", "repository-digest", "image-manifest"):
        retained.add_argument("--" + field)

    for action in ("observe-kubernetes-resource", "inventory-kubernetes-namespace"):
        resource = actions.add_parser(action, add_help=False)
        resource.add_argument("workspace", type=Path)
        resource.add_argument("--kubeconfig", required=True, type=Path)
        resource.add_argument("--policy", required=True, type=Path)
        resource.add_argument("--configuration", action="store_true")

        for field in ("cluster", "kind", "scope", "context"):
            resource.add_argument("--" + field, required=True)

        if action == "observe-kubernetes-resource":
            resource.add_argument("--name", required=True)
            resource.add_argument("--namespace")
            resource.add_argument("--evidence")
            resource.set_defaults(limit=None)

        else:
            resource.add_argument("--namespace", required=True)
            resource.add_argument("--limit", required=True, type=int)
            resource.set_defaults(name=None, evidence=None)

    review = actions.add_parser("review-docker-isolation", add_help=False)
    review.add_argument("workspace", type=Path)
    review.add_argument("--evidence", required=True)

    lifecycle = actions.add_parser("review-docker-lifecycle", add_help=False)
    lifecycle.add_argument("workspace", type=Path)
    lifecycle.add_argument("--evidence", required=True)

    return parser


def CheckBases(root: Path, workspace: WorkspaceState, model: ModelState,
               scope: ScopeSnapshot) -> None:
    """Refuse observed cooperating-writer changes without claiming cross-store atomic isolation.

    Args:
        root: Exact existing owning workspace.
        workspace: Last explicitly selected or successfully saved workspace snapshot.
        model: Exact explicitly selected or successfully saved canonical model snapshot.
        scope: Existing local scope retained for attribution, never an execution grant.

    Raises:
        RuntimeFailure: A selected authoritative snapshot differs when reopened.
    """

    if LocalWorkspaceStore(root).Open() != workspace:
        raise RuntimeFailure("workspace-conflict")

    if LocalModelStore(root).Open() != model:
        raise RuntimeFailure("revision-conflict")

    if LocalScopeStore(root).Open(scope.scope_id) != scope:
        raise RuntimeFailure("scope-conflict")


def SourceFact(state: ModelState, record: EvidenceRecord, provenance: ModelProvenance,
               consent: ArtifactReadConsent | None, *, profile: str = "docker-inspect"
               ) -> Observation:
    """Bind original manifest identity and retain original profile/anchor/run/read descriptions.

    Args:
        state: Exact owning basis containing any original import source fact.
        record: Original manifest already verified through its owning store.
        provenance: Exact original source/scope/version/time/raw-reference offline attribution.
        consent: Explicit current file-read references, or None for retained original selection.
        profile: Exact selected profile; legacy Internal callers retain Docker semantics.

    Returns:
        Original immutable source fact on replay, or one inert first product custody observation.

    Raises:
        RuntimeFailure: Existing original manifest or compatible SDK attribution changes context.
    """

    sourceId, sourceVersion, _ = RuntimeProfile(profile)
    facts = [item for item in state.observations if item.kind == "runtime-import-source"
             and item.attributes.get("evidence_id") == record.evidence_id]

    if facts:
        if len(facts) != 1 or facts[0].subject_reference != provenance.target_reference or (
            facts[0].provenance != provenance
            or set(facts[0].attributes) != {
                "profile", "evidence_id", "source_sha256", "source_version",
                "read_actor_reference", "read_consent_reference",
            }
            or facts[0].attributes.get("profile") != profile
            or facts[0].attributes.get("source_sha256") != record.reference.sha256
            or facts[0].attributes.get("source_version") != sourceVersion
        ):
            raise RuntimeFailure("source-context")

        actor = facts[0].attributes["read_actor_reference"]
        readReference = facts[0].attributes["read_consent_reference"]

        if actor is not None or readReference is not None:
            if not isinstance(actor, str) or not isinstance(readReference, str):
                raise RuntimeFailure("source-context")

            try:
                originalConsent = ArtifactReadConsent(actor, readReference)

            except ValueError:
                raise RuntimeFailure("source-context") from None

            if consent is not None and originalConsent != consent:
                raise RuntimeFailure("source-context")

        elif consent is not None:
            raise RuntimeFailure("source-context")

        return facts[0]

    contexts = [item.provenance for item in state.observations
                if item.provenance.source_id == sourceId
                and item.provenance.observed_at == record.provenance.finished_at
                and record.reference in item.provenance.evidence_references]

    if any(context != provenance for context in contexts):
        raise RuntimeFailure("source-context")

    return Observation("runtime-import-source", provenance.target_reference, {
        "profile": profile, "evidence_id": record.evidence_id,
        "source_sha256": record.reference.sha256, "source_version": sourceVersion,
        "read_actor_reference": consent.actor_ref if consent is not None else None,
        "read_consent_reference": consent.record_ref if consent is not None else None,
    }, provenance)


def ReadAcknowledgedRuntimeSource(
    store: RuntimeEvidenceStore, workspace: WorkspaceState, model: ModelState, selected: str,
) -> tuple[EvidenceRecord, Observation, bytes]:
    """Verify one acknowledged offline runtime source before reading its original bytes.

    Args:
        store: Existing bounded evidence owner of the selected runtime profile.
        workspace: Saved owner of the exact source manifest and raw reference.
        model: Saved model containing the exact source observation and anchor.
        selected: Explicit original evidence manifest identity.

    Returns:
        Verified original manifest, immutable source observation and selected bytes.
    """

    profile = store.profile
    name = "Docker inspect" if profile == "docker-inspect" else "Kubernetes List"

    if type(selected) is not str or selected not in workspace.evidence_record_references:
        raise ValueError(f"selected {name} manifest is absent from the saved workspace")

    facts = [item for item in model.observations if item.kind == "runtime-import-source"
             and item.attributes.get("evidence_id") == selected]

    if len(facts) != 1:
        raise ValueError(f"selected {name} manifest requires one saved source observation")

    try:
        record = store.Manifest(selected)
        source = record.provenance
        reference = record.reference
        sourceId, _, _ = RuntimeProfile(profile)
        anchor = RequireRuntimeAnchor(model, profile, facts[0].subject_reference)
        provenance = ModelProvenance(sourceId, facts[0].provenance.run_reference,
            source.finished_at, source.scope_reference, anchor, source.tool_version, (reference,))
        fact = SourceFact(model, record, provenance, None, profile=profile)

        if source.workspace_id != workspace.workspace_id or (
            source.scope_reference not in workspace.scope_references
            or reference not in workspace.evidence_references
            or anchor not in workspace.object_references
        ):
            raise ValueError(f"selected {name} source differs from its saved workspace")

        contexts = chain(
            (item.provenance for item in model.observations),
            (context for item in model.objects for context in item.provenance),
            (context for item in model.relations for context in item.provenance),
        )
        references = chain(workspace.evidence_references,
                           (item for context in contexts for item in context.evidence_references))

        if any(item != reference and (item.sha256 == reference.sha256
               or item.locator == reference.locator) for item in references):
            raise ValueError(f"selected {name} raw reference has a saved alias")

        raw = store.Read(reference)

    except RuntimeFailure:
        raise ValueError(f"selected {name} source differs from original custody") from None

    return record, fact, raw


def ApplySourceFact(state: ModelState, delta: ModelDelta, fact: Observation
                    ) -> tuple[ModelState, ModelDelta]:
    """Fold the explicit custody fact into the SDK's one atomic in-memory transition.

    Args:
        state: Validated SDK proposal with existing finding triage retained.
        delta: SDK aggregate delta from the original owning basis.
        fact: Original manifest-bound inert custody observation.

    Returns:
        One combined canonical revision and delta, including a no-op exact replay.
    """

    proposed, extra = state.Apply(observations=(fact,))
    created = set(delta.created) | set(extra.created)
    updated = (set(delta.updated) | set(extra.updated)) - created
    revision = delta.previous_revision + bool(created or updated)
    proposed = replace(proposed, revision=revision)

    return proposed, ModelDelta(delta.previous_revision, revision,
                                tuple(sorted(created)), tuple(sorted(updated)))


def ReferenceProposal(workspace: WorkspaceState, model: ModelState, record: EvidenceRecord,
                      scope: ScopeSnapshot, *, provenance: ModelProvenance | None = None
                      ) -> WorkspaceState:
    """Retain original acquisition and canonical object/scope references without creating a job.

    Args:
        workspace: Exact original workspace basis for its independent CAS owner.
        model: Exact successfully saved model snapshot.
        record: Immutable owning original selected-profile acquisition manifest.
        scope: Existing local source attribution scope.
        provenance: Exact already interpreted source attribution on retained replay.

    Returns:
        Validated proposal at the selected workspace revision; replay may equal the basis.
    """

    references = {(item.locator, item.role): item for item in workspace.evidence_references}
    references[(record.reference.locator, record.reference.role)] = record.reference
    objectReferences = {item.Reference() for item in model.objects
                        if provenance is None or provenance in item.provenance}

    if provenance is not None:
        objectReferences.update(workspace.object_references)
        objectReferences.add(provenance.target_reference)

    return replace(workspace,
        scope_references=tuple(sorted({*workspace.scope_references, scope.Reference()})),
        object_references=tuple(sorted(objectReferences)),
        evidence_references=tuple(references[key] for key in sorted(references)),
        evidence_record_references=tuple(sorted({*workspace.evidence_record_references,
                                                 record.evidence_id})))


def RunRetainedDockerIsolation(parser: argparse.ArgumentParser, arguments: Sequence[str],
                                output: TextIO, *, jsonOutput: bool) -> int:
    """Report one explicitly selected review or a fixed failure without source data.

    Args:
        parser: Existing offline runtime grammar with value-free diagnostics.
        arguments: Explicit owning workspace and exact acknowledged manifest selection.
        output: Caller-owned terminal stream.
        jsonOutput: Emit the entire schema-one result instead of a short human outcome.

    Returns:
        Zero on success, two for malformed selections, four for invalid evidence, or 130
        on interruption.
    """

    return RunRetainedDockerReview(parser, arguments, output, jsonOutput=jsonOutput,
                                   reviewKind="isolation")


def RunRetainedDockerReview(
    parser: argparse.ArgumentParser, arguments: Sequence[str], output: TextIO, *,
    jsonOutput: bool, reviewKind: Literal["isolation", "lifecycle"],
) -> int:
    """Render a selected read-only Docker inventory review or a fixed failure.

    Args:
        parser: The existing runtime argument parser.
        arguments: Literal arguments for the selected Docker review.
        output: Terminal stream for the selected response.
        jsonOutput: Whether to emit the schema-one JSON result.
        reviewKind: The isolation or lifecycle projection to return.

    Returns:
        The terminal status code for the selected review.
    """

    from fuzzy1337.docker_runtime_view import ViewRetainedDockerInspect

    command = f"runtime.review-docker-{reviewKind}"
    outcome: dict[str, object] = {
        "schema_version": 1, "command": command, "status": "failed",
        "inventory": None, "failure": None,
    }
    phase = "configuration"
    status = 4
    inventory = None

    try:
        options = parser.parse_args(arguments)

        if not options.evidence.startswith("sha256:"):
            raise RuntimeFailure("configuration", 2)

        RequireEvidenceDigest(options.evidence[7:])
        root = RuntimePath(options.workspace)
        phase = "integrity"
        inventory = ViewRetainedDockerInspect(root, options.evidence, reviewKind=reviewKind)

    except RuntimeFailure as error:
        outcome["failure"], status = error.category, error.status

    except (EvidenceError, OSError, ValueError):
        outcome["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        outcome["failure"], status = "interrupted", 130

    else:
        outcome.update(status="succeeded", inventory=inventory)
        status = 0

    if jsonOutput:
        output.write(CanonicalModelJson(outcome).decode("utf-8") + "\n")

    elif inventory is None:
        output.write(f"{command}: failed\nfailure: {outcome['failure']}\n")

    else:
        output.write(f"{command}: succeeded\ncontainers: {inventory['container_count']}\n")

    return status


def RunRetainedKubernetesRollout(parser: argparse.ArgumentParser, arguments: Sequence[str],
                                 output: TextIO, *, jsonOutput: bool) -> int:
    """Report a retained rollout and optionally one separately authorized Deployment scale.

    Args:
        parser: Runtime grammar with value-free diagnostics.
        arguments: Owning workspace, acknowledged Kubernetes List and optional live selection.
        output: Caller-owned terminal stream.
        jsonOutput: Emit the schema-one review instead of the short human summary.

    Returns:
        Zero on success, two for malformed selections, four for invalid evidence, or 130
        on interruption.
    """

    from fuzzy1337.kubernetes_runtime_view import ViewRetainedKubernetesRollout

    command = "runtime.review-kubernetes-rollout"
    outcome: dict[str, object] = {
        "schema_version": 1, "command": command, "status": "failed",
        "inventory": None, "failure": None,
    }
    phase = "configuration"
    inventory = None

    try:
        options = parser.parse_args(arguments)

        if not options.evidence.startswith("sha256:"):
            raise RuntimeFailure("configuration", 2)

        RequireEvidenceDigest(options.evidence[7:])
        root = RuntimePath(options.workspace)
        phase = "integrity"
        live = (options.kubeconfig, options.context, options.namespace, options.deployment,
                options.policy, options.scope)

        if any(value is not None for value in live):
            if not all(live):
                raise RuntimeFailure("configuration", 2)

            from fuzzy1337._kubernetes_observation import ObserveScale

            phase = "workload-observation"
            inventory = ObserveScale(root, options.evidence, config=options.kubeconfig,
                                     context=options.context, namespace=options.namespace,
                                     deployment=options.deployment, policy=options.policy,
                                     scope=options.scope)

        else:
            inventory = ViewRetainedKubernetesRollout(root, options.evidence)

    except RuntimeFailure as error:
        outcome["failure"], status = error.category, error.status

    except (EvidenceError, OSError, ValueError):
        outcome["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        outcome["failure"], status = "interrupted", 130

    else:
        outcome.update(status="succeeded", inventory=inventory)
        status = 0

    if jsonOutput:
        output.write(CanonicalModelJson(outcome).decode("utf-8") + "\n")

    elif inventory is None:
        output.write(f"{command}: failed\nfailure: {outcome['failure']}\n")

    else:
        output.write(f"{command}: succeeded\nworkloads: {inventory['workload_count']}\n")

    return status


def RunKubernetesObservation(parser: argparse.ArgumentParser, arguments: Sequence[str],
                             output: TextIO, *, structured: bool) -> int:
    """Emit the selected Kubernetes observation or a fixed value-free refusal.

    Args:
        parser: Runtime command parser with value-free input diagnostics.
        arguments: Selected command and its explicit CLI arguments.
        output: Caller-owned terminal output stream.
        structured: Whether to emit the machine-readable JSON envelope.

    Returns:
        Zero for success, two for usage errors, four for refusal, or 130 for interruption.
    """

    from fuzzy1337._kubernetes_observation import ObserveResource

    command = "runtime." + arguments[0]
    observation = None
    failure = None

    try:
        options = parser.parse_args(arguments)

        if options.evidence is not None:
            if not options.evidence.startswith("sha256:"):
                raise RuntimeFailure("configuration", 2)

            RequireEvidenceDigest(options.evidence[7:])

        observation = ObserveResource(
            RuntimePath(options.workspace), options.cluster, options.kind, options.name,
            options.namespace, options.evidence, config=options.kubeconfig, context=options.context,
            policy=options.policy, scope=options.scope, limit=options.limit,
            configuration=options.configuration,
        )
        status = 0

    except RuntimeFailure as error:
        status, failure = error.status, error.category

    except (EvidenceError, ValueError, OSError):
        status, failure = 4, "resource-observation"

    except KeyboardInterrupt:
        status, failure = 130, "interrupted"

    outcome = {"schema_version": 1, "command": command, "status": "succeeded" if not status
               else "failed", "observation": observation, "failure": failure}

    if structured:
        output.write(CanonicalModelJson(outcome).decode("utf-8") + "\n")

    elif observation is None:
        output.write(f"{command}: failed\nfailure: {failure}\n")

    else:
        output.write(f"{command}: succeeded\n{observation['kind']}\n")

    return status


def RunRuntimeCommands(arguments: Sequence[str], output: TextIO, *, json_output: bool = False,
                       clock: Callable[[], datetime] = UtcNow) -> int:
    """Dispatch offline review or compose original acquisition and acknowledged CAS saves.

    Args:
        arguments: Explicit import profile, owning bases, source selection and current read consent.
        output: Caller-owned bounded summary stream; original source never enters presentation.
        json_output: Emit one Internal schema-v1 terminal acknowledgement record.
        clock: Actual local-read observation clock; retained replay never calls it.

    Returns:
        Zero on success, two for configuration refusal, four for source/normalization/storage
        failure, or 130 for interruption. A failed save can already have committed; unknown
        acknowledgement and separately confirmed owners are preserved without rollback.
    """

    parser = RuntimeParser()

    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    if arguments and arguments[0] in (
        "observe-kubernetes-resource", "inventory-kubernetes-namespace",
    ):
        return RunKubernetesObservation(parser, arguments, output, structured=json_output)

    if arguments and arguments[0] == "collect-docker":
        from fuzzy1337.docker_live_inventory import RunLiveDocker

        return RunLiveDocker(arguments[1:], output, jsonOutput=json_output, clock=clock)

    if arguments and arguments[0] == "review-docker-isolation":
        return RunRetainedDockerIsolation(parser, arguments, output, jsonOutput=json_output)

    if arguments and arguments[0] == "review-docker-lifecycle":
        return RunRetainedDockerReview(parser, arguments, output, jsonOutput=json_output,
                                       reviewKind="lifecycle")

    if arguments and arguments[0] == "review-kubernetes-rollout":
        return RunRetainedKubernetesRollout(parser, arguments, output, jsonOutput=json_output)

    if arguments and arguments[0] == "review-kubernetes-policy":
        from fuzzy1337.kubernetes_policy_view import RunRetainedKubernetesPolicy

        return RunRetainedKubernetesPolicy(parser, arguments, output, jsonOutput=json_output)

    outcome: dict[str, object] = {
        "schema_version": 1, "command": "runtime.import.docker-inspect", "status": "failed",
        "source_selection": None, "evidence_id": None, "source_sha256": None,
        "received_bytes": None, "started_at": None, "finished_at": None,
        "acquisition_commit": "not-attempted", "model_commit": "not-attempted",
        "workspace_commit": "not-attempted", "model_revision": None,
        "workspace_revision": None, "created": None, "updated": None, "failure": None,
    }

    if list(arguments[:2]) == ["import", "kubernetes-list"]:
        outcome["command"] = "runtime.import.kubernetes-list"

    status = 4
    phase = "configuration"

    try:
        options = parser.parse_args(arguments)
        sourceId, sourceVersion, maximum = RuntimeProfile(options.profile)
        outcome["command"] = "runtime.import." + options.profile

        if (options.profile == "docker-inspect" and options.host is None) or (
            options.profile == "kubernetes-list" and options.cluster is None
        ):
            raise RuntimeFailure("configuration", 2)

        RequireWorkspaceInteger(options.expected_revision, "expected_revision")
        RequireWorkspaceInteger(options.expected_workspace_revision, "expected_workspace_revision")
        RequireWorkspaceText(options.run, "run_reference")
        RequireIdentifier(options.scope, "scope_id")
        anchor = RequireModelReference(
            options.host if options.host is not None else options.cluster)
        consent = None

        if options.provider_version is not None:
            RequireWorkspaceText(options.provider_version, "provider_version")

        if options.file is not None:
            consent = ArtifactReadConsent(options.owner, options.read_consent_reference)

        elif any(value is not None for value in (
            options.owner, options.read_consent_reference, options.provider_version,
        )):
            raise RuntimeFailure("configuration", 2)

        root = RuntimePath(options.workspace)
        phase = "integrity"
        workspace = LocalWorkspaceStore(root).Open()
        basis = LocalModelStore(root).Open()
        scope = LocalScopeStore(root).Open(options.scope)

        if basis.revision != options.expected_revision:
            raise RuntimeFailure("revision-conflict")

        if workspace.revision != options.expected_workspace_revision:
            raise RuntimeFailure("workspace-conflict")

        if not set(workspace.object_references) <= {item.Reference() for item in basis.objects}:
            raise RuntimeFailure("integrity")

        anchor = RequireRuntimeAnchor(basis, options.profile, anchor)
        evidence = RuntimeEvidenceStore(root / "evidence", profile=options.profile)

        if options.evidence is not None:
            selectedRecord = evidence.Manifest(options.evidence)

            if selectedRecord.provenance.workspace_id != workspace.workspace_id or (
                selectedRecord.provenance.scope_reference != scope.Reference()
            ):
                raise RuntimeFailure("integrity")

        PreflightKnownRuntimeReferences(basis, workspace, evidence)
        original = OpenReportInput(root)

        if original.workspace != workspace:
            raise RuntimeFailure("workspace-conflict")

        if original.report.state != basis:
            raise RuntimeFailure("revision-conflict")

        outcome["source_selection"] = "file" if options.file is not None else "retained"

        if options.file is not None:
            phase = "acquisition"

            if consent is None:
                raise RuntimeFailure("configuration", 2)

            raw, started, finished = ReadOwnedInspect(options.file, consent, clock, maximum=maximum)
            source = EvidenceProvenance(workspace.workspace_id, scope.Reference(), sourceId,
                                       sourceVersion, options.provider_version, started, finished)
            digest = hashlib.sha256(raw).hexdigest()
            expected = EvidenceRecord(EvidenceReference(options.profile,
                "blobs/sha256/" + digest, digest,
                "application/json", len(raw)), source)
            outcome.update({"evidence_id": expected.evidence_id,
                            "acquisition_commit": "unknown"})
            record = evidence.Put(raw, options.profile, "application/json", source)

            if record != expected:
                raise RuntimeFailure("integrity")

        else:
            record = evidence.Get(options.evidence)

        source = record.provenance

        if source.workspace_id != basis.workspace_id or source.source_id != sourceId or (
            source.source_version != sourceVersion or source.scope_reference != scope.Reference()
            or source.invocation_sha256 is not None or source.execution is not None
            or evidence.Get(record.evidence_id) != record
        ):
            raise RuntimeFailure("integrity")

        outcome.update({"acquisition_commit": "confirmed", "evidence_id": record.evidence_id,
                        "source_sha256": record.reference.sha256,
                        "received_bytes": record.reference.size_bytes,
                        "started_at": source.started_at, "finished_at": source.finished_at})
        provenance = ModelProvenance(sourceId, options.run, source.finished_at,
            source.scope_reference, anchor, source.tool_version, (record.reference,))
        fact = SourceFact(basis, record, provenance, consent, profile=options.profile)
        alreadyApplied = fact in basis.observations
        phase = "normalization"

        if options.profile == "docker-inspect":
            proposed, delta = ApplyVerifiedDockerInspect(basis, record, provenance,
                host_reference=anchor, workspace_root=root)

        else:
            proposed, delta = ApplyVerifiedKubernetesList(basis, record, provenance,
                cluster_reference=anchor, workspace_root=root)

        if alreadyApplied:
            # An acknowledged original must verify without replacing current attributes.
            savedItems: chain[SecurityObject | Relation] = chain(basis.objects, basis.relations)
            proposedItems: chain[SecurityObject | Relation] = chain(
                proposed.objects, proposed.relations
            )
            savedMembership = {item.Reference(): item.provenance for item in savedItems}
            proposedMembership = {item.Reference(): item.provenance for item in proposedItems}

            if delta.created or savedMembership != proposedMembership:
                raise RuntimeFailure("integrity")

            proposed = basis
            delta = ModelDelta(basis.revision, basis.revision, (), ())

        else:
            proposed, delta = ApplySourceFact(proposed, delta, fact)

        phase = "model-verification"
        CheckBases(root, workspace, basis, scope)
        phase = "model-save"
        outcome["model_commit"] = "unknown"
        saved = LocalModelStore(root).Save(proposed, expected_revision=basis.revision)
        outcome.update({"model_commit": "confirmed", "model_revision": saved.revision,
                        "created": len(delta.created), "updated": len(delta.updated)})
        phase = "workspace-verification"
        CheckBases(root, workspace, saved, scope)
        retained = ReferenceProposal(workspace, saved, record, scope,
                                    provenance=provenance if alreadyApplied else None)
        phase = "workspace-save"
        outcome["workspace_commit"] = "unknown"

        if retained != workspace:
            retained = LocalWorkspaceStore(root).Save(retained)

        outcome.update({"workspace_commit": "confirmed", "workspace_revision": retained.revision})
        phase = "final-verification"
        CheckBases(root, retained, saved, scope)
        outcome["status"] = "succeeded"
        status = 0

    except RuntimeFailure as error:
        outcome["failure"] = error.category
        status = error.status

    except (WorkspaceBusyError, WorkspaceConflictError) as error:
        owner = "workspace" if phase == "workspace-save" else "model"
        outcome[owner + "_commit"] = "not-committed"
        outcome["failure"] = owner + ("-busy" if isinstance(error, WorkspaceBusyError)
                                      else "-conflict")

    except KeyboardInterrupt:
        outcome["failure"] = "interrupted"
        status = 130

    except (EvidenceError, OSError, ValueError, TypeError, OverflowError, RecursionError):
        outcome["failure"] = phase
        status = 2 if phase == "configuration" else 4

    except Exception:
        outcome["failure"] = "internal"

    if json_output:
        output.write(CanonicalModelJson(outcome).decode("utf-8") + "\n")

    else:
        output.write(f"{outcome['command']}: {outcome['status']}\n")

        for name in ("evidence_id", "model_revision", "workspace_revision",
                     "acquisition_commit", "model_commit", "workspace_commit", "failure"):
            if outcome[name] is not None:
                output.write(f"{name}: {outcome[name]}\n")

    return status
