# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Deterministic native product configuration, original evidence and durable-truth boundaries."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import pickle
import socket
import subprocess
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from fuzzy1337 import docker_runtime_view as dockerView
from fuzzy1337 import native_image_workflow as product
from fuzzy1337.adapters import EvidenceReference
from fuzzy1337.artifact_inputs import (
    ArtifactFile,
    ArtifactManifest,
    ArtifactProfile,
    ArtifactReadConsent,
    ArtifactRole,
)
from fuzzy1337.evidence import EvidenceError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.images import ImageIdentity
from fuzzy1337.jobs import JobArtifact, JobSnapshot, JobSpec, JobState
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    SecurityObject,
)
from fuzzy1337.native_image_capture import NativeFileFact, NativeTrivySelection
from fuzzy1337.native_image_completion import (
    COMPLETION_MEDIA,
    COMPLETION_ROLE,
    MAX_COMPLETION_BYTES,
    NativeCompletionEvidenceStore,
    VerifyNativeImageScanCompletion,
)
from fuzzy1337.policy import ImpactPolicy
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.scope import AuthorizationState, LocalScopeStore, ScopeAuthorization, ScopeSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration
from tests.contract.native_image_task_barriers import EarlyOperationCompletion, OwnedTaskAtReadiness
from tests.runtime_helpers import Arguments, Run
from tests.unit.test_native_image_policy import AT
from tests.unit.test_native_image_policy import authority as authority
from tests.unit.test_native_image_policy import collector as collector
from tests.unit.test_native_image_policy import material_control as material_control
from tests.unit.test_native_image_policy import observation_runner as observation_runner
from tests.unit.test_native_image_policy import simulated_observer as simulated_observer


@pytest.fixture(scope="module")
def native_image_runner():
    """Initialize portable loop resources before the unchanged per-test network guard."""

    with asyncio.Runner() as runner:
        runner.get_loop()
        yield runner


@pytest.fixture
def owned(tmp_path):
    """Create only explicitly owned tiny material and existing canonical state."""

    root = tmp_path / "workspace"
    workspace = LocalWorkspaceStore(root).Create(WorkspaceConfiguration("Owned native unit"),
                                                 "owned-native")
    model = LocalModelStore(root).Create()
    (root / "owned.tar").write_bytes(b"inert owned unit material; no image decoder")
    executable = root / "selected-binary"
    executable.write_bytes(b"not an executable; deterministic unit never launches it")
    selection = NativeTrivySelection(root, executable, "owned.tar", "cache",
                                    ArtifactReadConsent("owner:unit", "read:explicit"))
    now = datetime.now(UTC)
    manifest = ArtifactManifest(ArtifactProfile.IMAGE, ArtifactRole.INPUT,
        (ArtifactFile("image.tar", (root / "owned.tar").stat().st_size,
                      hashlib.sha256((root / "owned.tar").read_bytes()).hexdigest()),))
    scope = LocalScopeStore(root).Create(ScopeSnapshot("native-scope", workspace.workspace_id,
        authorization=ScopeAuthorization(AuthorizationState.GRANTED, "attester:independent",
            "consent:unit", (now - timedelta(seconds=10)).isoformat(),
            (now + timedelta(hours=1)).isoformat()), targets=(manifest.Target(),),
        allow=(manifest.Target(),)))
    spec = JobSpec("job:unit", workspace.workspace_id, scope.Reference(),
                   "owner:unit", "native.trivy")
    canonical = LocalEvidenceStore(root / "evidence")
    context = SimpleNamespace(Spec=spec)
    context.CaptureEvidence = lambda data, role, media, provenance: JobArtifact(
        spec.job_id, spec.workspace_id, canonical.Put(data, role, media, provenance))
    provenance = EvidenceProvenance(workspace.workspace_id, scope.Reference(), "native.trivy",
                                    "1", None, now.isoformat(), now.isoformat())
    return SimpleNamespace(root=root, workspace=workspace, model=model, selection=selection,
                           scope=scope, context=context, canonical=canonical, provenance=provenance)


@pytest.mark.parametrize("timeout", [0, 3601, True, None, 1.5, "30"])
def test_InvalidNativeLimitsRefuseBeforeMaterialRead(owned, timeout):
    """Invalid limits do not become a reader or execution permission."""

    with pytest.raises(ValueError, match="exact selections"):
        product.ValidateSelection(owned.root, "owner:unit", owned.selection, timeout)


@pytest.mark.parametrize("timeout", [1, 3600])
def test_ExistingNativeAdapterLimitEndpointsRemainAccepted(owned, timeout):
    """The new native workflow preserves the existing native deadline interval."""

    product.ValidateSelection(owned.root, "owner:unit", owned.selection, timeout)


@pytest.mark.parametrize("field,value", [("archive", "a//b.tar"), ("archive", "./image.tar"),
    ("archive", "../image.tar"), ("cache_directory", "/absolute/cache"),
    ("cache_directory", "cache//db"), ("cache_directory", "cache/../db")])
def test_NativeOriginalRelativePathSyntaxIsCheckedBeforeReaderSetup(owned, field, value):
    """Pure preflight preserves original path spelling before normalization or content reads."""

    with pytest.raises(ValueError, match="Trivy paths"):
        product.ValidateSelection(owned.root, "owner:unit",
                                  replace(owned.selection, **{field: value}), 30)


def test_ExecutingOwnerIsReadActorAndScopeAttesterIsIndependent(owned):
    """Scope provenance is fully retained without requiring the attester to execute the scan."""

    product.ValidateSelection(owned.root, "owner:unit", owned.selection, 30)
    context = product.CurrentContext(owned.root, "native-scope", "owner:unit",
                                     lambda: ImpactPolicy("operator"))
    assert context.scope.authorization.authority_reference == "attester:independent", (
        "The consent attester must not be silently replaced by the executing actor."
    )
    with pytest.raises(ValueError, match="exact selections"):
        product.ValidateSelection(owned.root, "other:actor", owned.selection, 30)
    with pytest.raises(ValueError, match="typed policy"):
        product.CurrentContext(owned.root, "native-scope", "owner:unit", lambda: None)


@pytest.mark.parametrize("scope,policy", [("native-scope", None), (None, lambda: None)])
def test_AmbiguousPreviewAuthorityRefusesBeforeObservation(owned, native_image_runner,
                                                         monkeypatch, scope, policy):
    """One missing authority argument cannot silently select material preview."""

    calls = []
    monkeypatch.setattr(product, "NativeImageMaterialObserver", lambda *args: calls.append(args))
    with pytest.raises(ValueError, match="scope and policy together"):
        native_image_runner.run(product.PlanNativeImageScan(owned.root, "owner:unit",
            owned.selection, scope_id=scope, policy_provider=policy))
    assert not calls, "Ambiguous planning must refuse before even constructing the reader."


def test_MaterialPreviewReturnsCanonicalTargetWithoutAuthorityOrTrivy(
    owned, native_image_runner, monkeypatch,
):
    """A separate one-observation preview supplies only descriptive manifest registration facts."""

    archive = owned.root / "owned.tar"
    fact = NativeFileFact("archive", str(archive), archive.stat().st_size,
                         hashlib.sha256(archive.read_bytes()).hexdigest(), None)
    observed = []

    class Observer:
        """Supply deterministic nonexecuting material only for the descriptive preview unit."""

        def __init__(self, *args):
            """Record constructor ownership without accessing selected contents."""

            observed.append(args)

        async def Observe(self, budget, **kwargs):
            """Return one deterministic descriptive fact without an engine or authority call."""

            assert budget.ObservationCount == 0, "Planning must use a new separate reader budget."
            observed.append(kwargs)
            return SimpleNamespace(facts=(fact,))

    monkeypatch.setattr(product, "NativeImageMaterialObserver", Observer)
    plan = native_image_runner.run(product.PlanNativeImageScan(owned.root, "owner:unit",
                                                               owned.selection))
    assert plan.input_manifest.Target() == owned.scope.targets[0], (
        "Preview must use the existing canonical IMAGE INPUT manifest target contract."
    )
    assert plan.phase == "material-preview" and plan.version_invocation is None, (
        "Preview must never pretend to contain an executed VERSION or a native grant."
    )
    assert plan.ToDict()["execution_authorized"] is False and len(observed) == 2, (
        "Exactly one descriptive material observation must not manufacture current authority."
    )


@pytest.mark.parametrize("role", tuple(product.NATIVE_ROLES))
def test_BridgePublishesEachClosedRoleWithOriginalCanonicalIdentity(owned, role):
    """Exact original bytes and provenance pass through the canonical job/store once."""

    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    media = product.NATIVE_ROLES[role][1]
    record = bridge.Put(b"owned original", role, media, owned.provenance)
    assert record == owned.canonical.Get(record.evidence_id), (
        "Job attachment must retain the exact unchanged content-addressed original manifest."
    )
    assert tuple(bridge.records.values()) == (record,), (
        "Only independently confirmed originals belong."
    )
    assert not bridge.publication_uncertain, (
        "Acknowledged original publication must remain confirmed."
    )


@pytest.mark.parametrize("phase", ["before", "after"])
def test_PublicationExceptionRetainsOnlyIndependentlyConfirmedAcquisition(owned, phase):
    """Lost acknowledgement remains a failure even when exact canonical readback finds its bytes."""

    def Publish(data, role, media, provenance):
        """Model real storage refusal on either side of the original canonical Put."""

        if phase == "after":
            owned.canonical.Put(data, role, media, provenance)
        raise OSError("owned-publication-failure")

    owned.context.CaptureEvidence = Publish
    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    with pytest.raises(OSError, match="owned-publication-failure"):
        bridge.Put(b"original", "stdout", "application/json", owned.provenance)
    assert bridge.publication_uncertain and bool(bridge.records) is (phase == "after"), (
        "Only exact independently recovered acquisitions survive, without turning failure into ack."
    )


@pytest.mark.parametrize("mutation", ["role", "media", "size", "scope", "source"])
def test_BridgeRejectsChangedRoleAndProvenanceBeforePut(owned, mutation):
    """A closed acquisition bridge cannot capture another source, scope or arbitrary role."""

    role, media, data, provenance = "stdout", "application/json", b"owned", owned.provenance
    if mutation == "role":
        role = "arbitrary-role"
    elif mutation == "media":
        media = "text/plain"
    elif mutation == "size":
        data = b"x" * (4 * 1024 * 1024 + 1)
    elif mutation == "scope":
        provenance = replace(provenance, scope_reference="scope:other")
    else:
        provenance = replace(provenance, source_id="synthetic.trivy")
    calls = []
    owned.context.CaptureEvidence = lambda *args: calls.append(args)
    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    with pytest.raises(ValueError, match="provenance differs"):
        bridge.Put(data, role, media, provenance)
    assert not calls and not bridge.records, "Rejected source facts must never reach generic Put."


def test_InheritedGetChecksActualManifestRoleBeforeEagerRead(owned, monkeypatch):
    """A same-store unexpected manifest must be refused before allocating its blob."""

    record = owned.canonical.Put(b"owned", "unrelated", "text/plain", owned.provenance)
    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    reads = []
    monkeypatch.setattr(LocalEvidenceStore, "Read", lambda *args: reads.append(args))
    with pytest.raises(ValueError, match="closed role bounds"):
        bridge.Get(record.evidence_id)
    assert not reads, "Closed role preflight must run before the evidence owner's eager raw read."


def test_FailedReferenceCleanupSavesAcquisitionsOnceUsingOriginalWorkspaceCas(owned):
    """Confirmed originals survive failure without retrying an original workspace save."""

    snapshot = JobSnapshot(owned.context.Spec, JobState.RUNNING, 0, None, None, (), False)
    workflow = product.NativeImageWorkflow(owned.root, "native-scope", "owner:unit",
        owned.selection, lambda: ImpactPolicy("operator"), 30, owned.workspace, owned.model,
        lambda: snapshot, lambda: datetime.now(UTC))
    workflow.bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    record = workflow.bridge.Put(b"original", "stdout", "application/json", owned.provenance)
    workflow.PersistReferences(owned.context)
    first = LocalWorkspaceStore(owned.root).Open()
    workflow.PersistReferences(owned.context)
    assert LocalWorkspaceStore(owned.root).Open() == first, (
        "Success/finally cleanup must share one workspace save attempt, without stale retry."
    )
    assert record.evidence_id in first.evidence_record_references, (
        "Confirmed failed acquisition must remain reopenable through its exact original ID."
    )


def test_PairedSdkUsesCanonicalAuthorityCustodyAndModelWithControlledWire(authority):
    """Controlled wire exercises canonical owners without claiming genuine engine acceptance."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    preview = selected.run(product.PlanNativeImageScan(authority.root, "actor:unit",
                                                      selected.selection, clock=lambda: AT))
    assert preview.phase == "material-preview" and not selected.state.calls, (
        "Preview must start no selected provider and supply no native execution claim."
    )
    plan = selected.run(product.PlanNativeImageScan(authority.root, "actor:unit",
        selected.selection, scope_id="native-unit",
        policy_provider=lambda: authority.context.policy, clock=lambda: AT))
    assert plan.phase == "scoped-version-plan" and (
        plan.version_invocation.provider_version is None
    ), (
        "Scoped planning must retain the unknown-version original VERSION invocation."
    )
    assert not selected.state.calls, "Neither planning phase may launch the selected engine."
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT))
    assert summary.snapshot.state is JobState.COMPLETED, summary.ToDict()
    assert len(summary.captures) == 2 and len(summary.retained_records) == 6, (
        "The paired product job must retain each original VERSION and SCAN role exactly once."
    )
    assert summary.captures[1].version_prerequisite_sha256 == summary.captures[0].Digest(), (
        "The product must bind the actual original VERSION, not a reconstructed prerequisite."
    )
    assert summary.model_revision == 1 and summary.first_model_update_seconds is not None, (
        "The original model CAS and workspace acknowledgement must precede the model event."
    )
    assert summary.ToDict()["workflow"] == "native-image" and summary.ExitCode() == 0, (
        "Native results must retain their own workflow identity rather than synthetic summary wire."
    )
    assert type(summary.acceptance) is product.NativeImageAcceptance, (
        "Only original completed certain custody may retain the internal acceptance association."
    )
    summary.acceptance.Validate(summary.captures, authority.root)
    assert "acceptance" not in summary.ToDict(), (
        "The in-process acceptance association must never leak into detached native summaries."
    )
    assert summary.completion_record_reference is None, (
        "The default native SDK does not retain separate offline completion evidence."
    )


def RunNativeWithCompletion(authority):
    """Request only the optional receipt alongside the existing deterministic product fixture."""

    LocalModelStore(authority.root).Create()
    selected = authority.collector

    return selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT, retainCompletion=True))


@pytest.mark.parametrize("laterRevision", [False, True])
def test_NativeCompletionReopensOriginalCustodyAfterRelocation(authority, laterRevision):
    """Keep the receipt and original pair replayable after historical input removal."""

    root = authority.root
    selected = authority.collector.selection
    summary = RunNativeWithCompletion(authority)
    reference = summary.completion_record_reference
    assert summary.snapshot.state is JobState.COMPLETED and reference is not None, summary.ToDict()
    workspaceStore = LocalWorkspaceStore(root)
    workspace = workspaceStore.Open()
    modelStore = LocalModelStore(root)
    model = modelStore.Open()
    report = summary.captures[1].outcome.stdout
    observedImage = ImageIdentity(json.loads(report)["Metadata"]["ImageID"])
    archive = root / selected.archive
    archiveBytes = archive.read_bytes()
    assert "completion_record_reference" not in summary.ToDict(), (
        "The optional SDK completion result must stay out of the existing detached summary."
    )
    assert reference not in workspace.evidence_record_references and reference not in (
        summary.ToDict()["retained_evidence_ids"]
    ), "The separate completion receipt must stay outside the original acquisition records."

    if laterRevision:
        workspaceStore.Save(workspace)
        modelStore.Save(replace(model, revision=model.revision + 1),
                        expected_revision=model.revision)

    archive.unlink()
    selected.executable.unlink()
    (root / selected.cache_directory / "db" / "trivy.db").unlink()
    (root / selected.cache_directory / "db" / "metadata.json").unlink()
    relocated = root.with_name("relocated-native-completion")
    root.rename(relocated)
    ownerBytes = {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}
    replay = VerifyNativeImageScanCompletion(relocated, reference)
    assert replay == VerifyNativeImageScanCompletion(relocated, reference), (
        "Relocated original evidence must replay deterministically."
    )
    assert replay.workspace_revision == workspace.revision and replay.model_revision == (
        model.revision
    ) and replay.snapshot_sha256 == ReportSnapshot(model).SnapshotDigest(), (
        "The completion must preserve the original acknowledged basis pins."
    )
    assert replay.image == observedImage and replay.report_stdout == report and (
        replay.archive_input == ArtifactFile("image.tar", len(archiveBytes),
                                            hashlib.sha256(archiveBytes).hexdigest())
    ), "The output must be the admitted config and original archive input, in exact byte domains."
    assert replay.job_reference == summary.snapshot.spec.job_id and (
        set(replay.native.records) == set(summary.retained_records)
    ) and replay.native.version_prerequisite_sha256 == summary.captures[0].Digest(), (
        "The relocated proof must retain the exact original accepted job and acquisition pair."
    )
    assert ownerBytes == {
        path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()
    }, (
        "Completion replay must leave every selected owner file byte-for-byte unchanged."
    )


@pytest.mark.parametrize("tamper", ["receipt-bytes", "stdout-bytes", "unlinked", "reordered",
    "archive-size", "archive-hash", "wrong-config", "snapshot", "quota"])
def test_NativeCompletionReplayRefusesChangedOriginalsAndBasis(authority, tamper):
    """Refuse inconsistent readdressed claims as well as corruption of selected original bytes."""

    root = authority.root
    summary = RunNativeWithCompletion(authority)
    reference = summary.completion_record_reference
    assert reference is not None, "The original completed fixture must retain separate evidence."
    store = LocalEvidenceStore(root / "evidence")
    receipt = store.Get(reference)

    if tamper in {"receipt-bytes", "stdout-bytes"}:
        stdout = next(record for record in summary.retained_records
                      if record.reference.role == "stdout")
        selected = receipt if tamper == "receipt-bytes" else stdout
        (store.root / selected.reference.locator).write_bytes(b"corrupt")
        relocated = root.with_name("relocated-corrupt-completion")
        root.rename(relocated)
        root = relocated

    elif tamper == "unlinked":
        workspaceStore = LocalWorkspaceStore(root)
        workspace = workspaceStore.Open()
        workspaceStore.Save(replace(workspace, evidence_record_references=()))

    else:
        statement = json.loads(store.Read(receipt.reference))

        if tamper == "reordered":
            statement["operation_record_references"].reverse()

        elif tamper == "archive-size":
            statement["archive_size_bytes"] += 1

        elif tamper == "archive-hash":
            statement["archive_sha256"] = "b" * 64

        elif tamper == "wrong-config":
            statement["image_config_id"] = "sha256:" + "b" * 64

        elif tamper == "snapshot":
            statement["snapshot_sha256"] = "b" * 64

        raw = product.SerializeContract(statement).encode()

        if tamper == "quota":
            raw = b" " * (MAX_COMPLETION_BYTES + 1)

        reference = store.Put(raw, COMPLETION_ROLE, COMPLETION_MEDIA,
                              receipt.provenance).evidence_id

    with pytest.raises((EvidenceError, ValueError)):
        VerifyNativeImageScanCompletion(root, reference)


@pytest.mark.parametrize("afterWrite", [False, True])
def test_NativeCompletionPublicationFailureKeepsOriginalSuccess(authority, monkeypatch, afterWrite):
    """Optional receipt publication and acknowledgement cannot become original workflow truth."""

    originalPut = NativeCompletionEvidenceStore.Put

    def Put(store, *args):
        """Simulate a refused write or lost acknowledgement after optional evidence publication."""

        if afterWrite:
            originalPut(store, *args)

        raise OSError("controlled completion publication failure")

    monkeypatch.setattr(NativeCompletionEvidenceStore, "Put", Put)
    summary = RunNativeWithCompletion(authority)
    assert summary.ExitCode() == 0 and summary.snapshot.state is JobState.COMPLETED, (
        summary.ToDict()
    )
    assert summary.completion_record_reference is None and summary.acceptance is not None, (
        "A lost optional receipt acknowledgement must keep the original accepted job truthful."
    )


@pytest.mark.parametrize("mode", ["construct", "unissued", "copy", "deepcopy", "pickle",
    "equal-captures", "root", "policy", "scope", "material", "expired"])
def test_NativeAcceptanceCannotBeReconstructedOrOutliveOriginalAuthority(authority, mode):
    """Controlled provider doubles prove handle origin and unchanged original freshness checks."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    now = [AT]
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: now[0]))
    assert summary.ExitCode() == 0 and summary.acceptance is not None, summary.ToDict()
    acceptance, captures, root = summary.acceptance, summary.captures, authority.root
    originalCalls = (len(selected.state.calls), len(selected.wire.calls))

    if mode == "construct":
        with pytest.raises(TypeError):
            product.NativeImageAcceptance()

        return

    if mode in {"copy", "deepcopy", "pickle"}:
        with pytest.raises(TypeError):
            if mode == "pickle":
                pickle.loads(pickle.dumps(acceptance))

            else:
                getattr(copy, mode)(acceptance)

        return

    if mode == "unissued":
        acceptance = object.__new__(product.NativeImageAcceptance)

    elif mode == "equal-captures":
        captures = tuple(replace(item) for item in captures)

    elif mode == "root":
        root = root.parent

    elif mode == "policy":
        authority.context = replace(authority.context,
            policy=replace(authority.context.policy, max_authorization_seconds=200))

    elif mode == "scope":
        store = LocalScopeStore(root)
        scope = store.Open("native-unit")
        store.Save(replace(scope,
            authorization=replace(scope.authorization, state=AuthorizationState.REVOKED)))

    elif mode == "expired":
        now[0] += timedelta(hours=2)

    else:
        selected.selection.executable.write_bytes(b"changed explicitly owned unit material")

    with pytest.raises((ValueError, PermissionError)):
        acceptance.Validate(captures, root)

    assert (len(selected.state.calls), len(selected.wire.calls)) == originalCalls, (
        "Refused original acceptance cannot execute, reobserve material or extend its lifetime."
    )


@pytest.mark.parametrize("failure", ["failed", "unknown", "post-observation"])
def test_FailedOriginalVersionRetainsAvailableCustodyAndNeverStartsScan(authority, failure):
    """Version failure and unknown cleanup cannot produce a successful canonical empty scan."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    if failure == "post-observation":
        selected.state.after = lambda: setattr(selected.wire, "mode", "timeout")
    else:
        selected.state.mode = failure
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT))
    assert summary.snapshot.state is JobState.FAILED and summary.ExitCode() == 4, (
        "An actual refused original operation must remain a failed unassessed product result."
    )
    assert summary.acceptance is None, (
        "Failed or uncertain native custody cannot issue an original acceptance handle."
    )
    assert len(selected.state.calls) == 1 and summary.model_revision == 0, (
        "No failed or unverified VERSION may start SCAN or change canonical inventory."
    )
    expected = 0 if failure == "unknown" else 3
    assert len(summary.retained_records) == expected, (
        "Only complete independently confirmed original acquisitions may be retained as records."
    )
    workspace = LocalWorkspaceStore(authority.root).Open()
    assert {record.evidence_id for record in summary.retained_records} <= set(
        workspace.evidence_record_references), (
        "Every confirmed failed acquisition must be referenced."
    )
    assert not any(event.kind.value == "model_delta" for event in summary.events), (
        "A failed native operation cannot publish a successful model transition."
    )


def test_MissingExplicitNativeApprovalRefusesBeforeReaderOrGrant(authority):
    """Independent file-read consent must never supply native workflow approval."""

    before = len(authority.collector.wire.calls)
    with pytest.raises(product.ArtifactDeniedError):
        authority.collector.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
            authority.collector.selection, lambda: authority.context.policy, clock=lambda: AT))
    assert len(authority.collector.wire.calls) == before and not authority.collector.state.calls, (
        "Missing native approval must refuse before another material reader or selected operation."
    )


def test_CurrentPolicyDenialDoesNotBecomePreviewOrSuccessfulEmptyInventory(authority):
    """A current native permission remains separate from explicit workflow and read approval."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    with pytest.raises(product.ArtifactDeniedError):
        selected.run(product.PlanNativeImageScan(authority.root, "actor:unit", selected.selection,
            scope_id="native-unit", policy_provider=lambda: ImpactPolicy("denied"),
            clock=lambda: AT))
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: ImpactPolicy("denied"), approve_safe_image=True,
        clock=lambda: AT))
    assert summary.ExitCode() == 3 and summary.model_revision == 0, (
        "Current native denial must remain authorization failure with unchanged canonical state."
    )
    assert not selected.state.calls, "Current policy denial must start no selected Trivy operation."


@pytest.mark.parametrize("boundary", ["model-before", "model-after", "workspace-after"])
def test_DurableSaveFailuresKeepActualRevisionAndDoNotRetryOriginalCas(
    authority, monkeypatch, boundary,
):
    """Lost acknowledgements preserve original acquisitions and actual committed model truth."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    originalModelSave = LocalModelStore.Save
    originalWorkspaceSave = LocalWorkspaceStore.Save
    calls = []

    def ModelSave(store, state, *, expected_revision):
        """Fail on either side of the one actual model CAS, without rebasing or rollback."""

        calls.append("model")
        if boundary == "model-before":
            raise OSError("owned-model-save-before")
        saved = originalModelSave(store, state, expected_revision=expected_revision)
        if boundary == "model-after":
            raise OSError("owned-model-save-after")
        return saved

    def WorkspaceSave(store, state):
        """Fail only after one complete workspace commit and preserve its real revision."""

        calls.append("workspace")
        saved = originalWorkspaceSave(store, state)
        if boundary == "workspace-after":
            raise OSError("owned-workspace-save-after")
        return saved

    monkeypatch.setattr(LocalModelStore, "Save", ModelSave)
    monkeypatch.setattr(LocalWorkspaceStore, "Save", WorkspaceSave)
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT, retainCompletion=True))
    expected = 0 if boundary == "model-before" else 1
    assert summary.snapshot.state is JobState.FAILED and summary.model_revision == expected, (
        "Storage refusal must expose the actual committed revision, not a fabricated rollback."
    )
    assert calls.count("model") == calls.count("workspace") == 1, (
        "Model and workspace writes must each be attempted once without blind retry."
    )
    assert len(summary.retained_records) == 6 and not summary.first_model_update_seconds, (
        "Failed durable acknowledgement must retain all originals without a successful model event."
    )
    assert summary.completion_record_reference is None, (
        "Acquisitions and even already committed model/workspace bytes cannot certify completion."
    )


def test_CancelledNativeJobWithAcknowledgedModelCannotRetainCompletion(authority, monkeypatch):
    """Require terminal success even after the original model/workspace saves were acknowledged."""

    original = product.NativeImageWorkflow.PersistReferences

    def Persist(workflow, context, **options):
        """Signal cancellation only after the original final successful commit has returned."""

        original(workflow, context, **options)

        if options.get("validate_success") is not None:
            context.Cancellation.set()

    monkeypatch.setattr(product.NativeImageWorkflow, "PersistReferences", Persist)
    summary = RunNativeWithCompletion(authority)
    assert summary.snapshot.state is JobState.CANCELLED and summary.model_revision == 1, (
        "The controlled cancellation must occur after a committed original model."
    )
    assert len(summary.retained_records) == 6 and summary.completion_record_reference is None, (
        "Complete original acquisitions cannot certify completion for a cancelled job."
    )


def test_CallerCancellationWhileReadingCompletedNativeEventsCannotRetainCompletion(
    authority, monkeypatch,
):
    """Cancel the SDK event reader after the original provider job has reached COMPLETED."""

    original = product.ScanJob.Events

    async def Events(job, sequence=-1):
        """Deliver caller cancellation while reading the already terminal job's final event."""

        async for event in original(job, sequence):
            if event.kind is product.JobEventKind.STATE and event.data is JobState.COMPLETED:
                caller = asyncio.current_task()
                assert caller is not None, "The SDK event consumer must own an actual task."
                caller.cancel()
                await asyncio.sleep(0)

            yield event

    monkeypatch.setattr(product.ScanJob, "Events", Events)
    summary = RunNativeWithCompletion(authority)
    assert summary.snapshot.state is JobState.COMPLETED and (
        not summary.snapshot.cancellation_requested and summary.acceptance is not None
    ), "The original already completed job and acceptance must remain intact."
    assert len(summary.retained_records) == 6 and summary.completion_record_reference is None, (
        "Cancellation of the SDK consumer must suppress publication of optional completion."
    )


def test_NativeCompletionRefusesChangedReadbackWithoutChangingOriginalSuccess(
    authority, monkeypatch,
):
    """Require the exact acknowledged workspace when issuing the optional completion evidence."""

    original = product.NativeImageWorkflow.PersistReferences

    def Persist(workflow, context, **options):
        """Advance the saved workspace only after the original successful write returned."""

        original(workflow, context, **options)

        if options.get("validate_success") is not None:
            store = LocalWorkspaceStore(workflow.workspace_root)
            store.Save(store.Open())

    monkeypatch.setattr(product.NativeImageWorkflow, "PersistReferences", Persist)
    summary = RunNativeWithCompletion(authority)
    assert summary.ExitCode() == 0 and summary.acceptance is not None, summary.ToDict()
    assert summary.completion_record_reference is None, (
        "An advanced saved workspace cannot be submitted as the original acknowledgement."
    )



@pytest.mark.parametrize("owner", ["workspace", "model"])
def test_NativeCompletionRefusesSubstitutedSaveAndMatchingReadback(authority, monkeypatch, owner):
    """Require equality to the original proposal even when returned and reopened states agree."""

    workspaceSave = LocalWorkspaceStore.Save
    modelSave = LocalModelStore.Save
    marker = "Controlled storage substitution"
    substitutions = []

    def SaveWorkspace(store, proposal):
        """Durably publish a typed workspace that differs from the original proposal."""

        configuration = replace(proposal.configuration, display_name=marker)
        saved = workspaceSave(store, replace(proposal, configuration=configuration))
        substitutions.append(store.Open() == saved and saved.configuration == configuration)

        return saved

    def SaveModel(store, proposal, **options):
        """Durably publish an extra observation alongside all original admitted facts."""

        observed = proposal.observations[0]
        extra = replace(observed, attributes={**observed.attributes, "storage_marker": marker})
        changed = replace(proposal, observations=(*proposal.observations, extra))
        saved = modelSave(store, changed, **options)
        substitutions.append(store.Open() == saved and extra in saved.observations)

        return saved

    if owner == "workspace":
        monkeypatch.setattr(LocalWorkspaceStore, "Save", SaveWorkspace)

    else:
        monkeypatch.setattr(LocalModelStore, "Save", SaveModel)

    summary = RunNativeWithCompletion(authority)
    assert substitutions == [True], "The original CAS must have committed the substituted state."
    assert summary.ExitCode() == 0 and summary.acceptance is not None, summary.ToDict()
    assert summary.completion_record_reference is None, (
        "An exact round trip of substituted state cannot certify the original proposal."
    )


@pytest.mark.parametrize("owner", [LocalWorkspaceStore, LocalModelStore])
def test_NativeCompletionRequiresExactOwnerTypesOnFinalReadback(authority, monkeypatch, owner):
    """Reject a nonowner type that compares equal to the independently saved snapshot."""

    original = product.ReadCompletedNativeSource
    originalOpen = owner.Open
    readbacks = []

    class EqualState:
        """Present the original content through a distinct test-only type."""

        def __init__(self, state):
            """Retain the real original reopened snapshot."""

            self.state = state

        def __eq__(self, other):
            """Match the underlying state when a consumer checks equality alone."""

            return self.state == other

    def Open(store):
        """Substitute only the type of the optional terminal readback."""

        state = originalOpen(store)

        if readbacks:
            return state

        substituted = EqualState(state)
        readbacks.append(substituted == state)

        return substituted

    def ReadSource(*args):
        """Allow original capture verification to finish before altering final readback."""

        verified = original(*args)
        monkeypatch.setattr(owner, "Open", Open)

        return verified

    monkeypatch.setattr(product, "ReadCompletedNativeSource", ReadSource)
    summary = RunNativeWithCompletion(authority)
    assert readbacks == [True], "The final readback must encounter a distinct equal type."
    assert summary.ExitCode() == 0 and summary.acceptance is not None, summary.ToDict()
    assert summary.completion_record_reference is None, (
        "Only typed owner snapshots can establish completion readback."
    )


def test_CallerCancellationWaitsForOwnedWireAndRetainsOriginalAcquisitions(authority):
    """Caller cancellation is a measured terminal job only after cooperative owned completion."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    selected.state.mode = "pending"

    async def Cancel():
        """Cancel only the explicit owned SDK task after its selected wire reaches readiness."""

        async with OwnedTaskAtReadiness(product.ScanNativeImage(
            authority.root, "native-unit", "actor:unit", selected.selection,
            lambda: authority.context.policy, approve_safe_image=True,
            clock=lambda: AT), selected.state.started) as task:
            task.cancel()

            return await task

    summary = selected.run(Cancel())
    assert selected.state.cleanup and summary.snapshot.state is JobState.CANCELLED, (
        "The native SDK must wait for its owned operation cleanup before returning cancellation."
    )
    assert summary.ExitCode() == 130 and summary.model_revision == 0, (
        "Cancellation must not be presented as an empty completed inventory."
    )
    assert len(summary.retained_records) == 3 and len(selected.state.calls) == 1, (
        "Cancelled VERSION originals remain available while SCAN never starts."
    )


@pytest.mark.parametrize("presentation_failure", [False, True])
def test_RepeatedNativeCallerCancellationWaitsForOriginalCleanupAndFirstError(
    owned, native_image_runner, monkeypatch, presentation_failure,
):
    """Public SDK ownership survives repeated cancellation without any material or engine task."""

    ready, stopping, release, cleaned = (asyncio.Event() for _ in range(4))
    jobs = []
    cancellations = []
    originalJob = product.ScanJob
    originalError = RuntimeError("controlled original native presentation failure")

    class CapturedJob(originalJob):
        """Keep only the actual original core coordinator for guaranteed final settlement."""

        def __init__(self, *args, **kwargs):
            """Construct the unchanged coordinator and record this test's owned identity."""

            super().__init__(*args, **kwargs)
            jobs.append(self)

        async def CancelAndWait(self, requested_by, **kwargs):
            """Count the one original stop request without changing its core behavior."""

            cancellations.append(requested_by)

            return await super().CancelAndWait(requested_by, **kwargs)

    class ControlledProvider:
        """Exercise only public SDK/core task ownership, without executing a material observer."""

        def __init__(self, *args, **kwargs):
            """Retain unchanged empty summary fields because this provider acquires no bytes."""

            self.captures = []
            self.custody_uncertain = False
            self.bridge = None
            self.saved_model = None

        async def Run(self, context):
            """Hold cooperative cleanup until this test explicitly releases the owned provider."""

            ready.set()
            context.Heartbeat()

            await context.Cancellation.wait()

            stopping.set()

            await release.wait()

            cleaned.set()

        def Records(self):
            """Return no originals because this control-only provider collected no material."""

            return ()

    def Observe(event):
        """Raise the original presentation error only after actual owned execution is active."""

        if presentation_failure and ready.is_set():
            raise originalError

    async def Run():
        """Race readiness with terminal execution and settle the original job in every branch."""

        task = asyncio.create_task(product.ScanNativeImage(owned.root, "native-scope", "owner:unit",
            owned.selection, lambda: ImpactPolicy("unused-control-only"), approve_safe_image=True,
            on_event=Observe))

        try:
            waiter = asyncio.create_task(ready.wait())

            try:
                done, _ = await asyncio.wait((task, waiter), timeout=2,
                                             return_when=asyncio.FIRST_COMPLETED)

                if task in done:
                    task.result()

                assert waiter in done, "The original controlled provider must reach readiness."

            finally:
                waiter.cancel()

                await asyncio.gather(waiter, return_exceptions=True)

            if not presentation_failure:
                task.cancel()

            await asyncio.wait_for(stopping.wait(), timeout=2)

            for _ in range(2):
                task.cancel()

                await asyncio.sleep(0)

            assert not task.done() and not cleaned.is_set(), (
                "Public native SDK completion must not overtake its original held cleanup."
            )
            release.set()

            if presentation_failure:
                with pytest.raises(RuntimeError) as caught:
                    await task

                assert caught.value is originalError, (
                    "Later caller cancellation must preserve the first native presentation failure."
                )

            else:
                summary = await task
                assert summary.ExitCode() == 130 and summary.snapshot.state is JobState.CANCELLED, (
                    "A native cancellation summary requires actual original cleanup completion."
                )

            assert cleaned.is_set() and cancellations == ["owner:unit"], (
                "Only one coordinator stop may run, and cleanup must finish before SDK settlement."
            )

        finally:
            release.set()

            if not task.done():
                task.cancel()

            await asyncio.gather(task, return_exceptions=True)

            if jobs:
                await asyncio.wait_for(jobs[0].Wait(), timeout=2)

    monkeypatch.setattr(product, "NativeImageWorkflow", ControlledProvider)
    monkeypatch.setattr(product, "ScanJob", CapturedJob)
    native_image_runner.run(Run())
    assert LocalModelStore(owned.root).Open() == owned.model and (
        LocalWorkspaceStore(owned.root).Open() == owned.workspace
    ), "Control-only cancellation must preserve original stores without a Save or export."


@pytest.mark.parametrize("cancelled", [False, True])
def test_TerminalNativeCleanupFailureIsNotExternalCancellation(native_image_runner, cancelled):
    """A terminal cleanup child cannot busy-loop or be reported as confirmed native cleanup."""

    original = RuntimeError("controlled original native cleanup error")

    async def Failed():
        """End this actual child task without launching any image, material or process operation."""

        if cancelled:
            raise asyncio.CancelledError

        raise original

    async def Run():
        """Verify exact terminal task truth without another cancellation or replacement attempt."""

        task = asyncio.create_task(Failed())

        with pytest.raises(RuntimeError) as caught:
            await product.SettleNativeImageCleanup(task)

        assert task.done(), "A failed cleanup task must be inspected without repeating the wait."

        if cancelled:
            assert task.cancelled() and "without confirmation" in str(caught.value), (
                "A terminal cancelled child must explicitly refuse cleanup confirmation."
            )

        else:
            assert caught.value is original, "Original native cleanup failure must survive."

    native_image_runner.run(Run())


def test_EarlyFailedSdkSummaryImmediatelyRefusesReadinessWithoutTaskLeaks(authority):
    """Real native policy refusal returns its original failed summary before a worker signal."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()

    async def Run():
        """Race the canonical denied SDK with readiness without waiting for an impossible signal."""

        before = asyncio.all_tasks()
        with pytest.raises(EarlyOperationCompletion) as caught:
            async with OwnedTaskAtReadiness(product.ScanNativeImage(
                authority.root, "native-unit", "actor:unit", selected.selection,
                lambda: ImpactPolicy("denied"), approve_safe_image=True,
                clock=lambda: AT), selected.state.started):
                pytest.fail("A denied native SDK operation cannot supply provider readiness")
        summary = caught.value.result
        assert summary.snapshot.state is JobState.FAILED and summary.ExitCode() == 3, (
            "The barrier must retain the actual authorization-failed SDK summary immediately."
        )
        assert "authorization" in str(caught.value), (
            "Terminal failure must be visible in diagnostics."
        )
        assert asyncio.all_tasks() == before, "Early SDK refusal must settle every owned waiter."

    selected.run(Run())
    assert not selected.state.calls and not selected.state.started.is_set(), (
        "The original authority refusal must start no selected provider or fake readiness."
    )


def test_OriginalPairSupportsSeparateAcknowledgedReportExport(authority):
    """The native SDK reuses existing report owners over the acknowledged durable model."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    output = authority.root.parent / "native-report.json"
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT, report_format="json", report_output=output))
    assert summary.snapshot.state is JobState.COMPLETED and summary.report.status == "completed", (
        "Only the completed durable native pair may supply the separately exported report."
    )
    assert output.is_file() and summary.ExitCode() == 0, (
        "The explicit new report must be published."
    )


def test_ReportFailureDoesNotRewriteCompletedNativeExecution(authority, monkeypatch):
    """A separate report failure retains actual completed scan and confirmed publication truth."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    monkeypatch.setattr(product, "ExportImageReport", lambda *args:
        product.ImageReportOutcome("failed", "json", output_published=True, failure="publication"))
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT, report_format="json", report_output=authority.root.parent / "owned.json"))
    assert summary.snapshot.state is JobState.COMPLETED and summary.ExitCode() == 4, (
        "Separate export failure must not rewrite original completed scan execution facts."
    )
    assert summary.report.output_published and len(summary.captures) == 2, (
        "Confirmed report publication and both actual original captures must remain factual."
    )


def test_RevokedAuthorityAfterVersionRetainsOriginalsAndRefusesScan(authority):
    """A fresh changed scope after acquisition cannot authorize a follow-on selected operation."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()

    def Revoke():
        """Revoke only the current registered test-owned scope after original VERSION runs."""

        store = LocalScopeStore(authority.root)
        current = store.Open("native-unit")
        store.Save(replace(current, authorization=replace(current.authorization,
            state=AuthorizationState.REVOKED)))

    selected.state.after = Revoke
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT))
    assert summary.ExitCode() == 3 and len(selected.state.calls) == 1, (
        "Fresh post-run revocation must remain authorization refusal and stop before SCAN."
    )
    assert len(summary.retained_records) == 3 and summary.model_revision == 0, (
        "Revocation cannot erase acquired exact originals or create successful inventory."
    )


def test_BridgeWrongJobAttachmentRemainsFailureWithVerifiedAcquisition(owned):
    """A same-workspace wrong-job acknowledgement is rejected without hiding an exact original."""

    owned.context.CaptureEvidence = lambda data, role, media, provenance: JobArtifact(
        "job:substituted", owned.context.Spec.workspace_id,
        owned.canonical.Put(data, role, media, provenance))
    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    with pytest.raises(product.EvidenceError, match="attachment differs"):
        bridge.Put(b"original", "stdout", "application/json", owned.provenance)
    assert bridge.publication_uncertain and len(bridge.records) == 1, (
        "Wrong job acknowledgement must fail while independently confirmed original survives."
    )


@pytest.mark.parametrize("media,size", [("text/plain", 1), ("application/json", 4 * 1024**2 + 1)])
def test_BridgeReadRejectsOversizeOrWrongMediaBeforeGenericAllocation(
    owned, monkeypatch, media, size,
):
    """Bounded recovery uses actual role/media ceilings before the generic reader."""

    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    calls = []
    monkeypatch.setattr(LocalEvidenceStore, "Read", lambda *args: calls.append(args))
    reference = EvidenceReference("stdout", "blobs/sha256/" + "a" * 64, "a" * 64, media, size)
    with pytest.raises(ValueError, match="closed role bounds"):
        bridge.Read(reference)
    assert not calls, "Closed media/size refusal must precede eager generic reads."


@pytest.mark.parametrize("boundary", ["model", "workspace"])
def test_FreshAuthorityImmediatelyBeforeEachSuccessfulSaveKeepsFailureAcquisitions(
    authority, monkeypatch, boundary,
):
    """Final revocation refuses success while reference cleanup retains actual committed truth."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()
    normalize = product.ApplyVerifiedNativeTrivyImages
    saveModel = LocalModelStore.Save
    saveWorkspace = LocalWorkspaceStore.Save
    writes = []

    def Revoke():
        """Change the exact current attested scope after the selected successful pair."""

        store = LocalScopeStore(authority.root)
        scope = store.Open("native-unit")
        store.Save(replace(scope, authorization=replace(scope.authorization,
            state=AuthorizationState.REVOKED)))

    def Normalize(*args, **kwargs):
        """Revoke after exact original admission but before the first successful model write."""

        proposal = normalize(*args, **kwargs)
        if boundary == "model":
            Revoke()
        return proposal

    def SaveModel(store, state, *, expected_revision):
        """Revoke only after the already acknowledged model if workspace is the chosen boundary."""

        writes.append("model")
        saved = saveModel(store, state, expected_revision=expected_revision)
        if boundary == "workspace":
            Revoke()
        return saved

    def SaveWorkspace(store, state):
        """Count only an actual original-revision write, including acquisition-only finalization."""

        writes.append("workspace")
        return saveWorkspace(store, state)

    monkeypatch.setattr(product, "ApplyVerifiedNativeTrivyImages", Normalize)
    monkeypatch.setattr(LocalModelStore, "Save", SaveModel)
    monkeypatch.setattr(LocalWorkspaceStore, "Save", SaveWorkspace)
    summary = selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
        selected.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT))
    assert summary.ExitCode() == 3 and summary.snapshot.state is JobState.FAILED, (
        "Fresh revocation at either successful write barrier must refuse native completion."
    )
    assert summary.model_revision == int(boundary == "workspace"), (
        "A model already committed before revocation must not be hidden or rolled back."
    )
    assert writes.count("model") == int(boundary == "workspace"), (
        "No successful model CAS may occur after the current original grant is refused."
    )
    assert writes.count("workspace") == 1 and summary.first_model_update_seconds is None, (
        "One acquisition-only cleanup write must not publish a successful model delta."
    )
    workspace = LocalWorkspaceStore(authority.root).Open()
    assert {item.evidence_id for item in summary.retained_records} <= set(
        workspace.evidence_record_references), "Revocation cannot erase exact acquired originals."


def test_EventSinkFailureAfterDurableSavesDoesNotEraseCommittedState(authority):
    """A presentation exception propagates after owned cleanup and preserves durable originals."""

    selected = authority.collector
    LocalModelStore(authority.root).Create()

    def Present(event):
        """Fail only when the already acknowledged model transition reaches the original sink."""

        if event.kind is product.JobEventKind.MODEL_DELTA:
            raise RuntimeError("owned-event-sink-failure")

    with pytest.raises(RuntimeError, match="owned-event-sink-failure"):
        selected.run(product.ScanNativeImage(authority.root, "native-unit", "actor:unit",
            selected.selection, lambda: authority.context.policy, approve_safe_image=True,
            clock=lambda: AT, on_event=Present))
    assert LocalModelStore(authority.root).Open().revision == 1, (
        "Presentation failure cannot invent a rollback of the acknowledged original model."
    )
    assert len(LocalWorkspaceStore(authority.root).Open().evidence_record_references) == 6, (
        "Both acknowledged original captures must remain referenced after presentation failure."
    )


def test_BridgeRefusesReplacingAnOriginalRoleBeforeAnotherPublication(owned):
    """A complete native pair has one immutable record per original role, without replacement."""

    bridge = product.NativeJobEvidenceStore(owned.context, owned.canonical.root)
    first = bridge.Put(b"first-original", "stdout", "application/json", owned.provenance)
    calls = []
    owned.context.CaptureEvidence = lambda *args: calls.append(args)
    with pytest.raises(ValueError, match="replace an original"):
        bridge.Put(b"replacement", "stdout", "application/json", owned.provenance)
    assert not calls and tuple(bridge.records.values()) == (first,), (
        "A replacement role must not be published or substituted for the original acquisition."
    )


@pytest.mark.parametrize("kind", ("manifest", "untyped"))
def test_SelectedConfigExpectationRejectsNonconfigIntent(kind):
    """An optional correlation pin cannot broaden to manifest or untyped identity semantics."""

    candidate = ImageIdentity("sha256:" + "1" * 64, "manifest") if kind == "manifest" else (
        "sha256:" + "1" * 64)
    with pytest.raises(ValueError, match="exact config identity"):
        product.NativeImageAdmissionIntent(candidate)


def test_SelectedConfigExpectationIsBoundToImmutablePlan():
    """Approval intent carries the selected config even when no model asset exists yet."""

    identity = ImageIdentity("sha256:" + "1" * 64)
    intent = product.NativeImageAdmissionIntent(identity)
    manifest = ArtifactManifest(ArtifactProfile.IMAGE, ArtifactRole.INPUT,
        (ArtifactFile("image.tar", 1, "2" * 64),))
    plan = product.NativeImageScanPlan(manifest, "material-preview", 30,
                                      admission_intent=intent)
    assert plan.ToDict()["expected_image_identity"] == identity.digest, (
        "The immutable descriptive plan must expose the independently selected config pin."
    )
    with pytest.raises(AttributeError):
        intent.expected_image_identity = None


@pytest.fixture(name="dockerImageUse")
def DockerImageUse(authority):
    """Save one authentic inert scan receipt and an acknowledged Docker runtime original."""

    summary = RunNativeWithCompletion(authority)
    receipt = summary.completion_record_reference
    assert summary.snapshot.state is JobState.COMPLETED and receipt is not None, summary.ToDict()
    image = ImageIdentity(json.loads(summary.captures[1].outcome.stdout)["Metadata"]["ImageID"])
    root = authority.root
    modelStore = LocalModelStore(root)
    model = modelStore.Open()
    LocalScopeStore(root).Create(ScopeSnapshot("owned", model.workspace_id))
    hostProvenance = ModelProvenance("synthetic.host", "run:host", AT.isoformat(),
                                    "scope:owned", "host:owned")
    host = SecurityObject(ObjectIdentity(model.workspace_id, ObjectKind.HOST, "192.0.2.1"), {},
                          (hostProvenance,))
    proposed, _ = model.Apply(objects=(host,))
    modelStore.Save(proposed, expected_revision=model.revision)
    otherImage = ImageIdentity("sha256:" + "e" * 64)
    payload = [
        {"Id": "b" * 64, "Image": image.digest, "Name": "INERT_PRIVATE_NAME",
         "State": {"Running": True, "Status": "running", "Health": {"Status": "healthy"}}},
        {"Id": "c" * 64, "Image": otherImage.digest},
        {"Id": "a" * 64, "Image": image.digest},
    ]
    source = root / "docker-inspect.json"
    source.write_bytes(CanonicalModelJson(payload))
    evidence = LocalEvidenceStore(root / "evidence")
    context = root, proposed, host, evidence, source
    status, imported = Run(Arguments(context), clock=lambda: AT + timedelta(seconds=1))
    assert status == 0 and imported["workspace_commit"] == "confirmed", imported
    record = evidence.Get(imported["evidence_id"])

    return SimpleNamespace(root=root, modelStore=modelStore, context=context, image=image,
        otherImage=otherImage, receipt=receipt, record=record, payload=payload)


def test_ExactDockerScanCorrelationPreservesOriginalSourceOrderAndStateAfterRelocation(
    dockerImageUse, authority, monkeypatch,
):
    """Historic originals survive later state and relocation under live-access tripwires."""

    selected = dockerImageUse
    root, _, host, evidence, source = selected.context
    laterReport = {**selected.payload[0], "State": {"Running": False, "Status": "exited"}}
    source.write_bytes(CanonicalModelJson([laterReport]))
    status, later = Run(Arguments(selected.context), clock=lambda: AT + timedelta(seconds=2))
    assert status == 0, f"Later original failed to update the reported container state: {later}"
    source.unlink()
    archive = root / authority.collector.selection.archive
    archive.unlink()
    authority.collector.selection.executable.unlink()
    laterRecord = evidence.Get(later["evidence_id"])
    (evidence.root / laterRecord.reference.locator).unlink()
    relocated = root.with_name("relocated-docker-correlation")
    root.rename(relocated)
    workspace = LocalWorkspaceStore(relocated).Open()
    model = LocalModelStore(relocated).Open()
    before = {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}

    def Refuse(*args, **kwargs):
        """Reject attempts to connect, launch or write during an offline projection."""

        raise AssertionError("Docker scan correlation attempted network, execution or persistence")

    with monkeypatch.context() as guard:
        guard.setattr(socket, "socket", Refuse)
        guard.setattr(socket, "create_connection", Refuse)
        guard.setattr(subprocess, "Popen", Refuse)
        guard.setattr(LocalWorkspaceStore, "Save", Refuse)
        guard.setattr(LocalModelStore, "Save", Refuse)
        guard.setattr(LocalEvidenceStore, "Put", Refuse)
        view = dockerView.ViewRetainedDockerImageUse(relocated, selected.record.evidence_id,
                                                   selected.receipt, selected.image)
        assert view == dockerView.ViewRetainedDockerImageUse(relocated, selected.record.evidence_id,
            selected.receipt, selected.image), "Relocated original selection was nondeterministic"

    sourceFact = next(item for item in model.observations if item.kind == "runtime-import-source"
                      and item.attributes["evidence_id"] == selected.record.evidence_id)
    objects = {item.attributes.get("container_id"): item for item in model.objects}
    first = objects["b" * 64]
    last = objects["a" * 64]
    imageReference = selected.image.Object(workspace.workspace_id).Reference()
    edges = {(item.source_reference, item.target_reference): item.Reference()
             for item in model.relations}
    expected = [
        {"source_index": index, "container_reference": item.Reference(),
         "host_containment_relation_reference": edges[host.Reference(), item.Reference()],
         "image_use_relation_reference": edges[imageReference, item.Reference()],
         "reported_running": running, "reported_status": status, "reported_health": health}
        for index, item, running, status, health in (
            (0, first, True, "running", "healthy"), (2, last, None, None, None),
        )
    ]
    assert first.attributes["reported_status"] == "exited", "Current status fixture did not change"
    assert view["containers"] == expected, "View lost exact source positions or historical state"
    assert view == {
        "schema_version": 1, "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision, "model_revision": model.revision,
        "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
        "image_reference": imageReference, "image_config_id": selected.image.digest,
        "inspect_record_reference": selected.record.evidence_id,
        "inspect_source_sha256": selected.record.reference.sha256,
        "inspect_source_observation_reference": sourceFact.Reference(),
        "inspect_host_reference": host.Reference(),
        "scan_completion_record_reference": selected.receipt,
        "containers": expected,
    }, "View omitted exact original evidence or current saved basis pins"
    assert b"INERT_PRIVATE_NAME" not in CanonicalModelJson(view), "View exposed a raw source field"
    assert before == {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}, (
        "Offline original verification changed saved owner bytes"
    )


def test_DockerScanCorrelationRequiresSelectedConfigAndOriginalManifest(dockerImageUse):
    """Scan selection, raw bytes and equal-content independent acquisitions are distinct pins."""

    selected = dockerImageUse
    root, _, _, evidence, source = selected.context
    record = selected.record
    imageCases = [(ImageIdentity(selected.image.digest, "manifest"), "exact selected config image"),
                  (selected.otherImage, "scan completion differs")]

    for image, failure in imageCases:
        with pytest.raises(ValueError, match=failure):
            dockerView.ViewRetainedDockerImageUse(root, record.evidence_id, selected.receipt, image)

    raw = evidence.Read(record.reference)
    unacknowledged = evidence.Put(raw, "docker-inspect", "application/json",
        replace(record.provenance, started_at=AT.isoformat()))
    assert unacknowledged.evidence_id != record.evidence_id, "Different manifest IDs collapsed"

    with pytest.raises(ValueError, match="manifest is absent"):
        dockerView.ViewRetainedDockerImageUse(root, unacknowledged.evidence_id, selected.receipt,
                                             selected.image)

    originalPath = evidence.root / record.reference.locator
    originalPath.write_bytes(raw.replace(b"INERT", b"ALTER"))
    with pytest.raises(EvidenceError, match="digest or length"):
        dockerView.ViewRetainedDockerImageUse(root, record.evidence_id, selected.receipt,
                                             selected.image)

    originalPath.write_bytes(raw)
    status, acknowledged = Run(Arguments(selected.context, evidence_id=unacknowledged.evidence_id))
    assert status == 0, f"Second equal-content manifest was not acknowledged: {acknowledged}"
    view = dockerView.ViewRetainedDockerImageUse(root, unacknowledged.evidence_id,
                                               selected.receipt, selected.image)
    assert view["inspect_record_reference"] == unacknowledged.evidence_id, (
        "Projection silently substituted another acknowledged manifest with the same raw bytes"
    )
    moved = {**selected.payload[0], "Image": selected.otherImage.digest}
    source.write_bytes(CanonicalModelJson([moved]))
    status, other = Run(Arguments(selected.context), clock=lambda: AT + timedelta(seconds=2))
    assert status == 0, f"Independent no-match original was not acknowledged: {other}"

    with pytest.raises(ValueError, match="original has no occurrence"):
        dockerView.ViewRetainedDockerImageUse(root, other["evidence_id"], selected.receipt,
                                             selected.image)

    with pytest.raises(ValueError, match="lacks exact saved object membership"):
        dockerView.ViewRetainedDockerImageUse(root, record.evidence_id, selected.receipt,
                                             selected.image)


def test_DockerScanCorrelationRequiresExactSavedSourceAndCanonicalMembership(dockerImageUse):
    """Existing graph associations never substitute for exact selected owner facts."""

    selected = dockerImageUse
    model = selected.modelStore.Open()
    workspaceStore = LocalWorkspaceStore(selected.root)
    workspace = workspaceStore.Open()
    sourceFact = next(item for item in model.observations if item.kind == "runtime-import-source")
    container = next(item for item in model.objects
                     if item.attributes.get("container_id") == "b" * 64)
    association = next(item for item in model.relations
                       if item.target_reference == container.Reference()
                       and item.attributes.get("association") == "configured-image-use")
    wrongSource = replace(sourceFact, provenance=replace(sourceFact.provenance,
                                                         observed_at=AT.isoformat()))
    otherProvenance = replace(sourceFact.provenance, run_reference="run:other")
    wrongAssociation = replace(association, provenance=(otherProvenance,))
    patches = [
        ({"observations": tuple(item for item in model.observations if item != sourceFact)},
         "requires one saved source observation"),
        ({"observations": tuple(wrongSource if item == sourceFact else item
                               for item in model.observations)}, "differs from original custody"),
        ({"relations": tuple(wrongAssociation if item == association else item
                             for item in model.relations)},
         "lacks exact saved relation membership"),
        ({"observations": tuple(item for item in model.observations
                                if item.subject_reference != association.Reference())},
         "lacks exact saved source observations"),
    ]
    revision = model.revision

    for fields, failure in patches:
        saved = selected.modelStore.Save(replace(model, revision=revision + 1, **fields),
                                         expected_revision=revision)
        revision = saved.revision

        with pytest.raises(ValueError, match=failure):
            dockerView.ViewRetainedDockerImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, selected.image)

    selected.modelStore.Save(replace(model, revision=revision + 1), expected_revision=revision)
    reference = selected.record.reference
    alias = replace(reference, role="other")
    withoutOriginal = tuple(item for item in workspace.evidence_references if item != reference)
    ownerCases = [((*withoutOriginal, alias), "differs from its saved workspace"),
                  ((*workspace.evidence_references, alias), "raw reference has a saved alias")]

    for references, failure in ownerCases:
        workspaceStore.Save(replace(workspaceStore.Open(), evidence_references=references))

        with pytest.raises(ValueError, match=failure):
            dockerView.ViewRetainedDockerImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, selected.image)


def test_DockerScanCorrelationRejectsAnObservedFinalBasisChange(dockerImageUse, monkeypatch):
    """A cooperating owner advancing after receipt verification invalidates the projection."""

    selected = dockerImageUse
    original = dockerView.VerifyNativeImageScanCompletion

    def VerifyAndSave(root, receipt):
        """Advance exactly one real owner after the unchanged receipt verifier succeeds."""

        verified = original(root, receipt)

        if owner == "workspace":
            store = LocalWorkspaceStore(root)
            store.Save(store.Open())

        else:
            state = selected.modelStore.Open()
            selected.modelStore.Save(replace(state, revision=state.revision + 1),
                                     expected_revision=state.revision)

        return verified

    monkeypatch.setattr(dockerView, "VerifyNativeImageScanCompletion", VerifyAndSave)

    for owner in ("workspace", "model"):
        with pytest.raises(ValueError, match="saved basis changed"):
            dockerView.ViewRetainedDockerImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, selected.image)
