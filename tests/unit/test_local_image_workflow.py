# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Actual local-export orchestration over explicitly inert command results and socket metadata."""

import asyncio
import hashlib
import json
import shutil
import tarfile
from dataclasses import replace
from pathlib import Path

import pytest

from fuzzy1337 import local_image_workflow as product
from fuzzy1337.adapters import ExecutionState
from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.image_layer_view import ViewRetainedImageFiles
from fuzzy1337.jobs import JobFailureCode, JobState
from fuzzy1337.model import LocalModelStore
from fuzzy1337.scope import AuthorizationState, LocalScopeStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.unit.test_local_image_archive import CONFIG_ID, OriginalArchive, TarBytes
from tests.unit.test_local_image_material import SelectedMaterial as SelectedMaterial
from tests.unit.test_local_image_policy import NOW, InertResult
from tests.unit.test_local_image_policy import OriginalOperation as OriginalOperation


@pytest.fixture(scope="module")
def export_runner():
    """Create event-loop resources before the unchanged per-test networking refusal guard."""

    with asyncio.Runner() as runner:
        runner.get_loop()
        yield runner


@pytest.fixture(name="export_case")
def ExportCase(original_operation, monkeypatch):
    """Keep actual policy, evidence, workspace and executor-entry checks, replacing process only."""

    _, prepared, context = original_operation
    selection = prepared.observer.selection
    calls = []
    control = {"failure": None}

    async def Execute(self, request, **options):
        """Supply clearly inert command results after the actual mandatory prelaunch callback."""

        assert options["own_descendants"] is True, (
            "The product must request the accepted Linux descendant cleanup boundary."
        )
        options["pre_launch"](request)
        operation = request.invocation.request.parameters["operation"]
        calls.append(operation)
        raw = control.get("archive", OriginalArchive()) if operation == "export" else json.dumps(
            {"Os": "linux", "Id": control.get("config", CONFIG_ID)}).encode()
        if control["failure"] == "missing" and operation == "inspect":
            return InertResult(b"missing local image", state=ExecutionState.FAILED, code=1)
        if control["failure"] == "reassigned" and operation == "recheck":
            raw = json.dumps({"Os": "linux", "Id": "sha256:" + "a" * 64}).encode()
        if control["failure"] == "malformed" and operation == "export":
            raw = b"not a Docker-save archive"
        if control["failure"] == "revoked" and operation == "export":
            store = LocalScopeStore(selection.workspace_root)
            original = store.Open(context.scope.scope_id)
            store.Save(replace(original, authorization=replace(original.authorization,
                state=AuthorizationState.REVOKED)))
        if control["failure"] == "cancelled" and operation == "export":
            options["cancellation"].set()
        return InertResult(raw)

    monkeypatch.setattr(product.LocalExecutor, "Execute", Execute)
    return selection, context, calls, control


def RunExport(export_runner, case, **kwargs):
    """Run the real product API against one exact explicitly approved inert fixture."""

    selection, context, _, _ = case
    return export_runner.run(product.ExportLocalImage(selection, context.scope.scope_id,
        context.owner_ref, lambda: context.policy, approve_local_image=True,
        clock=lambda: NOW, **kwargs))


def test_ExportPublishesSeparateArchivePinPreservingModelAndEvidence(export_runner, export_case):
    """Three original commands produce an archive, never an implicit scope or model scan."""

    selection, context, calls, _ = export_case
    root = selection.workspace_root
    before = LocalWorkspaceStore(root).Open()
    model = LocalModelStore(root).Open()
    summary = RunExport(export_runner, export_case)
    assert summary.snapshot.state is JobState.COMPLETED and summary.workspace_acknowledged, (
        "A completed export must have a confirmed original workspace CAS acknowledgement."
    )
    assert calls == ["inspect", "export", "recheck"], (
        "One local reference must resolve, save by immutable config ID and recheck once."
    )
    assert summary.archive_pin is not None and summary.archive_pin.image_config_id == CONFIG_ID, (
        "The returned selected config must match actual retained archive config bytes."
    )
    assert (root / summary.archive_relative_path).read_bytes() == OriginalArchive(), (
        "The separately scoped archive must preserve the complete original stdout bytes."
    )
    after = LocalWorkspaceStore(root).Open()
    assert after.revision == before.revision + 1 and LocalModelStore(root).Open() == model, (
        "Export must preserve the model and acknowledge one workspace metadata transition."
    )
    assert len(summary.snapshot.artifacts) == 9 and len(after.evidence_record_references) == 9, (
        "Each actual command must retain original stdout, stderr and receipt before acceptance."
    )
    store = LocalEvidenceStore(root / "evidence")
    assert summary.completion_record_reference is None and len(
        tuple((store.root / "records").glob("*.json"))
    ) == 9, "The default SDK invocation must retain only the nine original acquisition records."

    for artifact in summary.snapshot.artifacts:
        assert store.Get(artifact.evidence.evidence_id) == artifact.evidence, (
            "Every original job artifact must reopen with its unchanged canonical evidence ID."
        )
    scope = LocalScopeStore(root).Open(context.scope.scope_id)
    assert scope.targets == (selection.Target(),), (
        "An export must never silently register or authorize the produced archive target."
    )
    rendered = summary.ToDict()
    assert rendered["archive_scan_requires_separate_scope"] is True and (
        rendered["archive_sha256"] != CONFIG_ID.removeprefix("sha256:")
    ), "Archive byte identity and selected config identity must remain separate."


def test_ReplayVerifiesAcceptedExportAfterRelocation(export_runner, export_case, tmp_path):
    """Offline replay uses retained evidence after original paths and archive are removed."""

    selection, _, _, _ = export_case
    root = selection.workspace_root
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    reference = summary.completion_record_reference
    assert reference is not None and reference not in (
        summary.ToDict()["evidence_record_references"]
    ), "The optional SDK completion ID is separate from the original acquisition list."
    assert "completion_record_reference" not in summary.ToDict(), (
        "The legacy JSON summary must keep its exact field contract."
    )
    (root / summary.archive_relative_path).unlink()
    relocated = tmp_path / "relocated"
    shutil.move(root, relocated)
    workspace = LocalWorkspaceStore(relocated)
    original = workspace.Open()
    workspace.Save(original)
    saved = workspace.Open()
    model = LocalModelStore(relocated).Open()
    replay = product.VerifyLocalImageExportCompletion(relocated, reference)
    assert replay.pin == summary.archive_pin and replay.archive_stdout == OriginalArchive(), (
        "Relocated replay must reconstruct the exact acknowledged archive and config pin."
    )
    assert replay.job_reference == summary.snapshot.spec.job_id, (
        "Replay must reopen only the original job."
    )
    assert replay.target_reference == selection.Target().Reference(), (
        "Replay must preserve the exact selected source target."
    )
    assert replay.operation_records == tuple(
        artifact.evidence for artifact in summary.snapshot.artifacts
    ), "Replay must return all nine originals in operation and role order."
    assert replay.workspace_revision == original.revision, (
        "Replay must report the original acknowledged revision."
    )
    assert workspace.Open() == saved and LocalModelStore(relocated).Open() == model, (
        "Offline verification must preserve saved workspace and model state."
    )


def test_FileViewAttributesVisibleMembersFromTheRelocatedExport(
    export_runner, export_case, tmp_path, monkeypatch,
):
    """Consume a real completion receipt and an independently authored two-layer archive."""

    selection, _, _, control = export_case
    base = TarBytes((
        ("app.txt", b"base", tarfile.REGTYPE),
        ("base.txt", b"base only", tarfile.REGTYPE),
        ("retired.txt", b"deleted", tarfile.REGTYPE),
    ))
    top = TarBytes((
        ("app.txt", b"updated", tarfile.REGTYPE),
        (".wh.retired.txt", b"", tarfile.REGTYPE),
    ))
    diffIds = tuple("sha256:" + hashlib.sha256(raw).hexdigest() for raw in (base, top))
    configuration = json.dumps({"os": "linux", "rootfs": {
        "type": "layers", "diff_ids": diffIds,
    }}).encode()
    archive = OriginalArchive(
        configuration,
        json.dumps([{"Config": "config.json", "Layers": ["base.tar", "top.tar"]}]).encode(),
        (("top.tar", top, tarfile.REGTYPE), ("base.tar", base, tarfile.REGTYPE)),
    )
    control["archive"] = archive
    control["config"] = "sha256:" + hashlib.sha256(configuration).hexdigest()
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    reference = summary.completion_record_reference
    assert reference is not None, "The layer view requires the actual acknowledged export."

    root = selection.workspace_root
    (root / summary.archive_relative_path).unlink()
    relocated = tmp_path / "layer-workspace"
    shutil.move(root, relocated)
    original = LocalWorkspaceStore(relocated).Open()
    model = LocalModelStore(relocated).Open()

    def RefuseWrites(*arguments, **options):
        """Tripwire every saved owner used by the read-only projection."""

        pytest.fail("A retained layer view attempted to write workspace, model or evidence data")

    monkeypatch.setattr(LocalWorkspaceStore, "Save", RefuseWrites)
    monkeypatch.setattr(LocalModelStore, "Save", RefuseWrites)
    monkeypatch.setattr(LocalEvidenceStore, "Put", RefuseWrites)
    paths = ("app.txt", "base.txt", "retired.txt", "/app.txt")
    result = ViewRetainedImageFiles(relocated, reference, paths)
    assert result["layers"] == [
        {"ordinal": 0, "diff_id": diffIds[0]},
        {"ordinal": 1, "diff_id": diffIds[1]},
    ], "The manifest order must take precedence over archive member order."
    assert result["files"] == [
        {"selection_index": 0, "status": "verified", "reason": None, "supplier": {
            "layer_ordinal": 1, "diff_id": diffIds[1], "member_index": 0}},
        {"selection_index": 1, "status": "verified", "reason": None, "supplier": {
            "layer_ordinal": 0, "diff_id": diffIds[0], "member_index": 1}},
        {"selection_index": 2, "status": "unknown", "reason": "file-not-visible", "supplier": None},
        {"selection_index": 3, "status": "unknown", "reason": "unsupported-path", "supplier": None},
    ], "Only ordinary files visible in the complete layer stack supply attribution."
    assert result["archive_sha256"] == hashlib.sha256(archive).hexdigest() and (
        result["image_config_id"] == control["config"]
    ), "The view must bind the separate verified archive and config identities."
    assert result["completion_record_reference"] == reference and (
        result["export_workspace_revision"] == original.revision
    ), "The view must retain its original verified workspace evidence basis."
    assert ViewRetainedImageFiles(relocated, reference, paths) == result, (
        "Repeating the same read-only query must produce deterministic attribution."
    )
    assert LocalWorkspaceStore(relocated).Open() == original and (
        LocalModelStore(relocated).Open() == model
    ), "File attribution must leave saved owners byte-compatible."

    with pytest.raises(ValueError, match="1..4096"):
        ViewRetainedImageFiles(relocated, reference, ())

    with pytest.raises((EvidenceError, ValueError)):
        ViewRetainedImageFiles(relocated, "evidence:" + "a" * 64, paths)


@pytest.mark.parametrize("tamper", (
    "proof", "archive", "cross-run", "cross-job", "reordered", "unlinked", "wrong-pin",
))
def test_ReplayRefusesChangedCompletionOrAcquisitions(
    export_runner, export_case, tamper,
):
    """Replay refuses corruption and newly addressed receipts with inconsistent ownership."""

    selection, _, _, _ = export_case
    root = selection.workspace_root
    first = RunExport(export_runner, export_case, retainCompletion=True)
    reference = first.completion_record_reference
    assert reference is not None, (
        "Only the explicitly retained completion ID can select replay."
    )
    store = LocalEvidenceStore(root / "evidence")
    receipt = store.Get(reference)

    if tamper in ("proof", "archive"):
        archive = first.snapshot.artifacts[3].evidence.reference
        raw = receipt.reference if tamper == "proof" else archive
        (store.root / raw.locator).write_bytes(b"changed")

    elif tamper == "unlinked":
        workspace = LocalWorkspaceStore(root)
        state = workspace.Open()
        workspace.Save(replace(state, evidence_record_references=()))

    else:
        statement = json.loads(store.Read(receipt.reference))
        original = statement["operation_record_references"]

        if tamper == "cross-run":
            other = RunExport(export_runner, export_case, retainCompletion=True)
            original[0] = other.snapshot.artifacts[0].evidence.evidence_id

        elif tamper == "cross-job":
            other = RunExport(export_runner, export_case, retainCompletion=True)
            statement["job_reference"] = other.snapshot.spec.job_id

        elif tamper == "wrong-pin":
            statement["pin"]["archive_sha256"] = "a" * 64

        else:
            original[:3], original[3:6] = original[3:6], original[:3]

        reference = store.Put(product.SerializeContract(statement).encode(), receipt.reference.role,
            receipt.reference.media_type, receipt.provenance).evidence_id

    with pytest.raises((ValueError, EvidenceError)):
        product.VerifyLocalImageExportCompletion(root, reference)


@pytest.mark.parametrize("afterWrite", (False, True), ids=("refused-write", "lost-ack"))
def test_CompletionProofStorageFailureKeepsOriginalSuccess(
    export_runner, export_case, monkeypatch, afterWrite,
):
    """A separate receipt storage error cannot claim replay eligibility or undo the export."""

    original = LocalEvidenceStore.Put
    selection, _, _, _ = export_case

    def Put(store, raw, role, mediaType, provenance):
        """Refuse only the optional terminal evidence record."""

        if role == "local-image-export-completion":
            if afterWrite:
                original(store, raw, role, mediaType, provenance)

            raise EvidenceError("inert proof storage error")

        return original(store, raw, role, mediaType, provenance)

    monkeypatch.setattr(LocalEvidenceStore, "Put", Put)
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert summary.ExitCode() == 0 and summary.archive_pin is not None, (
        "Storage failure in the separate completion evidence must preserve export success."
    )
    assert summary.completion_record_reference is None, (
        "No unconfirmed export completion is eligible for replay."
    )
    records = selection.workspace_root / "evidence" / "records"
    assert len(tuple(records.glob("*.json"))) == 9 + int(afterWrite), (
        "The evidence-write failure must exercise its intended persisted boundary."
    )


def test_RelocatedCompleteCapturesCannotReplaceLostWorkspaceAcknowledgement(
    export_runner, export_case, monkeypatch, tmp_path,
):
    """A valid archive and durable acquisition links survive a lost ACK without a receipt."""

    selection, _, _, _ = export_case
    original = LocalWorkspaceStore.Save

    def LoseAcknowledgement(store, proposal):
        """Commit the real metadata and then lose the original return."""

        original(store, proposal)
        raise OSError("inert lost workspace acknowledgement")

    monkeypatch.setattr(LocalWorkspaceStore, "Save", LoseAcknowledgement)
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert summary.snapshot.state is JobState.FAILED and len(summary.snapshot.artifacts) == 9, (
        "The full original captures do not acknowledge workspace completion."
    )
    assert not summary.workspace_acknowledged and summary.completion_record_reference is None, (
        "A lost original acknowledgement must withhold the terminal completion evidence."
    )
    root = selection.workspace_root
    archive = next(root.glob("local-image-export-*/image.tar"))
    assert archive.read_bytes() == OriginalArchive(), (
        "The failed run must have left a real complete archive for this regression."
    )
    archive.unlink()
    relocated = tmp_path / "failed-relocated"
    shutil.move(root, relocated)
    store = LocalEvidenceStore(relocated / "evidence")
    workspace = LocalWorkspaceStore(relocated).Open()
    assert len(workspace.evidence_record_references) == 9, (
        "Relocation must retain all nine linked original records of this failed run."
    )
    assert len(tuple((store.root / "records").glob("*.json"))) == 9, (
        "No completion manifest may exist in the relocated failed run."
    )
    for identity in workspace.evidence_record_references:
        store.Get(identity)

    finalCommand = summary.snapshot.artifacts[-1].evidence.evidence_id
    with pytest.raises(ValueError, match="role or byte budget"):
        product.VerifyLocalImageExportCompletion(relocated, finalCommand)


def test_CancelledExportAfterAcknowledgementCannotPublishCompletion(
    export_runner, export_case, monkeypatch,
):
    """Terminal cancellation prevents a receipt even after archive and workspace publication."""

    original = product.LocalImageExportWorkflow.Persist

    def Persist(workflow, context, validate=None):
        """Set the owning cancellation signal after the actual successful metadata readback."""

        original(workflow, context, validate)

        if validate is not None:
            context.Cancellation.set()

    monkeypatch.setattr(product.LocalImageExportWorkflow, "Persist", Persist)
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert summary.snapshot.state is JobState.CANCELLED and summary.workspace_acknowledged, (
        "The test requires cancellation after the actual successful workspace readback."
    )
    assert summary.archive_pin is None and summary.completion_record_reference is None, (
        "An acknowledged workspace alone cannot turn a cancelled job into a completed export."
    )


@pytest.mark.parametrize("selected_material", [True], indirect=True, ids=["portable-posix-model"])
def test_PortableLogicalExportPreservesOriginalStateAndAuthority(export_runner, export_case):
    """Declared mode/fsync projections exercise orchestration without a socket or process claim."""

    selection, _, commands, _ = export_case
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert summary.ExitCode() == 0 and commands == ["inspect", "export", "recheck"], (
        "Portable logical projections must still traverse the actual original authority owner."
    )
    saved = LocalWorkspaceStore(selection.workspace_root).Open()
    assert len(saved.evidence_record_references) == 9, (
        "Portable logical publication must retain the same nine acknowledged original acquisitions."
    )


@pytest.mark.parametrize("failure,expected_calls", (
    ("missing", ["inspect"]),
    ("malformed", ["inspect", "export"]),
    ("reassigned", ["inspect", "export", "recheck"]),
    ("revoked", ["inspect", "export"]),
    ("cancelled", ["inspect", "export"]),
))
def test_FailedExportRetainsOriginalEvidenceWithoutAcceptedArchive(
    export_runner, export_case, failure, expected_calls,
):
    """Failed interpretation, authority or cancellation keeps original acquisitions explicit."""

    selection, _, calls, control = export_case
    control["failure"] = failure
    before = LocalModelStore(selection.workspace_root).Open()
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert summary.snapshot.state in {JobState.FAILED, JobState.CANCELLED}, (
        "A refused phase must not become a completed local export."
    )
    assert calls == expected_calls and summary.archive_pin is None and (
        summary.archive_relative_path is None
    ), "Refused original phases must stop forward work and expose no accepted archive."
    assert len(summary.snapshot.artifacts) == len(calls) * 3 and (
        LocalModelStore(selection.workspace_root).Open() == before
    ), "Actual failed-command evidence must survive without any model mutation."
    assert summary.workspace_acknowledged, "Failed-job evidence CAS must report its actual result."
    assert summary.completion_record_reference is None, (
        "No unconfirmed export completion is eligible for replay."
    )


def test_ExportApprovalRefusesBeforeSelectedReads(export_runner, export_case, monkeypatch):
    """Neither descriptor planning nor an absent opt-in may start material observation."""

    selection, context, calls, _ = export_case

    def Unexpected(*args):
        """Detect an unauthorized selected-material read without running any command."""

        pytest.fail("Unapproved local export must not observe selected material")

    monkeypatch.setattr(product.LocalImageMaterialObserver, "Observe", Unexpected)
    plan = product.PlanLocalImageExport(selection).ToDict()
    assert plan["execution_authorized"] is False, (
        "Pure planning must never issue execution authority."
    )
    with pytest.raises(ValueError, match="explicit approval"):
        export_runner.run(product.ExportLocalImage(selection, context.scope.scope_id,
            context.owner_ref, lambda: context.policy))
    assert calls == [], "Absent explicit approval must never enter the executor."


def test_ArchiveNoClobberPreservesPreexistingBytes(export_runner, export_case, monkeypatch):
    """An existing destination denies completion and retains its original caller bytes."""

    selection, _, _, _ = export_case
    original = Path.open

    def Open(path, mode="r", *args, **kwargs):
        """Create a competing archive immediately before the private config setup returns."""

        stream = original(path, mode, *args, **kwargs)
        if path.name == "config.json" and mode == "xb":
            archive = path.parent.parent.parent / "image.tar"
            with original(archive, "xb") as owned:
                owned.write(b"preexisting caller bytes")
        return stream

    monkeypatch.setattr(Path, "open", Open)
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    archives = tuple(selection.workspace_root.glob("local-image-export-*/image.tar"))
    assert summary.snapshot.state is JobState.FAILED and summary.archive_pin is None, (
        "An existing archive destination must deny accepted publication."
    )
    assert len(archives) == 1 and archives[0].read_bytes() == b"preexisting caller bytes", (
        "Exclusive archive publication must never replace existing caller content."
    )


@pytest.mark.parametrize("boundary", ("claim", "scope", "archive", "acknowledgement"))
def test_FinalPublicationRefusalsDoNotExposeAcceptedPins(
    export_runner, export_case, monkeypatch, boundary,
):
    """Original completed results cannot bypass final custody, authority, bytes or CAS truth."""

    selection, context, calls, _ = export_case
    original = product.ValidateCompletedLocalExport
    save = LocalWorkspaceStore.Save
    checks = []

    def Validate(*args, **kwargs):
        """Change one controlled final boundary before delegating every actual original check."""

        checks.append(True)
        if len(checks) == 1 and boundary == "claim":
            path = next((selection.workspace_root / "local-image-export-claims").glob(
                "*.launch.json"))
            path.unlink()
        if len(checks) == 1 and boundary == "scope":
            store = LocalScopeStore(selection.workspace_root)
            prior = store.Open(context.scope.scope_id)
            store.Save(replace(prior, authorization=replace(prior.authorization,
                state=AuthorizationState.REVOKED)))
        if len(checks) == 2 and boundary == "archive":
            archive = next(selection.workspace_root.glob("local-image-export-*/image.tar"))
            archive.write_bytes(b"changed after complete export")
        return original(*args, **kwargs)

    def Save(store, state):
        """Simulate one uncertain acknowledgement after the actual immutable workspace save."""

        result = save(store, state)
        if boundary == "acknowledgement":
            raise OSError("Explicit inert uncertain CAS acknowledgement")
        return result

    monkeypatch.setattr(product, "ValidateCompletedLocalExport", Validate)
    monkeypatch.setattr(LocalWorkspaceStore, "Save", Save)
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert calls == ["inspect", "export", "recheck"] and (
        summary.snapshot.state is JobState.FAILED
    ), (
        "Final publication alone was changed; all original acquisitions must remain factual."
    )
    assert summary.archive_pin is None and summary.archive_relative_path is None and (
        len(summary.snapshot.artifacts) == 9
    ), "A final refusal must preserve original evidence while withholding accepted archive claims."
    assert summary.completion_record_reference is None, (
        "No unconfirmed export completion is eligible for replay."
    )
    if boundary == "acknowledgement":
        assert not summary.workspace_acknowledged, (
            "An uncertain save response must never be upgraded to a confirmed acknowledgement."
        )


@pytest.mark.parametrize("failure", ("suppressed", "wrong-write", "lost-ack", "stale-ack",
                                     "wrong-ack", "untyped-ack"))
def test_ExactWorkspaceAcknowledgementRequiresTheOriginalProposalAndRevision(
    export_runner, export_case, monkeypatch, failure,
):
    """Unconfirmed saves cannot publish successful archive acknowledgements."""

    selection, _, commands, _ = export_case
    root = selection.workspace_root
    before = LocalWorkspaceStore(root).Open()
    model = LocalModelStore(root).Open()
    originalSave = LocalWorkspaceStore.Save
    writes = []

    class EqualityImpostor:
        """An explicitly untyped inert return value cannot supply a storage acknowledgement."""

        def __eq__(self, other):
            """Model a permissive equality response without claiming any actual saved state."""

            return True

    def Save(store, proposal):
        """Change one actual save/return boundary while retaining factual partial-write state."""

        writes.append(proposal)

        if failure == "suppressed":
            return store.Open()

        if failure == "wrong-write":
            return originalSave(store, replace(proposal, evidence_references=(),
                evidence_record_references=(), scope_references=(), job_references=()))

        saved = originalSave(store, proposal)

        if failure == "lost-ack":
            return None

        if failure == "stale-ack":
            return before

        if failure == "wrong-ack":
            return replace(saved, revision=saved.revision + 1)

        return EqualityImpostor()

    monkeypatch.setattr(LocalWorkspaceStore, "Save", Save)
    summary = RunExport(export_runner, export_case, retainCompletion=True)
    assert summary.snapshot.state is JobState.FAILED and summary.snapshot.failure.code is (
        JobFailureCode.STORAGE
    ), "Only the exact original typed proposal at the next revision may acknowledge publication."
    assert commands == ["inspect", "export", "recheck"] and len(writes) == 1, (
        "Original provider phases must remain factual and an uncertain save must never be retried."
    )
    assert not summary.workspace_acknowledged and summary.archive_pin is None and (
        summary.archive_relative_path is None
    ), "Unacknowledged storage must withhold every accepted archive/pin publication."
    assert summary.completion_record_reference is None, (
        "No unconfirmed export completion is eligible for replay."
    )
    after = LocalWorkspaceStore(root).Open()
    assert after.revision == before.revision + int(failure != "suppressed"), (
        "Actual partial writes remain visible even when their acknowledgement is refused."
    )
    assert len(summary.snapshot.artifacts) == 9 and LocalModelStore(root).Open() == model, (
        "Failed persistence must retain original acquisitions and never mutate the model."
    )
    evidence = LocalEvidenceStore(root / "evidence")

    for artifact in summary.snapshot.artifacts:
        assert evidence.Get(artifact.evidence.evidence_id) == artifact.evidence, (
            "Unacknowledged publication must preserve every original evidence record."
        )
