# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Offline package view acceptance through both original completion owners and inert providers."""

from __future__ import annotations

import hashlib
import json
import tarfile
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest

from fuzzy1337 import image_package_layer_view as view
from fuzzy1337 import local_image_workflow as exporting
from fuzzy1337 import native_image_workflow as scanning
from fuzzy1337.adapters import ImpactLevel
from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.images import ImageIdentity, PackageIdentity
from fuzzy1337.jobs import JobState
from fuzzy1337.local_image_reference import LOCAL_IMAGE_CAPABILITY
from fuzzy1337.model import CanonicalModelJson, LocalModelStore, RelationKind
from fuzzy1337.policy import CapabilityPermission, ImpactPolicy
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.scope import AuthorizationState, LocalScopeStore, ScopeAuthorization, ScopeSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.unit import test_native_image_bounded_capture as nativeProvider
from tests.unit.test_image_layer_archive import Archive, DiffId, TarBytes
from tests.unit.test_local_image_material import SelectedMaterial as SelectedMaterial
from tests.unit.test_local_image_policy import NOW, InertResult
from tests.unit.test_native_image_material_worker import material_control as material_control
from tests.unit.test_native_image_policy import AT
from tests.unit.test_native_image_policy import authority as authority
from tests.unit.test_native_image_policy import collector as collector
from tests.unit.test_native_image_policy import observation_runner as observation_runner
from tests.unit.test_native_image_policy import simulated_observer as simulated_observer

REGULAR = tarfile.REGTYPE
DIRECTORY = tarfile.DIRTYPE
BASE = TarBytes((
    ("app/replace", b"original", REGULAR), ("app/deleted", b"deleted", REGULAR),
    ("opaque/older", b"hidden", REGULAR), ("app/untouched", b"keep", REGULAR),
))
TOP = TarBytes((
    ("opaque", b"", DIRECTORY), ("opaque/.wh..wh..opq", b"", REGULAR),
    ("opaque/newer", b"local", REGULAR), ("app/.wh.deleted", b"", REGULAR),
    ("app/replace", b"replacement", REGULAR),
))
BASE_DIFF_ID, TOP_DIFF_ID = DiffId(BASE), DiffId(TOP)


@pytest.fixture(name="packageSource")
def PackageSource(request):
    """Build complete original tar bytes with known layer order independent of member order."""

    scenario = getattr(request, "param", "two-layers")
    outerMembers = (("top/layer.tar", TOP), ("base/layer.tar", BASE))
    layerNames = ("base/layer.tar", "top/layer.tar")
    order = (BASE_DIFF_ID, TOP_DIFF_ID)

    if scenario == "repeated":
        layerNames += ("top/layer.tar",)
        order += (TOP_DIFF_ID,)

    elif scenario in ("replaced-directory", "reopened-directory", "refused-prefix-overlap"):
        base = TarBytes((("app/a.txt", b"a", REGULAR), ("app/sub/b.txt", b"b", REGULAR)))
        replacement = (("app", b"single file", REGULAR),)

        if scenario == "refused-prefix-overlap":
            replacement += (("app/a.txt", b"conflicting child", REGULAR),)

        top = TarBytes(replacement)
        outerMembers = (("top/layer.tar", top), ("base/layer.tar", base))
        order = (DiffId(base), DiffId(top))

        if scenario == "reopened-directory":
            reopened = TarBytes((("app", b"", DIRECTORY), ("app/a.txt", b"new", REGULAR)))
            outerMembers += (("reopened/layer.tar", reopened),)
            layerNames += ("reopened/layer.tar",)
            order += (DiffId(reopened),)

    raw, pin = Archive(outerMembers, layerNames=layerNames)
    alternate, _ = Archive(outerMembers[::-1], layerNames=layerNames)
    return SimpleNamespace(raw=raw, pin=pin, alternate=alternate, order=order)


@pytest.fixture(autouse=True)
def PrepareOriginalArchive(request, packageSource):
    """Give the existing inert native material fixture the independently authored archive bytes."""

    path, _, _, _ = request.getfixturevalue("material_control")
    (path.parent.parent / "image.tar").write_bytes(packageSource.raw)


def ReportPackage(name, **fields):
    """Provide each original occurrence with the simplest native canonical package identity."""

    return {"Name": name, "Version": "1.0", **fields}


@pytest.fixture(name="completedImage")
def CompletedImage(authority, packageSource, request, monkeypatch):
    """Run both real product completion paths on one workspace with inert execution results."""

    root = authority.root
    provider = authority.collector
    selectedMaterial = request.getfixturevalue("selected_material")
    selection = replace(selectedMaterial[0], workspace_root=root)
    localScope = LocalScopeStore(root).Create(ScopeSnapshot("image-local", "collector-unit",
        ScopeAuthorization(AuthorizationState.GRANTED, "attester:local", "approval:local",
            (NOW - timedelta(minutes=1)).isoformat(), (NOW + timedelta(minutes=10)).isoformat()),
        targets=(selection.Target(),), allow=(selection.Target(),)))
    policy = ImpactPolicy("local-attribution", permissions=(CapabilityPermission(
        LOCAL_IMAGE_CAPABILITY.identifier, LOCAL_IMAGE_CAPABILITY.adapter_id, ImpactLevel.SAFE,
        LOCAL_IMAGE_CAPABILITY.required_privileges),))
    LocalModelStore(root).Create()

    def Complete(results, *, reportOrder=True, exportRaw=None, reassign=False):
        """Capture one explicit report and archive while preserving original admission owners."""

        configId = packageSource.pin.image_config_id
        metadata = {"ImageID": configId, "RepoDigests": ["owned@" + configId]}

        if reportOrder is not None:
            metadata["DiffIDs"] = packageSource.order if reportOrder is True else reportOrder

        report = {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": metadata,
                  "Results": results}
        localCalls = []

        async def LocalExecute(self, command, **options):
            """Inject exact original outputs after the real immediate prelaunch callback."""

            options["pre_launch"](command)
            operation = command.invocation.request.parameters["operation"]
            localCalls.append(operation)

            if operation == "export":
                return InertResult(packageSource.raw if exportRaw is None else exportRaw)

            observed = "sha256:" + "a" * 64 if reassign and operation == "recheck" else configId
            return InertResult(json.dumps({"Os": "linux", "Id": observed}).encode())

        with monkeypatch.context() as local:
            local.setattr(exporting.LocalExecutor, "Execute", LocalExecute)
            exported = provider.run(exporting.ExportLocalImage(selection, localScope.scope_id,
                "actor:local", lambda: policy, approve_local_image=True, clock=lambda: NOW,
                retainCompletion=True))

        assert localCalls == ["inspect", "export", "recheck"], (
            "The original export must issue each operation in order."
        )
        assert (exported.completion_record_reference is None) == reassign, exported.ToDict()

        with monkeypatch.context() as native:
            native.setattr(nativeProvider, "REPORT", report)
            scanned = provider.run(scanning.ScanNativeImage(root, "native-unit", "actor:unit",
                provider.selection, lambda: authority.context.policy, approve_safe_image=True,
                expected_image_identity=ImageIdentity(configId), clock=lambda: AT,
                retainCompletion=True))

        assert scanned.snapshot.state is JobState.COMPLETED and (
            scanned.completion_record_reference is not None
        ), scanned.ToDict()
        return SimpleNamespace(root=root, image=ImageIdentity(configId), report=report,
            local=selection, native=provider.selection, exported=exported, scanned=scanned)

    return Complete


def Select(case, workspaceRoot=None):
    """Select the explicit original completions, including under a relocated workspace root."""

    return view.ViewRetainedImagePackages(case.root if workspaceRoot is None else workspaceRoot,
        case.exported.completion_record_reference, case.scanned.completion_record_reference,
        case.image)


def test_OriginalReportOccurrencesAndIndependentLayerOraclesSurviveRelocation(
    completedImage, packageSource, monkeypatch,
):
    """Verify exact file/package coordinates, typed absence and normalized membership offline."""

    top = {"DiffID": TOP_DIFF_ID}
    base = {"DiffID": BASE_DIFF_ID}
    case = completedImage([{"Type": "npm", "Packages": None}, {"Type": "npm", "Packages": [
        ReportPackage("replaced", FilePath="app/replace", Layer=top),
        ReportPackage("deleted", FilePath="app/deleted", Layer=base),
        ReportPackage("opaque-old", FilePath="opaque/older", Layer=base),
        ReportPackage("opaque-new", FilePath="opaque/newer", Layer=top),
        ReportPackage("replaced", FilePath="app/replace", Layer=base),
        ReportPackage("file-only", FilePath="app/untouched"),
        ReportPackage("digest-only", Layer=base),
        ReportPackage("unsupported-path", FilePath="/source/not-retained", Layer=base),
        ReportPackage("unsupported-diff", FilePath="app/replace", Layer={"DiffID": 7}),
        ReportPackage("invalid-layer", Layer=[TOP_DIFF_ID]),
        ReportPackage("descriptor-only", Layer={"Digest": TOP_DIFF_ID}),
        ReportPackage("wrong-domain", Layer={"DiffID": packageSource.pin.image_config_id}),
    ]}])
    expectedWorkspace = LocalWorkspaceStore(case.root).Open()
    expectedModel = LocalModelStore(case.root).Open()
    case.local.executable.unlink()
    case.local.socket_path.unlink()
    case.native.executable.unlink()
    (case.root / case.native.archive).unlink()
    (case.root / case.exported.archive_relative_path).unlink()
    (case.root / case.native.cache_directory / "db/trivy.db").unlink()
    relocated = case.root.rename(case.root.with_name("relocated-package-layer-workspace"))
    files = {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}

    def Forbidden(*args, **keywords):
        """Fail any live execution, scope read or owner persistence from the offline view."""

        pytest.fail("The saved package projection must perform only local owner reads.")

    monkeypatch.setattr(exporting.LocalExecutor, "Execute", Forbidden)
    monkeypatch.setattr(LocalScopeStore, "Open", Forbidden)
    monkeypatch.setattr(LocalWorkspaceStore, "Save", Forbidden)
    monkeypatch.setattr(LocalModelStore, "Save", Forbidden)
    monkeypatch.setattr(LocalEvidenceStore, "Put", Forbidden)
    actual = Select(case, relocated)
    assert actual == Select(case, relocated), "The same original inputs must replay identically."
    assert files == {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}, (
        "The original owners must retain every exact byte."
    )
    assert (actual["workspace_id"], actual["workspace_revision"], actual["model_revision"],
            actual["snapshot_sha256"]) == (expectedWorkspace.workspace_id,
        expectedWorkspace.revision, expectedModel.revision,
        ReportSnapshot(expectedModel).SnapshotDigest()), "The output must pin both saved owners."
    assert (actual["archive_sha256"], actual["archive_size_bytes"], actual["image_config_id"]) == (
        hashlib.sha256(packageSource.raw).hexdigest(), len(packageSource.raw), case.image.digest
    ), "Archive bytes and immutable image config must retain their distinct domains."
    assert actual["layers"] == [{"ordinal": 0, "diff_id": BASE_DIFF_ID},
        {"ordinal": 1, "diff_id": TOP_DIFF_ID}], "Order comes from config-bound manifest layers."
    stdout = next(record for record in case.scanned.retained_records
                  if record.reference.role == "stdout")
    assert actual["report_record_reference"] == stdout.evidence_id and actual["report_sha256"] == (
        hashlib.sha256(json.dumps(case.report).encode()).hexdigest()
    ), "Occurrence coordinates must address the exact original admitted report."
    assert set(actual["scan_record_references"]) == {
        record.evidence_id for record in case.scanned.retained_records
    } and set(actual["export_record_references"]) == {
        artifact.evidence.evidence_id for artifact in case.exported.snapshot.artifacts
    }, "Both original acquisition sets must be complete."
    assert not any(raw in CanonicalModelJson(actual) for raw in (
        b"app/replace", b"/source/not-retained", b"opaque/newer", b"owned@",
    )), "Provider paths and raw text must stay in original evidence."
    rows = actual["packages"]
    assert [(row["result_index"], row["package_index"]) for row in rows] == [
        (1, index) for index in range(12)
    ], "Original indices and duplicate package occurrences must survive normalization."
    replaced = PackageIdentity("npm", "replaced", "1.0").Object(
        expectedModel.workspace_id).Reference()
    expectedRelation = next(relation.Reference() for relation in expectedModel.relations
        if relation.kind is RelationKind.CONTAINS and relation.target_reference == replaced)
    assert rows[0]["package_reference"] == rows[4]["package_reference"] == replaced and (
        rows[0]["containment_relation_reference"] == expectedRelation
    ), "Each duplicate occurrence must join the exact admitted model membership."
    expected = [
        (1, None, 4, None, 1), (None, "file-not-visible", None, "file-layer-unknown", None),
        (None, "file-not-visible", None, "file-layer-unknown", None), (1, None, 2, None, 1),
        (1, None, 4, "file-layer-disagreement", None), (0, None, 3, "source-diff-id-absent", None),
        (None, "source-path-absent", None, None, 0), (None, "unsupported-path", None, None, 0),
        (1, None, 4, "unsupported-source-diff-id", None),
        (None, "source-path-absent", None, "unsupported-source-diff-id", None),
        (None, "source-path-absent", None, "source-diff-id-absent", None),
        (None, "source-path-absent", None, "diff-id-not-in-image", None),
    ]

    for row, (fileOrdinal, fileReason, member, packageReason, packageOrdinal) in zip(
        rows, expected, strict=True,
    ):
        supplier = None if fileOrdinal is None else {"layer_ordinal": fileOrdinal,
            "diff_id": packageSource.order[fileOrdinal], "member_index": member}
        packageLayer = None if packageOrdinal is None else {"layer_ordinal": packageOrdinal,
            "diff_id": packageSource.order[packageOrdinal]}
        assert row["file"] == {"status": "unknown" if supplier is None else "verified",
            "reason": fileReason, "supplier": supplier}, "Archive supplier must match the oracle."
        assert row["package"] == {"status": "unknown" if packageLayer is None else "verified",
            "reason": packageReason, "layer": packageLayer}, "Package join must match the oracle."


@pytest.mark.parametrize("packageSource", ["repeated"], indirect=True)
def test_RepeatedDiffIdRemainsAmbiguousEvenWithKnownFileSupplier(completedImage):
    """The verified topmost file ordinal cannot disambiguate a digest-only package source."""

    case = completedImage([{"Type": "npm", "Packages": [ReportPackage("repeat",
        FilePath="app/replace", Layer={"DiffID": TOP_DIFF_ID})]}], reportOrder=None)
    actual = Select(case)
    assert actual["layers"] == [{"ordinal": ordinal, "diff_id": digest} for ordinal, digest
        in enumerate((BASE_DIFF_ID, TOP_DIFF_ID, TOP_DIFF_ID))], (
        "Repeat ordinals must be preserved."
    )
    row, = actual["packages"]
    assert row["file"] == {"status": "verified", "reason": None, "supplier": {
        "layer_ordinal": 2, "diff_id": TOP_DIFF_ID, "member_index": 4,
    }}, "The topmost visible file still has an exact supplier ordinal."
    assert row["package"] == {"status": "unknown", "reason": "diff-id-ambiguous", "layer": None}, (
        "Repeated DiffIDs remain ambiguous at package scope."
    )


@pytest.mark.parametrize("packageSource", ["replaced-directory", "reopened-directory"],
                         indirect=True)
def test_PackageFilePathsObserveDirectoryReplacementAndReopening(completedImage, packageSource):
    """A reopened directory exposes only its newly written files to original source paths."""

    order = packageSource.order
    case = completedImage([{"Type": "npm", "Packages": [
        ReportPackage("parent", FilePath="app", Layer={"DiffID": order[1]}),
        ReportPackage("direct", FilePath="app/a.txt", Layer={"DiffID": order[-1]}),
        ReportPackage("descendant", FilePath="app/sub/b.txt", Layer={"DiffID": order[0]}),
    ]}])
    parent, direct, descendant = Select(case)["packages"]
    hidden = {"status": "unknown", "reason": "file-not-visible", "supplier": None}

    if len(order) == 2:
        assert parent["file"]["supplier"] == {
            "layer_ordinal": 1, "diff_id": order[1], "member_index": 0,
        } and direct["file"] == hidden, "Replacing a directory must hide its lower direct child."

    else:
        assert direct["file"]["supplier"] == {
            "layer_ordinal": 2, "diff_id": order[2], "member_index": 1,
        } and parent["file"] == hidden, "A reopened directory is not an ordinary file."

    assert descendant["file"] == hidden and descendant["package"]["reason"] == (
        "file-layer-unknown"
    ), "A lower descendant never reappears by reopening its ancestor."


@pytest.mark.parametrize("packageSource", ["refused-prefix-overlap"], indirect=True)
def test_CompleteReceiptsCannotAuthorizeConflictingLayerStructure(completedImage):
    """Reject a refused structural profile across successful original acquisition chains."""

    case = completedImage([])

    with pytest.raises(ValueError, match="ordinary file|descendant"):
        Select(case)


@pytest.mark.parametrize("order", [(TOP_DIFF_ID, BASE_DIFF_ID), (BASE_DIFF_ID,), ()])
def test_ContradictorySuppliedReportDiffIdOrderRefusesWholeView(completedImage, order):
    """Attribution requires every original reported DiffID in verified archive order."""

    case = completedImage([], reportOrder=order)

    with pytest.raises(ValueError, match="verified image layer order"):
        Select(case)


@pytest.mark.parametrize("difference", ["same-size", "different-size"])
def test_OriginalCompletedArchiveMustMatchExactScanInput(
    completedImage, packageSource, difference,
):
    """A completed export of the same config must still prove exact original SCAN input bytes."""

    other = packageSource.alternate + (bytes(512) if difference == "different-size" else b"")
    case = completedImage([], exportRaw=other)

    with pytest.raises(ValueError, match="differ in original config or archive identity"):
        Select(case)


def test_ReceiptRoleConfigAndFailedExportWithoutReceiptRefuse(completedImage, packageSource):
    """Refuse a reassigned export even when its complete original stdout survives relocation."""

    case = completedImage([], reassign=True)
    native = case.scanned.completion_record_reference
    export = next(artifact.evidence for artifact in case.exported.snapshot.artifacts
                  if artifact.evidence.reference.role == "local-image-export-stdout")
    assert case.exported.snapshot.state is JobState.FAILED and (
        case.exported.completion_record_reference is None
    ), "Reference reassignment must withhold successful export completion evidence."
    relocated = case.root.rename(case.root.with_name("relocated-reassigned-export"))
    evidence = LocalEvidenceStore(relocated / "evidence")
    stored = evidence.Get(export.evidence_id)
    assert stored == export and evidence.Read(stored.reference) == packageSource.raw, (
        "The relocated owner must retain the complete archive as original failed-export stdout."
    )

    with pytest.raises(ValueError, match="exact selected config"):
        view.ViewRetainedImagePackages(relocated, export.evidence_id, native,
                                       ImageIdentity(case.image.digest, "manifest"))

    for selected in (export.evidence_id, native):
        with pytest.raises((EvidenceError, ValueError)):
            view.ViewRetainedImagePackages(relocated, selected, native, case.image)


def test_OriginalScanAndExportReceiptsCannotTradeRoles(completedImage):
    """Two successful receipts must be selected through their own exact roles."""

    case = completedImage([])
    export = case.exported.completion_record_reference
    scan = case.scanned.completion_record_reference

    with pytest.raises((EvidenceError, ValueError)):
        view.ViewRetainedImagePackages(case.root, scan, export, case.image)

    with pytest.raises((EvidenceError, ValueError)):
        view.ViewRetainedImagePackages(case.root, export, export, case.image)

    with pytest.raises(ValueError, match="differ in original config or archive identity"):
        view.ViewRetainedImagePackages(case.root, export, scan, ImageIdentity(BASE_DIFF_ID))


@pytest.mark.parametrize("corrupt", ["export-completion", "scan-completion", "scan-stdout"])
def test_CorruptOriginalBytesRefuseWholeView(completedImage, corrupt):
    """Every selected completion and original report body must still be intact on disk."""

    case = completedImage([])
    store = LocalEvidenceStore(case.root / "evidence")
    references = {"export-completion": case.exported.completion_record_reference,
        "scan-completion": case.scanned.completion_record_reference,
        "scan-stdout": next(record.evidence_id for record in case.scanned.retained_records
                            if record.reference.role == "stdout")}
    record = store.Get(references[corrupt])
    (store.root / record.reference.locator).write_bytes(b"retained bytes changed")

    with pytest.raises(EvidenceError):
        Select(case)


@pytest.mark.parametrize("dropped", ["contains-provenance", "package-provenance",
    "package-fields", "workspace-reference"])
def test_ExactPackageMembershipCannotBeBorrowedFromAnotherModelSource(completedImage, dropped):
    """A later valid saved revision still needs this occurrence's original canonical membership."""

    case = completedImage([{"Type": "npm", "Packages": [ReportPackage("required")]}])
    store = LocalModelStore(case.root)
    original = store.Open()
    package = next(item for item in original.objects if item.attributes["asset_type"] == "package")
    reference = package.Reference()

    if dropped == "workspace-reference":
        workspaceStore = LocalWorkspaceStore(case.root)
        workspace = workspaceStore.Open()
        workspaceStore.Save(replace(workspace, object_references=tuple(
            item for item in workspace.object_references if item != reference)))

    elif dropped == "contains-provenance":
        relation = next(item for item in original.relations if item.target_reference == reference)
        provenance, = relation.provenance
        changed = replace(relation, provenance=(replace(provenance, source_id="other.source"),))
        store.Save(replace(original, revision=original.revision + 1, relations=tuple(
            changed if item == relation else item for item in original.relations)),
            expected_revision=original.revision)

    else:
        if dropped == "package-fields":
            changed = replace(package, attributes={**package.attributes, "version": "2.0"})
            assert changed.provenance == package.provenance, (
                "The field comparison must run with the exact original package provenance."
            )

        else:
            provenance, = package.provenance
            changed = replace(package, provenance=(replace(provenance, source_id="other.source"),))

        store.Save(replace(original, revision=original.revision + 1, objects=tuple(
            changed if item.Reference() == reference else item for item in original.objects)),
            expected_revision=original.revision)

    with pytest.raises(ValueError, match="exact saved membership"):
        Select(case)


@pytest.mark.parametrize("owner", ["workspace", "model"])
def test_PinnedOwnersAreBothRecheckedAfterProjection(completedImage, monkeypatch, owner):
    """A valid later revision written after completion replay invalidates the entire projection."""

    case = completedImage([])
    verify = view.VerifyImageLayers

    def VerifyAndAdvance(archive, pin):
        """Advance exactly the selected saved owner's valid revision after verifying layers."""

        layers = verify(archive, pin)

        if owner == "workspace":
            store = LocalWorkspaceStore(case.root)
            store.Save(store.Open())

        else:
            model = LocalModelStore(case.root)
            original = model.Open()
            model.Save(replace(original, revision=original.revision + 1),
                       expected_revision=original.revision)

        return layers

    monkeypatch.setattr(view, "VerifyImageLayers", VerifyAndAdvance)

    with pytest.raises(ValueError, match="saved basis changed"):
        Select(case)


def test_AggregateOccurrenceAndSerializedSizeQuotasRefuseInsteadOfTruncating(
    completedImage, monkeypatch,
):
    """The exact inclusive limits apply across results and to the complete serialized projection."""

    package = ReportPackage("bounded")
    case = completedImage([{"Type": "npm", "Packages": [package]},
                            {"Type": "npm", "Packages": [package]}])
    monkeypatch.setattr(view, "MAX_IMAGE_PACKAGE_OCCURRENCES", 2)
    expected = Select(case)
    encoded = len(CanonicalModelJson(expected))
    monkeypatch.setattr(view, "MAX_IMAGE_PACKAGE_LAYER_VIEW_BYTES", encoded)
    assert Select(case) == expected, "The inclusive budgets must admit the exact complete output."
    monkeypatch.setattr(view, "MAX_IMAGE_PACKAGE_LAYER_VIEW_BYTES", encoded - 1)

    with pytest.raises(ValueError, match="bounded result size"):
        Select(case)

    monkeypatch.setattr(view, "MAX_IMAGE_PACKAGE_OCCURRENCES", 1)

    with pytest.raises(ValueError, match="original occurrence quota"):
        Select(case)


@pytest.mark.parametrize("role", ["export-operation", "export-completion", "scan-operation",
                                  "scan-completion"])
def test_ImagePackageViewRechecksBothSourceChainsBeforeReturning(completedImage, monkeypatch, role):
    """Refuse a source manifest removed during projection even when its payload remains intact."""

    case = completedImage([])
    original = view.VerifyImageLayers
    evidence = LocalEvidenceStore(case.root / "evidence")
    exportId = case.exported.completion_record_reference
    scanId = case.scanned.completion_record_reference
    export = json.loads(evidence.Read(evidence.ReadManifest(exportId).reference))
    native = json.loads(evidence.Read(evidence.ReadManifest(scanId).reference))
    selected = {"export-operation": export["operation_record_references"][0],
                "export-completion": exportId,
                "scan-operation": native["operation_record_references"][0],
                "scan-completion": scanId}[role]

    def VerifyAndRemove(*args):
        """Remove only the chosen original manifest after the source reads."""

        result = original(*args)
        evidence.StoragePath(("records", selected.removeprefix("sha256:") + ".json")).unlink()

        return result

    monkeypatch.setattr(view, "VerifyImageLayers", VerifyAndRemove)

    with pytest.raises(EvidenceError):
        Select(case)
