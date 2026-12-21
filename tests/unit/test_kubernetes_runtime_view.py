# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Offline exact-original Kubernetes declarations and native scan alias verification."""

from __future__ import annotations

import copy
import hashlib
import socket
import subprocess
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest

from fuzzy1337 import kubernetes_runtime_view as viewModule
from fuzzy1337.evidence import EvidenceError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    SecurityObject,
)
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.runtime_helpers import Arguments, Run
from tests.unit import test_native_image_bounded_capture as captures
from tests.unit.test_native_image_policy import AT
from tests.unit.test_native_image_policy import authority as authority
from tests.unit.test_native_image_policy import collector as collector
from tests.unit.test_native_image_policy import material_control as material_control
from tests.unit.test_native_image_policy import observation_runner as observation_runner
from tests.unit.test_native_image_policy import simulated_observer as simulated_observer
from tests.unit.test_native_image_workflow import RunNativeWithCompletion

_REPOSITORY_DIGEST = "registry.invalid/inert/app@sha256:" + "8" * 64
_ALTERNATE_REPOSITORY_DIGEST = "registry.invalid/inert/other@sha256:" + "8" * 64
_SCAN_ONLY_DIGEST = "registry.invalid/inert/scan-only@sha256:" + "8" * 64


@pytest.fixture(name="kubeImageUse")
def KubernetesImageUse(authority, monkeypatch, request):
    """Retain an inert provider report and import executable-free owned List data."""

    report = copy.deepcopy(captures.REPORT)
    report["Metadata"]["RepoDigests"] = [_REPOSITORY_DIGEST, _SCAN_ONLY_DIGEST]
    monkeypatch.setattr(captures, "REPORT", report)
    summary = RunNativeWithCompletion(authority)
    receipt = summary.completion_record_reference
    assert receipt is not None, f"Inert original completion was not retained: {summary.ToDict()}"
    root = authority.root
    modelStore = LocalModelStore(root)
    model = modelStore.Open()
    LocalScopeStore(root).Create(ScopeSnapshot("owned", model.workspace_id))
    provenance = ModelProvenance("synthetic.cluster", "run:cluster", AT.isoformat(),
                                "scope:owned", "cluster:owned")
    cluster = SecurityObject(ObjectIdentity(model.workspace_id, ObjectKind.ASSET,
        "kubernetes-cluster:owned-cluster"), {"asset_type": "kubernetes-cluster",
        "cluster_id": "owned-cluster"}, (provenance,))
    proposed, _ = model.Apply(objects=(cluster,))
    modelStore.Save(proposed, expected_revision=model.revision)
    podSpec = {"containers": [{"name": "app", "image": _REPOSITORY_DIGEST},
                              {"name": "decoy", "image": _ALTERNATE_REPOSITORY_DIGEST}]}
    payload = {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "owned-pod",
         "namespace": "demo", "uid": "11111111-0000-0000-0000-000000000001"},
         "spec": podSpec, "status": {"ignored": "SYNTHETIC_RUNTIME_MARKER"}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "owned-template",
         "namespace": "demo", "uid": "11111111-0000-0000-0000-000000000002"},
         "spec": {"template": {"spec": {"initContainers": [
             {"name": "prepare", "image": _REPOSITORY_DIGEST},
         ]}}}},
    ]}
    proof = None
    selected = _REPOSITORY_DIGEST
    mode = getattr(request, "param", None)

    if mode:
        media = "application/vnd.oci.image."
        manifest = {"schemaVersion": 2, "mediaType": media + "manifest.v1+json",
                    "config": {"mediaType": media + "config.v1+json", "size": 37,
                               "digest": report["Metadata"]["ImageID"]}, "layers": []}

        if mode == "wrong-config":
            manifest["config"]["digest"] = "sha256:" + "f" * 64

        elif mode == "wrong-layer":
            manifest["layers"] = [{"mediaType": "opaque", "size": 12, "digest": "sha256:" + "a"*64}]

        elif mode == "foreign-field":
            manifest["subject"] = {"digest": report["Metadata"]["ImageID"]}

        raw = CanonicalModelJson(manifest)
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        selected = "registry.invalid/owned/sbom@" + digest
        podSpec["containers"][0]["image"] = selected
        payload["items"][1]["spec"]["template"]["spec"]["initContainers"][0]["image"] = selected
        state = {"name": "app", "imageID": selected, "containerID": "containerd://" + "a" * 64,
                 "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}}}

        if mode == "waiting":
            state["state"] = {"waiting": {"reason": "ContainerCreating"}}

        elif mode == "decoy":
            state["imageID"] = "sha256:" + "f" * 64

        elif mode == "config-only":
            state["imageID"] = report["Metadata"]["ImageID"]

        elif mode == "no-container-id":
            state.pop("containerID")

        elif mode == "bare-digest":
            state["imageID"] = digest

        payload["items"][0]["status"] = {"phase": "Pending" if mode == "pending" else "Running",
            "containerStatuses": [state, state] if mode == "duplicate" else [state]}
        workspace = LocalWorkspaceStore(root)
        before = workspace.Open()
        scope = before.scope_references[0]
        origin = EvidenceProvenance(before.workspace_id, scope, "image.oci-manifest", "1",
                                    None, AT.isoformat(), AT.isoformat())
        proof = LocalEvidenceStore(root / "evidence").Put(
            raw, "oci-image-manifest", media + "manifest.v1+json", origin,
        )
        workspace.Save(replace(before, evidence_references=(*before.evidence_references,
            proof.reference), evidence_record_references=(*before.evidence_record_references,
                                                          proof.evidence_id)))

    source = root / "owned-list.json"
    original = CanonicalModelJson(payload)
    source.write_bytes(original)
    evidence = LocalEvidenceStore(root / "evidence")
    context = root, proposed, cluster, evidence, source
    status, imported = Run(Arguments(context, profile="kubernetes-list"),
                           clock=lambda: AT + timedelta(seconds=1))
    assert status == 0 and imported["workspace_commit"] == "confirmed", imported
    record = evidence.Get(imported["evidence_id"])
    assert evidence.Read(record.reference) == original, "List import changed the original bytes"

    return SimpleNamespace(root=root, modelStore=modelStore, context=context, receipt=receipt,
        record=record, original=original, payload=payload,
        imageConfigId=report["Metadata"]["ImageID"], proof=proof, selected=selected, mode=mode)


def test_KubernetesImageViewRetainsOriginalsAfterRelocation(kubeImageUse, monkeypatch):
    """Replay literal aliases offline with immutable custody and explicit unknown runtime facts."""

    selected = kubeImageUse
    root, _, cluster, _, source = selected.context
    source.unlink()
    (root / "image.tar").unlink()
    (root / "trivy").unlink()
    relocated = root.with_name("relocated-kubernetes-image-use")
    root.rename(relocated)
    workspace = LocalWorkspaceStore(relocated).Open()
    model = LocalModelStore(relocated).Open()
    before = {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}

    def Refuse(*args, **kwargs):
        """Fail if replay attempts network access, execution, or a persistent write."""

        pytest.fail("Saved declaration correlation attempted access outside read-only custody")

    with monkeypatch.context() as guard:
        guard.setattr(socket, "socket", Refuse)
        guard.setattr(socket, "create_connection", Refuse)
        guard.setattr(subprocess, "Popen", Refuse)
        guard.setattr(LocalWorkspaceStore, "Save", Refuse)
        guard.setattr(LocalModelStore, "Save", Refuse)
        guard.setattr(LocalEvidenceStore, "Put", Refuse)
        view = viewModule.ViewRetainedKubernetesImageUse(relocated, selected.record.evidence_id,
                                                       selected.receipt, _REPOSITORY_DIGEST)
        assert view == viewModule.ViewRetainedKubernetesImageUse(relocated,
            selected.record.evidence_id, selected.receipt, _REPOSITORY_DIGEST), (
            "Relocated original selection produced different evidence pins"
        )

    rows = view["containers"]
    assert {row["resource_kind"] for row in rows} == {"Pod", "Deployment"}, (
        "Both direct Pod and workload template declarations must be retained"
    )
    assert {row["container_name"] for row in rows} == {"app", "prepare"}, (
        "A same-digest other-repository decoy must stay excluded"
    )

    for row in rows:
        relation = next(item for item in model.relations
                        if item.Reference() == row["declaration_relation_reference"])
        assert (relation.source_reference, relation.target_reference) == (
            row["resource_reference"], row["container_reference"],
        ), "The original declared containment association must be linked exactly"
        assert len(row["original_observation_references"]) == 3, (
            "Each row must bind original resource, container and association observations"
        )

    assert view["workspace_revision"] == workspace.revision and (
        view["model_revision"] == model.revision
        and view["snapshot_sha256"] == ReportSnapshot(model).SnapshotDigest()
        and view["list_record_reference"] == selected.record.evidence_id
        and view["list_cluster_reference"] == cluster.Reference()
        and view["list_source_sha256"] == hashlib.sha256(selected.original).hexdigest()
        and view["scan_completion_record_reference"] == selected.receipt
        and view["scan_image_config_id"] == selected.imageConfigId
        and view["repository_digest"] == _REPOSITORY_DIGEST
    ), "Result must preserve saved owner pins and both exact input identities"
    assert view["running_image"] is None and view["repository_descriptor_kind"] is None, (
        "Original alias equality cannot identify a live image or registry descriptor kind"
    )
    assert b"SYNTHETIC_RUNTIME_MARKER" not in CanonicalModelJson(view), (
        "Ignored runtime details must stay outside the normalized result"
    )
    assert before == {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}, (
        "Relocated replay must keep all owned bytes intact"
    )


@pytest.mark.parametrize(("repositoryDigest", "failure"), [
    (_ALTERNATE_REPOSITORY_DIGEST, "absent from the original scan aliases"),
    (_SCAN_ONLY_DIGEST, "no matching image declaration"),
    ("registry.invalid/inert/app:latest", "requires a repository digest"),
])
def test_KubernetesImageViewRefusesUnprovenLiteralAlias(kubeImageUse, repositoryDigest, failure):
    """Require both exact sources without resolving tags or matching bare digest text."""

    selected = kubeImageUse

    with pytest.raises(ValueError, match=failure):
        viewModule.ViewRetainedKubernetesImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, repositoryDigest)


def test_KubernetesImageViewRefusesAStaleDeclarationAfterNewOriginalImport(kubeImageUse):
    """A historical container association cannot override a current different declaration."""

    selected = kubeImageUse
    payload = copy.deepcopy(selected.payload)
    payload["items"][0]["spec"]["containers"][0]["image"] = _ALTERNATE_REPOSITORY_DIGEST
    selected.context[-1].write_bytes(CanonicalModelJson(payload))
    status, imported = Run(Arguments(selected.context, profile="kubernetes-list"),
                           clock=lambda: AT + timedelta(seconds=2))
    assert status == 0, f"New owned declaration was not retained: {imported}"

    with pytest.raises(ValueError, match="lacks exact saved object membership"):
        viewModule.ViewRetainedKubernetesImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, _REPOSITORY_DIGEST)


@pytest.mark.parametrize(("missing", "failure"), [
    ("relation", "lacks its exact saved containment relation"),
    ("observation", "lacks original saved observations"),
    ("registration", "manifest is absent from the saved workspace"),
])
def test_KubernetesImageViewRequiresVerifiedOriginalOwnerFacts(kubeImageUse, missing, failure):
    """Saved identity and source provenance must remain attributable to both selected owners."""

    selected = kubeImageUse
    state = selected.modelStore.Open()
    container = next(item for item in state.objects
                     if item.attributes.get("container_name") == "app")
    relation = next(item for item in state.relations
                    if item.target_reference == container.Reference()
                    and item.attributes["association"] == "declared-container")

    if missing == "registration":
        store = LocalWorkspaceStore(selected.root)
        workspace = store.Open()
        references = tuple(reference for reference in workspace.evidence_record_references
                           if reference != selected.record.evidence_id)
        store.Save(replace(workspace, evidence_record_references=references))

    else:
        unrelated = replace(relation.provenance[0], run_reference="run:unrelated")
        tampered = replace(relation, provenance=(unrelated,))
        fields = {"relations": tuple(tampered if item == relation else item
                                     for item in state.relations)} if missing == "relation" else {
            "observations": tuple(item for item in state.observations
                                  if item.subject_reference != relation.Reference()),
        }
        selected.modelStore.Save(replace(state, revision=state.revision + 1, **fields),
                                 expected_revision=state.revision)

    with pytest.raises(ValueError, match=failure):
        viewModule.ViewRetainedKubernetesImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, _REPOSITORY_DIGEST)


def test_KubernetesImageViewRefusesCorruptOriginalAndOversizedResult(kubeImageUse, monkeypatch):
    """Fail closed on changed saved bytes or a result outside its bounded profile."""

    selected = kubeImageUse

    with monkeypatch.context() as guard:
        guard.setattr(viewModule, "_MAX_RESULT_BYTES", 1)

        with pytest.raises(ValueError, match="exceeds its bounded result size"):
            viewModule.ViewRetainedKubernetesImageUse(selected.root, selected.record.evidence_id,
                                                     selected.receipt, _REPOSITORY_DIGEST)

    originalPath = selected.root / "evidence" / selected.record.reference.locator
    originalPath.write_bytes(selected.original.replace(b"SYNTHETIC", b"CORRUPTED"))

    with pytest.raises(EvidenceError, match="digest or length"):
        viewModule.ViewRetainedKubernetesImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, _REPOSITORY_DIGEST)


def test_KubernetesImageViewRefusesAnObservedBasisChange(kubeImageUse, monkeypatch):
    """Refuse to mix a verified original with an independently advanced saved owner."""

    selected = kubeImageUse
    verify = viewModule.VerifyNativeImageScanCompletion

    def VerifyAndAdvance(root, reference):
        """Advance the persisted model only after the actual retained receipt verifies."""

        replay = verify(root, reference)
        state = selected.modelStore.Open()
        selected.modelStore.Save(replace(state, revision=state.revision + 1),
                                 expected_revision=state.revision)

        return replay

    monkeypatch.setattr(viewModule, "VerifyNativeImageScanCompletion", VerifyAndAdvance)

    with pytest.raises(ValueError, match="saved basis changed"):
        viewModule.ViewRetainedKubernetesImageUse(selected.root, selected.record.evidence_id,
                                                 selected.receipt, _REPOSITORY_DIGEST)


@pytest.mark.parametrize("kubeImageUse", ["running", "bare-digest", "waiting", "pending", "decoy",
    "config-only", "duplicate", "no-container-id"], indirect=True)
def test_OriginalOciConfigAndPodStatusIdentifyReportedImageUse(kubeImageUse):
    """Distinguish a proved descriptor from use by a uniquely reported running container."""

    case = kubeImageUse
    root = case.root.rename(case.root.with_name("relocated-proof"))
    view = viewModule.ViewRetainedKubernetesImageUse(
        root, case.record.evidence_id, case.receipt, case.selected, case.proof.evidence_id,
    )
    active = case.mode in ("running", "bare-digest")
    assert view["repository_descriptor_kind"] == "manifest", "The OCI manifest was not attributed"
    assert view["running_image"] == (case.imageConfigId if active else None), (
        "Declared, waiting, duplicate, or unrelated containers cannot prove reported use"
    )
    assert view["manifest_source_sha256"] == case.proof.reference.sha256, (
        "The manifest source must be the exact acknowledged bytes"
    )
    assert [row["resource_kind"] for row in view["containers"]
            if row["reported_runtime_use"]] == (["Pod"] if active else []), (
        "A deployment template must not be reported as a running workload"
    )


@pytest.mark.parametrize("kubeImageUse", ["wrong-config", "wrong-layer", "foreign-field"],
                         indirect=True)
def test_UnsupportedSelectedOciManifestIsRefused(kubeImageUse):
    """Malformed descriptors and registries outside the original profile cannot establish use."""

    case = kubeImageUse

    with pytest.raises(ValueError):
        viewModule.ViewRetainedKubernetesImageUse(case.root, case.record.evidence_id,
            case.receipt, case.selected, case.proof.evidence_id)


@pytest.mark.parametrize("kubeImageUse", ["running"], indirect=True)
@pytest.mark.parametrize("change", [
    "unacknowledged", "wrong-role", "wrong-digest", "other-scope", "removed",
])
def test_OciManifestUseRequiresOriginalCustodyThroughCompletion(kubeImageUse, monkeypatch, change):
    """Refuse an acquisition substitution or a manifest that disappears during the projection."""

    case = kubeImageUse
    workspace = LocalWorkspaceStore(case.root)
    evidence = LocalEvidenceStore(case.root / "evidence")
    record = case.proof
    state = workspace.Open()
    target = case.selected
    failure = (ValueError, EvidenceError)

    if change == "unacknowledged":
        references = tuple(item for item in state.evidence_record_references
                           if item != record.evidence_id)
        workspace.Save(replace(state, evidence_record_references=references))

    elif change == "wrong-role":
        record = evidence.Put(evidence.Read(record.reference), "unrelated-document",
                              record.reference.media_type, record.provenance)
        workspace.Save(replace(state, evidence_references=(*state.evidence_references,
            record.reference), evidence_record_references=(*state.evidence_record_references,
                                                           record.evidence_id)))

    elif change == "other-scope":
        registry = LocalScopeStore(case.root)
        other = registry.Create(ScopeSnapshot("other-artifact", state.workspace_id))
        origin = replace(record.provenance, scope_reference=other.Reference())
        alternate = evidence.Put(evidence.Read(record.reference), record.reference.role,
                                 record.reference.media_type, origin)
        assert alternate.reference == record.reference and (
            alternate.evidence_id != record.evidence_id
        ), (
            "Identical OCI bytes acquired under another scope must have different provenance"
        )
        record = alternate
        workspace.Save(replace(state, scope_references=(*state.scope_references, other.Reference()),
            evidence_record_references=(*state.evidence_record_references, record.evidence_id)))

    elif change == "wrong-digest":
        target = "registry.invalid/owned/sbom@sha256:" + "f" * 64

    else:
        project = viewModule.MatchReportedUses

        def RemoveAfterProjection(*args, **kwargs):
            """Remove the acquisition after row derivation while retaining the original blob."""

            result = project(*args, **kwargs)
            evidence.StoragePath(("records", record.evidence_id[7:] + ".json")).unlink()

            return result

        monkeypatch.setattr(viewModule, "MatchReportedUses", RemoveAfterProjection)

    with pytest.raises(failure, match="manifest|digest"):
        viewModule.ViewRetainedKubernetesImageUse(case.root, case.record.evidence_id,
                                                 case.receipt, target, record.evidence_id)
