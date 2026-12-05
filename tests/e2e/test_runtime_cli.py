# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed console workflows over owned original runtime files and portable durable stores."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from fuzzy1337.findings import Findings, FindingStatus, TransitionFinding
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    SecurityObject,
)
from fuzzy1337.reachability import (
    ProjectReachability,
    ReachabilityModelVersion,
    ReachabilityState,
    ReadReachabilityClaims,
)
from fuzzy1337.runtime_commands import RuntimeEvidenceStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.docker_helpers import FIXTURES, TIME
from tests.kubernetes_helpers import KubernetesResource
from tests.runtime_helpers import Arguments


def Console(parent, arguments):
    """Run the real installed console script with only explicitly supplied local selections."""

    executable = Path(sys.executable).parent / ("1337.exe" if os.name == "nt" else "1337")
    result = subprocess.run([str(executable), *arguments], cwd=parent, check=False,
                            capture_output=True, text=True, timeout=30)
    assert not result.stderr, "Registered console emitted unexpected or unsafe diagnostics"

    return result.returncode, json.loads(result.stdout)


def ConsoleContext(parent, *, profile="docker-inspect"):
    """Create public workspace/scope and seed the explicit profile's existing owning anchor."""

    root = parent / "Owned Workspace"
    status, _ = Console(parent, ["workspace", "create", str(root), "--id", "runtime-console",
                                "--name", "Owned runtime console", "--json"])
    assert status == 0, "Actual console workspace creation failed"
    status, _ = Console(parent, ["scope", "create", str(root), "--id", "owned",
                                "--allow-ip", "192.0.2.1", "--json"])
    assert status == 0, "Actual console scope creation failed"
    store = LocalModelStore(root)
    basis = store.Open()

    if profile == "docker-inspect":
        provenance = ModelProvenance("synthetic.host", "run:host", TIME,
                                    "scope:owned", "host:owned")
        anchor = SecurityObject(ObjectIdentity(basis.workspace_id, ObjectKind.HOST, "192.0.2.1"),
                                {"fixture_kind": "owned-explicit-host"}, (provenance,))
        fixture = "docker-inspect.owned.v1.json"

    else:
        provenance = ModelProvenance("synthetic.cluster", "run:cluster", TIME,
                                    "scope:owned", "cluster:owned")
        anchor = SecurityObject(ObjectIdentity(basis.workspace_id, ObjectKind.ASSET,
            "kubernetes-cluster:owned-cluster"),
            {"asset_type": "kubernetes-cluster", "cluster_id": "owned-cluster"}, (provenance,))
        fixture = "kubernetes-list.owned.v1.json"

    proposed, _ = basis.Apply(objects=(anchor,))
    saved = store.Save(proposed, expected_revision=basis.revision)
    source = parent / "Owned Inspect.json"
    source.write_bytes((FIXTURES / fixture).read_bytes())

    return root, saved, anchor, RuntimeEvidenceStore(root / "evidence", profile=profile), source


def Import(parent, context, *, evidence_id=None, arguments=None, profile="docker-inspect"):
    """Invoke the assembled runtime namespace using current explicit owner revision pins."""

    selected = Arguments(context, evidence_id=evidence_id, profile=profile) if (
        arguments is None) else arguments

    return Console(parent, ["runtime", *selected, "--json"])


@pytest.mark.parametrize("profile", ["docker-inspect", "kubernetes-list"])
@pytest.mark.parametrize("workspaceBusy", [False, True], ids=["complete", "partial"])
def test_InstalledRuntimeReplayRetainsNewerCanonicalFacts(tmp_path, profile, workspaceBusy):
    """Reopen historical evidence without reapplying older values to the current model."""

    context = ConsoleContext(tmp_path, profile=profile)
    root, _, _, evidence, source = context
    original = source.read_bytes()
    lock = root / ".write-lock"

    if workspaceBusy:
        lock.mkdir()

    try:
        status, first = Import(tmp_path, context, profile=profile)

    finally:
        if workspaceBusy:
            lock.rmdir()

    assert status == (4 if workspaceBusy else 0) and first["model_commit"] == "confirmed", (
        "The first acquisition must save its model before any workspace acknowledgement failure"
    )
    firstRecord = evidence.Get(first["evidence_id"])
    payload = json.loads(original)

    if profile == "docker-inspect":
        payload[0]["State"]["Running"] = False
        fieldName, currentValue = "reported_running", False

    else:
        pod = KubernetesResource(payload, "Pod", "web-one", "blue")
        fieldName, currentValue = "configured_image", "example.invalid/web:updated"
        pod["spec"]["containers"][0]["image"] = currentValue

    source.write_text(json.dumps(payload), encoding="utf-8")
    status, newer = Import(tmp_path, context, profile=profile)
    assert status == 0 and newer["evidence_id"] != firstRecord.evidence_id, (
        "Fresh original bytes must have a separate acknowledged acquisition"
    )
    assert newer["model_revision"] == first["model_revision"] + 1 and newer["updated"] > 0, (
        "Fresh source updates must still advance the model"
    )
    moved = tmp_path / "Relocated Workspace"
    root.rename(moved)
    source.unlink()
    context = (moved, *context[1:])
    current = LocalModelStore(moved).Open()
    workspace = LocalWorkspaceStore(moved).Open()
    assert any(item.attributes.get(fieldName) == currentValue for item in current.objects), (
        "The saved canonical model must contain the newer value"
    )
    assert (firstRecord.evidence_id in workspace.evidence_record_references) is not workspaceBusy, (
        "The fixture must distinguish complete and model-only acknowledgement"
    )
    status, replay = Import(tmp_path, context, evidence_id=firstRecord.evidence_id, profile=profile)
    assert status == 0 and replay["created"] == replay["updated"] == 0 and (
        LocalModelStore(moved).Open() == current
    ), "Exact historical replay must preserve the newer canonical model"
    recovered = LocalWorkspaceStore(moved).Open()
    assert recovered.revision == workspace.revision + int(workspaceBusy) and (
        firstRecord.evidence_id in recovered.evidence_record_references
    ), "Model-only acknowledgement must recover the missing workspace references on replay"

    for selected in (newer["evidence_id"], firstRecord.evidence_id):
        status, replay = Import(tmp_path, context, evidence_id=selected, profile=profile)
        assert status == 0 and replay["created"] == replay["updated"] == 0 and (
            LocalModelStore(moved).Open() == current
            and LocalWorkspaceStore(moved).Open() == recovered
        ), "Both completed receipts must verify without changing either owner"

    retained = RuntimeEvidenceStore(moved / "evidence", profile=profile)
    assert retained.Read(firstRecord.reference) == original, "Original bytes must remain intact"
    retained.StoragePath(("blobs", "sha256", firstRecord.reference.sha256)).unlink()
    status, refused = Import(tmp_path, context, evidence_id=firstRecord.evidence_id,
                             profile=profile)
    assert status == 4 and refused["model_commit"] == "not-attempted" and (
        LocalModelStore(moved).Open() == current and LocalWorkspaceStore(moved).Open() == recovered
    ), "Missing retained bytes must refuse replay before either owner changes"


@pytest.mark.parametrize("multilineHealth", [False, True], ids=["original", "multiline-health"])
def test_InstalledRuntimeConsolePreservesOwnedOracleRelocationReplayTriageAndReports(
    tmp_path, multilineHealth,
):
    """Actual public setup/import/export paths retain source custody and canonical SDK meanings."""

    context = ConsoleContext(tmp_path)
    root, basis, host, evidence, source = context

    if multilineHealth:
        payload = json.loads(source.read_bytes())
        payload[0]["State"]["Health"]["Log"] = [{"ExitCode": 0,
            "Output": "SYNTHETIC_MULTILINE_HEALTH_MARKER\n\tordinary diagnostics\n"}]
        source.write_bytes(json.dumps(payload).encode("utf-8"))

    original = source.read_bytes()
    status, outcome = Import(tmp_path, context)
    assert status == 0 and outcome["status"] == "succeeded", "Registered owned import failed"
    assert all(outcome[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), "Actual console conflated the three independent owner acknowledgements"
    record = evidence.Get(outcome["evidence_id"])
    assert evidence.Read(record.reference) == original and (
        outcome["source_sha256"] == hashlib.sha256(original).hexdigest()
    ), "Actual console changed original acquisition bytes or their complete hash"
    assert record.provenance.tool_version is None and record.provenance.execution is None and (
        record.provenance.invocation_sha256 is None
    ), "Actual offline console fabricated provider detection or native execution"
    saved = LocalModelStore(root).Open()
    assert b"SYNTHETIC_MULTILINE_HEALTH_MARKER" not in CanonicalModelJson(saved.ToDict()) and (
        "SYNTHETIC_MULTILINE_HEALTH_MARKER" not in json.dumps(outcome)
    ), "Ignored health output entered the saved model or terminal summary"
    oracle = json.loads((FIXTURES / "docker-inspect.oracle.v1.json").read_bytes())
    assert {"objects": len(saved.objects), "relations": len(saved.relations),
            "observations": len(saved.observations), "findings": len(Findings(saved))} == {
        **oracle["counts"], "observations": 56,
    }, "Actual assembled console lost handwritten SDK facts or original manifest custody"
    checks = {item.check_id for item in Findings(saved)}
    assert {"tp": len(checks & set(oracle["expected_checks"])),
            "fp": len(checks - set(oracle["expected_checks"])),
            "fn": len(set(oracle["expected_checks"]) - checks),
            "tn": len(set(oracle["absent_checks"]) - checks)} == {
        "tp": 6, "fp": 0, "fn": 0, "tn": 3,
    }, "Actual runtime console failed the independent configured-condition oracle"
    assert saved.revision == basis.revision + 1 and outcome["workspace_revision"] == 1, (
        "Actual import silently changed caller model/workspace CAS bases"
    )
    unknown = next(item for item in saved.objects
                   if item.attributes.get("container_id") == oracle["unknown_container"])
    assert all(unknown.attributes[name] is None for name in oracle["unknown_fields"]), (
        "Actual console inferred safe defaults for unknown inspect facts"
    )
    finding = next(item for item in Findings(saved)
                   if item.check_id == "docker.configured.privileged")
    image = next(item for item in saved.objects
                 if item.attributes.get("digest") == "sha256:" + "d" * 64)
    imageFact = ModelProvenance("owned.image", "run:image", TIME, "scope:owned", host.Reference())
    preserved = replace(image, attributes={**image.attributes,
        "prior_image_fact": "owned-existing-image"}, provenance=(*image.provenance, imageFact))
    imageState, _ = saved.Apply(objects=(preserved,))
    saved = LocalModelStore(root).Save(imageState, expected_revision=saved.revision)
    decision = ModelProvenance("owned.operator", "decision:owned", TIME,
                               "scope:owned", host.Reference())
    triaged, _ = TransitionFinding(saved, finding.ToObject(saved.workspace_id).Reference(),
        FindingStatus.DISMISSED, decision, "Owned explicit runtime disposition")
    LocalModelStore(root).Save(triaged, expected_revision=saved.revision)
    status, refreshed = Import(tmp_path, context)
    assert status == 0 and refreshed["evidence_id"] != record.evidence_id, (
        "Same-byte actual acquisition collapsed distinct original manifest identities"
    )
    expected = LocalModelStore(root).Open()
    correlated = next(item for item in expected.objects if item.Reference() == image.Reference())
    assert correlated.attributes["prior_image_fact"] == "owned-existing-image" and (
        imageFact in correlated.provenance
    ), "Registered refresh erased prior image correlation metadata or provenance"
    disposed = next(item for item in Findings(expected)
                    if item.Fingerprint() == finding.Fingerprint())
    assert disposed.status is FindingStatus.DISMISSED and (
        disposed.status_reason == "Owned explicit runtime disposition"
    ), "Registered import overwrote the operator's saved triage"
    workspace = LocalWorkspaceStore(root).Open()
    assert set(workspace.evidence_record_references) == {
        record.evidence_id, refreshed["evidence_id"],
    } and len(workspace.evidence_references) == 1 and not workspace.job_references, (
        "Console confused raw content identity with original acquisition or invented a scan job"
    )
    before = {path.relative_to(root): path.read_bytes()
              for path in root.rglob("*") if path.is_file()}
    moved = tmp_path / "Moved Owned Workspace"
    root.rename(moved)
    relocated = (moved, expected, host, RuntimeEvidenceStore(moved / "evidence"), source)
    source.unlink()
    status, replay = Import(tmp_path, relocated, evidence_id=refreshed["evidence_id"])
    assert status == 0 and replay["created"] == replay["updated"] == 0 and (
        replay["model_revision"] == expected.revision
        and replay["workspace_revision"] == workspace.revision
    ), "Retained relocated console replay was not an exact owner-basis no-op"
    assert before == {path.relative_to(moved): path.read_bytes()
                      for path in moved.rglob("*") if path.is_file()}, (
        "Actual retained replay rewrote durable owner bytes"
    )
    status, _ = Console(tmp_path, ["workspace", "open", str(moved), "--json"])
    assert status == 0, "Public authoritative reopen failed after portable retained replay"
    version = ReachabilityModelVersion.FromModel(expected)
    claims = ReadReachabilityClaims(expected, (), workspace_root=moved,
        expected_model_version=version, context_reference="owned-runtime-console",
        scope_reference="scope:owned", at="2026-10-14T23:59:59Z")
    edge = next(item for item in expected.relations
                if item.attributes.get("association") == "reported-network-membership")
    projected = ProjectReachability(expected, (edge.Reference(),), claims,
                                    expected_model_version=version)
    assert not claims.claims and projected.transitions[0].state is ReachabilityState.UNKNOWN, (
        "Actual configured import fabricated physical runtime reachability evidence"
    )

    for reportFormat in ("json", "sarif"):
        destination = tmp_path / ("runtime-report." + reportFormat)
        status, exported = Console(tmp_path, ["report", "export", str(moved), "--format",
            reportFormat, "--output", str(destination), "--json"])
        assert status == 0 and exported["output_published"] is True, "Actual report export failed"
        document = json.loads(destination.read_bytes())

        if reportFormat == "json":
            assert document["model"] == expected.ToDict() and (
                document["summary"]["findings"] == 6
            ), (
                "Actual JSON consumer lost the exact portable saved runtime snapshot"
            )

        else:
            run = document["runs"][0]
            assert len(run["results"]) == 5 and len(run["properties"]["closedFindings"]) == 1, (
                "Actual SARIF consumer lost the existing dismissed-finding disposition"
            )

        assert b"SYNTHETIC_PRIVATE_MARKER" not in destination.read_bytes(), "Raw source leaked"
        assert b"SYNTHETIC_MULTILINE_HEALTH_MARKER" not in destination.read_bytes(), (
            "Raw health output entered the exported report"
        )


def test_InstalledDockerIsolationReviewsPortableAcknowledgedDeclarations(tmp_path):
    """The actual console reviews exact retained bytes without exposing original values."""

    context = ConsoleContext(tmp_path)
    root, _, _, evidence, source = context
    payload = json.loads(source.read_bytes())
    primary = payload[0]
    primary["AppArmorProfile"] = "SYNTHETIC_REPORTED_PROFILE"
    primary["HostConfig"]["SecurityOpt"] = [
        "label=SYNTHETIC_UNRELATED_OPTION",
        "no-new-privileges",
        "apparmor=docker-default",
        'seccomp={"description":"SYNTHETIC_ORIGINAL_SELECTOR"}',
    ]
    payload.reverse()
    original = json.dumps(payload).encode("utf-8")
    source.write_bytes(original)
    status, imported = Import(tmp_path, context)
    assert status == 0 and imported["workspace_commit"] == "confirmed", (
        "The Docker source must be acknowledged by the workspace before review"
    )
    record = evidence.Get(imported["evidence_id"])
    assert evidence.Read(record.reference) == original, "The acknowledged original must stay exact"
    before = {path.relative_to(root): path.read_bytes()
              for path in root.rglob("*") if path.is_file()}
    arguments = ["runtime", "review-docker-isolation", str(root), "--evidence",
                 record.evidence_id, "--json"]
    status, reviewed = Console(tmp_path, arguments)
    assert status == 0 and reviewed["status"] == "succeeded", (
        "The installed review command must accept the acknowledged Docker source"
    )
    view = reviewed["inventory"]
    rows = view["containers"]
    assert view["inspect_record_reference"] == record.evidence_id, (
        "The review must identify the selected acquisition"
    )
    assert view["inspect_source_sha256"] == hashlib.sha256(original).hexdigest(), (
        "The review must identify the original bytes"
    )
    assert view["container_count"] == 2 and view["effective_isolation"] == "not-assessed", (
        "An inventory review must preserve both original rows without inferring isolation"
    )
    saved = LocalModelStore(root).Open()
    containers = {item.attributes["container_id"]: item.Reference() for item in saved.objects
                  if item.attributes.get("asset_type") == "container"}
    assert [(row["source_index"], row["container_reference"]) for row in rows] == [
        (0, containers["b" * 64]), (1, containers["a" * 64]),
    ], "Presentation uses the saved source array order rather than sorted model order"
    assert rows[0]["isolation"] == {
        "security_opt_recorded": False, "no_new_privileges": None, "apparmor": None,
        "seccomp": None, "reported_apparmor": None,
    }, "An absent security option list must remain unknown"
    assert rows[1]["isolation"] == {
        "security_opt_recorded": True,
        "no_new_privileges": {"source_index": 1, "value": True},
        "apparmor": {"source_index": 2, "value": "docker-default"},
        "seccomp": {"source_index": 3, "value": "custom"},
        "reported_apparmor": "custom",
    }, "Configured and reported categories must remain separate and retain original positions"
    assert "SYNTHETIC_" not in json.dumps(reviewed), "Original option or profile text leaked"
    moved = tmp_path / "Relocated Inspect Workspace"
    root.rename(moved)
    source.unlink()
    arguments[2] = str(moved)
    status, relocated = Console(tmp_path, arguments)
    assert status == 0 and relocated == reviewed, "Relocation changed verified review facts"
    assert before == {path.relative_to(moved): path.read_bytes()
                      for path in moved.rglob("*") if path.is_file()}, (
        "Read-only review changed acknowledged workspace, model or evidence bytes"
    )


@pytest.mark.parametrize("mode,expected,failure", [
    ("no-consent", 2, "configuration"), ("stale-model", 4, "revision-conflict"),
    ("stale-workspace", 4, "workspace-conflict"), ("missing-file", 4, "acquisition"),
    ("malformed-json", 4, "normalization"), ("model-busy", 4, "model-busy"),
    ("workspace-busy", 4, "workspace-busy"),
    ("hardlink", 2, "configuration"), ("symlink", 4, "acquisition"),
])
@pytest.mark.parametrize("profile", ["docker-inspect", "kubernetes-list"])
def test_InstalledRuntimeRefusalsPreserveActualIndependentOwnerTruth(
    tmp_path, mode, expected, failure, profile,
):
    """Actual setup, denied read, conflict and busy paths retain durable owner truth."""

    context = ConsoleContext(tmp_path, profile=profile)
    root, basis, _, _, source = context
    arguments = Arguments(context, profile=profile)
    lock = None

    if mode == "no-consent":
        index = arguments.index("--read-consent-reference")
        del arguments[index:index + 2]

    elif mode in {"stale-model", "stale-workspace"}:
        flag = "--expected-revision" if mode == "stale-model" else "--expected-workspace-revision"
        arguments[arguments.index(flag) + 1] = "99"

    elif mode == "missing-file":
        source.unlink()

    elif mode == "malformed-json":
        source.write_bytes(b'{"unconsumed":"SYNTHETIC_PRIVATE_MARKER"}')

    elif mode in {"hardlink", "symlink"}:
        selected = tmp_path / "Linked Inspect.json"

        try:
            if mode == "hardlink":
                os.link(source, selected)

            else:
                selected.symlink_to(source)

        except (OSError, NotImplementedError):
            pytest.skip("Physical source links are unavailable on this test host")

        arguments[arguments.index("--file") + 1] = str(selected)

    else:
        lock = root / "state/model/.write-lock" if mode == "model-busy" else root / ".write-lock"
        lock.mkdir()

    try:
        status, outcome = Import(tmp_path, context, arguments=arguments)
        assert status == expected and outcome["failure"] == failure, "Console refusal changed"
        assert LocalModelStore(root).Open().revision == basis.revision + int(
            mode == "workspace-busy"
        ) and LocalWorkspaceStore(root).Open().revision == 0, "Refused owner state was rolled back"
        assert "SYNTHETIC_PRIVATE_MARKER" not in json.dumps(outcome), "Rejected source leaked"

        if lock is not None:
            owner = "model" if mode == "model-busy" else "workspace"
            assert lock.is_dir() and outcome[owner + "_commit"] == "not-committed", (
                "Actual busy refusal removed another owner's lock or guessed committed state"
            )

        else:
            assert outcome["acquisition_commit"] == (
                "confirmed" if mode == "malformed-json" else "not-attempted"
            ), "Actual refused source acquisition acknowledgement was guessed"

    finally:
        if lock is not None:
            lock.rmdir()


def test_InstalledKubernetesRuntimeRetainsMultilineAnnotationThroughPortableReplay(tmp_path):
    """A saved Pod release note remains exact original data through import, move and replay."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, _, cluster, evidence, source = context
    payload = json.loads(source.read_bytes())
    pod = KubernetesResource(payload, "Pod", "web-one", "blue")
    payload["items"] = [KubernetesResource(payload, "Namespace", "blue"), pod]
    pod["metadata"]["annotations"] = {
        "owned.example/release-note": "OWNED_RELEASE_NOTE\r\nsecond line\tmore text é",
    }
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    source.write_bytes(raw)
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), "A valid saved annotation must reach all independent original-import acknowledgements"
    record = evidence.Get(imported["evidence_id"])
    saved = LocalModelStore(root).Open()
    resources = {(item.attributes["resource_kind"], item.attributes["name"])
                 for item in saved.objects
                 if item.attributes.get("asset_type") == "kubernetes-resource"}
    assert resources == {("Namespace", "blue"), ("Pod", "web-one")}, (
        "Ignoring annotation content cannot add, drop or synthesize selected resources"
    )
    assert evidence.Read(record.reference) == raw and record.reference.sha256 == (
        hashlib.sha256(raw).hexdigest()
    ), "The installed import must preserve the complete unchanged original JSON"
    assert b"OWNED_RELEASE_NOTE" not in CanonicalModelJson(saved.ToDict()) and (
        "OWNED_RELEASE_NOTE" not in json.dumps(imported)
    ), "Raw annotation contents must not enter the model or import summary"
    assert record.provenance.execution is None and record.provenance.invocation_sha256 is None, (
        "Supplied text cannot fabricate provider execution"
    )
    moved = tmp_path / "Moved Kubernetes Workspace"
    root.rename(moved)
    source.unlink()
    relocated = (moved, saved, cluster,
                 RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list"), source)
    before = {path.relative_to(moved): path.read_bytes()
              for path in moved.rglob("*") if path.is_file()}
    status, replay = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                            profile="kubernetes-list")
    after = {path.relative_to(moved): path.read_bytes()
             for path in moved.rglob("*") if path.is_file()}
    assert status == 0 and replay["created"] == replay["updated"] == 0 and before == after, (
        "Retained replay must need no original file and preserve every relocated owner byte"
    )
    blob = relocated[3].StoragePath(("blobs", "sha256", record.reference.sha256))
    blob.write_bytes(b"corrupt retained original")
    status, refused = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                             profile="kubernetes-list")
    assert status == 4 and refused["status"] == "failed" and (
        LocalModelStore(moved).Open() == saved
    ), "Corrupted retained annotation evidence must refuse without modifying the saved model"


@pytest.mark.parametrize("mode", ["selected-name", "original-text-overflow"])
def test_InstalledKubernetesTextRefusalsPreserveAcquisitionAndGraphTruth(tmp_path, mode):
    """Multiline source admission preserves selected-field and raw-byte refusal boundaries."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, basis, _, evidence, source = context
    payload = json.loads(source.read_bytes())
    pod = KubernetesResource(payload, "Pod", "web-one", "blue")
    payload["items"] = [KubernetesResource(payload, "Namespace", "blue"), pod]
    pod["metadata"]["annotations"] = {"owned.example/release-note": "Owned note\nsecond line"}

    if mode == "selected-name":
        pod["metadata"]["name"] = "OWNED_REJECTED_NOTE\ninvalid"

    else:
        pod["metadata"]["annotations"]["owned.example/release-note"] = "line\n" + "x" * 4092

    raw = json.dumps(payload).encode("utf-8")
    source.write_bytes(raw)
    status, refused = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 4 and refused["failure"] == "normalization" and (
        refused["acquisition_commit"] == "confirmed"
        and refused["model_commit"] == refused["workspace_commit"] == "not-attempted"
    ), "A refused interpretation must acknowledge actual custody without claiming graph saves"
    assert LocalModelStore(root).Open() == basis and (
        LocalWorkspaceStore(root).Open().revision == 0
    ), (
        "Selected-field and original-byte refusals must leave both saved owners unchanged"
    )
    assert evidence.Read(evidence.Get(refused["evidence_id"]).reference) == raw, (
        "A refused interpretation cannot delete or rewrite a legitimately acquired original"
    )
    assert "OWNED_REJECTED_NOTE" not in json.dumps(refused), (
        "Refused selected text must remain outside terminal diagnostics"
    )


def test_InstalledKubernetesRuntimePreservesOracleTriagePortableReplayAndUnknownClaims(tmp_path):
    """Actual console custody and durable consumers retain configured Kubernetes meanings."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, basis, cluster, evidence, source = context
    original = source.read_bytes()
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and imported["command"] == "runtime.import.kubernetes-list", (
        "Installed console failed its explicit Kubernetes profile"
    )
    assert all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), "Actual Kubernetes console lost independent acknowledgements"
    record = evidence.Get(imported["evidence_id"])
    assert evidence.Read(record.reference) == original and record.reference.sha256 == (
        hashlib.sha256(original).hexdigest()
    ), "Kubernetes console changed original file bytes or their complete hash"
    assert record.provenance.tool_version is None and record.provenance.execution is None, (
        "Explicit offline console fabricated native provider detection/execution"
    )
    saved = LocalModelStore(root).Open()
    oracle = json.loads((FIXTURES / "kubernetes-list.oracle.v1.json").read_bytes())
    assert {"objects": len(saved.objects), "relations": len(saved.relations),
            "findings": len(Findings(saved))} == oracle["counts"], "Console graph oracle changed"
    checks = {item.check_id for item in Findings(saved)}
    assert {"tp": len(checks & set(oracle["expected_checks"])),
            "fp": len(checks - set(oracle["expected_checks"])),
            "fn": len(set(oracle["expected_checks"]) - checks),
            "tn": len(set(oracle["absent_checks"]) - checks)} == {
        "tp": 3, "fp": 0, "fn": 0, "tn": 3,
    }, "Actual console lost the independent configured-condition oracle"
    facts = [item for item in saved.observations if item.kind == "runtime-import-source"]
    assert len(facts) == 1 and facts[0].subject_reference == cluster.Reference() and (
        facts[0].attributes["evidence_id"] == record.evidence_id
    ), "Original manifest identity was not bound to the explicitly declared cluster"
    assert saved.revision == basis.revision + 1 and imported["workspace_revision"] == 1, (
        "Kubernetes console used multiple model revisions or different owner bases"
    )
    finding = next(item for item in Findings(saved)
                   if item.check_id == "kubernetes.configured.privileged")
    decision = ModelProvenance("owned.operator", "decision:owned", TIME,
                               "scope:owned", cluster.Reference())
    triaged, _ = TransitionFinding(saved, finding.ToObject(saved.workspace_id).Reference(),
        FindingStatus.DISMISSED, decision, "Owned Kubernetes disposition")
    LocalModelStore(root).Save(triaged, expected_revision=saved.revision)
    status, refreshed = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and refreshed["evidence_id"] != record.evidence_id, (
        "Actual same-byte acquisitions collapsed their original manifest identities"
    )
    expected = LocalModelStore(root).Open()
    disposed = next(item for item in Findings(expected)
                    if item.Fingerprint() == finding.Fingerprint())
    assert disposed.status is FindingStatus.DISMISSED and (
        disposed.status_reason == "Owned Kubernetes disposition"
    ), "Fresh actual import overwrote saved operator triage"
    workspace = LocalWorkspaceStore(root).Open()
    assert set(workspace.evidence_record_references) == {
        record.evidence_id, refreshed["evidence_id"],
    } and len(workspace.evidence_references) == 1 and not workspace.job_references, (
        "Console confused manifest identity with raw content or fabricated an execution job"
    )
    before = {path.relative_to(root): path.read_bytes()
              for path in root.rglob("*") if path.is_file()}
    moved = tmp_path / "Moved Kubernetes Workspace"
    root.rename(moved)
    relocated = (moved, expected, cluster,
                 RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list"), source)
    source.unlink()

    for evidenceId in (refreshed["evidence_id"], record.evidence_id):
        status, replay = Import(tmp_path, relocated, evidence_id=evidenceId,
                                profile="kubernetes-list")
        assert status == 0 and replay["created"] == replay["updated"] == 0 and (
            replay["model_revision"] == expected.revision
            and replay["workspace_revision"] == workspace.revision
        ), "Portable retained Kubernetes replay was not an exact owner-basis no-op"

    assert before == {path.relative_to(moved): path.read_bytes()
                      for path in moved.rglob("*") if path.is_file()}, (
        "Actual retained Kubernetes replay changed authoritative owner bytes"
    )
    status, _ = Console(tmp_path, ["workspace", "open", str(moved), "--json"])
    assert status == 0, "Actual public reopen failed after retained portable import"
    version = ReachabilityModelVersion.FromModel(expected)
    claims = ReadReachabilityClaims(expected, (), workspace_root=moved,
        expected_model_version=version, context_reference="owned-kubernetes-console",
        scope_reference="scope:owned", at="2026-10-14T23:59:59Z")
    edge = next(item for item in expected.relations
                if item.attributes.get("association") == "nominal-role-reference")
    projected = ProjectReachability(expected, (edge.Reference(),), claims,
                                    expected_model_version=version)
    assert not claims.claims and projected.transitions[0].state is ReachabilityState.UNKNOWN, (
        "Actual console turned nominal RBAC into effective physical access"
    )
    resources = [item for item in expected.objects
                 if item.attributes.get("asset_type") == "kubernetes-resource"]
    assert all(item.attributes["effective_permissions"] is None for item in resources), (
        "Actual portable snapshot inferred effective authorization"
    )

    for reportFormat in ("json", "sarif"):
        destination = tmp_path / ("kubernetes-report." + reportFormat)
        status, exported = Console(tmp_path, ["report", "export", str(moved), "--format",
            reportFormat, "--output", str(destination), "--json"])
        assert status == 0 and exported["output_published"] is True, "Actual report export failed"
        document = json.loads(destination.read_bytes())

        if reportFormat == "json":
            assert document["model"] == expected.ToDict(), "JSON lost the exact saved snapshot"

        else:
            run = document["runs"][0]
            assert len(run["results"]) == 2 and len(run["properties"]["closedFindings"]) == 1, (
                "SARIF lost the existing configured-finding disposition"
            )

        assert b"owned-operator" not in destination.read_bytes(), "Raw Kubernetes identity leaked"


def test_InstalledKubernetesRuntimeRetainsHyphenatedCustomResourceRules(tmp_path):
    """The offline console imports nominal custom resource rules with exact original custody."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, _, cluster, evidence, source = context
    payload = json.loads(source.read_bytes())
    role = KubernetesResource(payload, "Role", "reader", "blue")
    role["rules"].append({"apiGroups": ["inventory.example.invalid"], "verbs": ["get"],
                          "resources": ["inventory-records/status", "inventory-records"]})
    raw = json.dumps(payload).encode("utf-8")
    source.write_bytes(raw)
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), "A valid custom resource plural prevented the saved List import"
    record = evidence.Get(imported["evidence_id"])
    saved = LocalModelStore(root).Open()
    retained = next(item for item in saved.objects if item.attributes.get("resource_kind") == "Role"
                    and item.attributes["name"] == "reader")
    assert {tuple(rule["resources"]) for rule in retained.attributes["nominal_rules"]} == {
        ("inventory-records", "inventory-records/status"), ("pods",),
    }, "The saved model lost nominal custom resource or core resource strings"
    assert retained.attributes["effective_permissions"] is None and all(
        part.evidence_references == (record.reference,) for part in retained.provenance
    ), "The nominal Role lost its source or became an effective permission claim"
    assert evidence.Read(record.reference) == raw, "Custom resource terms changed the source bytes"
    moved = tmp_path / "Moved Custom Resource Workspace"
    root.rename(moved)
    source.unlink()
    movedEvidence = RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list")
    relocated = (moved, saved, cluster, movedEvidence, source)
    status, replay = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                            profile="kubernetes-list")
    assert status == 0 and replay["created"] == replay["updated"] == 0 and (
        LocalModelStore(moved).Open() == saved and movedEvidence.Get(record.evidence_id) == record
    ), "Relocated custom resource evidence must replay without importing new facts"


def test_InstalledKubernetesIpv6RegistryImagesPreserveLiteralInventoryAndPortableReplay(tmp_path):
    """Two saved workloads keep exact IPv6/ordinary image text without registry or runtime facts."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, _, cluster, evidence, source = context
    raw = (FIXTURES / "kubernetes-ipv6-images.owned.v1.json").read_bytes()
    source.write_bytes(raw)
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), "Valid bracketed IPv6 declarations must reach all independent import acknowledgements"
    record = evidence.Get(imported["evidence_id"])
    saved = LocalModelStore(root).Open()
    resources = {item.Reference(): item for item in saved.objects
                 if item.attributes.get("asset_type") == "kubernetes-resource"}
    assert {(item.attributes["resource_kind"], item.attributes["name"])
            for item in resources.values()} == {
        ("Namespace", "owned"), ("Deployment", "ipv6-owned"), ("Deployment", "ordinary-owned"),
    }, "The actual saved List must contain exactly its declared resources"
    declarations = [item for item in saved.objects
                    if item.attributes.get("asset_type") == "kubernetes-container-declaration"]
    expected = {
        "with-port": "[2001:db8::10]:5000/owned/app:retained",
        "without-port": "[2001:0DB8::11]/owned/sidecar@sha256:" + "a" * 64,
        "ordinary": "registry.example.invalid/owned/ordinary:v1",
    }
    assert {item.attributes["container_name"]: item.attributes["configured_image"]
            for item in declarations} == expected, (
        "Installed import must preserve every image spelling, including IPv6 case and compression"
    )
    workloadNames = {item.attributes["container_name"]: resources[
        item.attributes["resource_reference"]
    ].attributes["name"] for item in declarations}
    assert workloadNames == {
        "with-port": "ipv6-owned", "without-port": "ipv6-owned", "ordinary": "ordinary-owned",
    }, "Image declarations must remain attributed to their actual exported workload"
    assert all(item.attributes["image_digest_kind"] is None and
               item.attributes["effective_privileges"] is None for item in declarations), (
        "Registry literals or configured SHA-256 text cannot establish runtime image facts"
    )
    assert all(part.evidence_references == (record.reference,)
               for item in declarations for part in item.provenance), (
        "Every declaration must retain its independently owned original List attribution"
    )
    assert evidence.Read(record.reference) == raw and imported["source_sha256"] == (
        hashlib.sha256(raw).hexdigest()
    ), "The original JSON must remain exact through the real console intake"
    assert record.provenance.execution is None and record.provenance.invocation_sha256 is None, (
        "Offline image declarations must not manufacture provider execution provenance"
    )
    moved = tmp_path / "Moved IPv6 Kubernetes Workspace"
    root.rename(moved)
    source.unlink()
    relocated = (moved, saved, cluster,
                 RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list"), source)
    before = {path.relative_to(moved): path.read_bytes()
              for path in moved.rglob("*") if path.is_file()}
    status, replay = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                            profile="kubernetes-list")
    after = {path.relative_to(moved): path.read_bytes()
             for path in moved.rglob("*") if path.is_file()}
    assert status == 0 and replay["created"] == replay["updated"] == 0 and before == after, (
        "Exact retained replay must need no external file and leave every relocated owner unchanged"
    )
    assert LocalModelStore(moved).Open() == saved and relocated[3].Get(
        record.evidence_id
    ) == record, "Saved model and original manifest must survive portable rereading"


def test_InstalledKubernetesDisruptionBudgetsRetainConfiguredFactsAndPortableReplay(tmp_path):
    """The offline console preserves disruption budget facts and the policy/v1 selector oracle."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, _, cluster, evidence, source = context
    raw = (FIXTURES / "kubernetes-disruption-budgets.owned.v1.json").read_bytes()
    source.write_bytes(raw)
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), f"Owned disruption budgets did not reach all storage owners: {imported}"
    record = evidence.Get(imported["evidence_id"])
    assert evidence.Read(record.reference) == raw and (
        imported["source_sha256"] == hashlib.sha256(raw).hexdigest()
        and record.provenance.source_version == "owned-kubernetes-list-v1"
        and record.provenance.execution is None
    ), "Offline import must preserve the original bytes and source identity"
    saved = LocalModelStore(root).Open()
    resources = {item.Reference(): item for item in saved.objects
                 if item.attributes.get("asset_type") == "kubernetes-resource"}
    budgets = {key: item for key, item in resources.items()
               if item.attributes["resource_kind"] == "PodDisruptionBudget"}
    assert {item.attributes["name"]: (
        item.attributes["configured_min_available"], item.attributes["configured_max_unavailable"],
        item.attributes["configured_unhealthy_pod_eviction_policy"],
    ) for item in budgets.values()} == {
        "filtered": ("0075%", None, "AlwaysAllow"),
        "namespace-wide": (None, 0, "IfHealthyBudget"),
        "explicit-null": (1, None, None), "unset-selector": (None, "100%", None),
    }, "Configuration must preserve literal percentages, explicit zero and omitted values"
    assert len(budgets) == 4 and all(item.identity.kind is ObjectKind.ASSET and (
        item.attributes["effective_enforcement"] is None
        and tuple(part.evidence_references for part in item.provenance) == ((record.reference,),)
    ) for item in budgets.values()), "Budget facts must remain original and descriptive"
    matches = [edge for edge in saved.relations if edge.source_reference in budgets
               and edge.attributes["association"] == "configured-pod-selector-match"]
    assert len(matches) == 4 and {
        (budgets[edge.source_reference].attributes["name"],
         resources[edge.target_reference].attributes["namespace"],
         resources[edge.target_reference].attributes["name"]) for edge in matches
    } == {
        ("filtered", "blue", "reviews"), ("namespace-wide", "blue", "reviews"),
        ("namespace-wide", "blue", "worker"), ("namespace-wide", "blue", "no-labels"),
    }, "Policy/v1 selector behavior must follow the independent same-namespace oracle"
    assert all(edge.attributes["effective_enforcement"] is None and (
        tuple(part.evidence_references for part in edge.provenance) == ((record.reference,),)
    ) for edge in matches) and not Findings(saved), (
        "Selector matches must remain original configured associations"
    )

    moved = tmp_path / "Moved Disruption Budget Workspace"
    root.rename(moved)
    source.unlink()
    movedEvidence = RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list")
    relocated = (moved, saved, cluster, movedEvidence, source)
    before = {path.relative_to(moved): path.read_bytes()
              for path in moved.rglob("*") if path.is_file()}
    status, replay = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                            profile="kubernetes-list")
    assert status == 0 and replay["created"] == replay["updated"] == 0 and before == {
        path.relative_to(moved): path.read_bytes() for path in moved.rglob("*") if path.is_file()
    }, "Retained replay must preserve the exact relocated model and evidence owners"
    assert LocalModelStore(moved).Open() == saved and movedEvidence.Get(record.evidence_id) == (
        record
    ), "Relocated model and evidence must be readable under the same source identity"
    version = ReachabilityModelVersion.FromModel(saved)
    claims = ReadReachabilityClaims(saved, (), workspace_root=moved,
        expected_model_version=version, context_reference="owned-disruption-budget-console",
        scope_reference="scope:owned", at="2026-10-14T23:59:59Z")
    reachability = ProjectReachability(saved, tuple(edge.Reference() for edge in matches), claims,
                                       expected_model_version=version)
    assert len(reachability.transitions) == 4 and all(
        item.state is ReachabilityState.UNKNOWN for item in reachability.transitions
    ), "Saved configuration alone cannot assess physical reachability"

    destination = tmp_path / "disruption-budget-report.json"
    status, exported = Console(tmp_path, ["report", "export", str(moved), "--format", "json",
        "--output", str(destination), "--json"])
    assert status == 0 and exported["output_published"] is True, "Offline export failed"
    report = destination.read_bytes()
    assert json.loads(report)["model"] == saved.ToDict(), "The report must include the budgets"
    assert all(marker in raw and marker not in report for marker in (
        b"fixture-only-app", b"fixture-only-note", b"disruptionsAllowed",
    )), "Raw labels, annotations or budget status entered the report"


def test_InstalledKubernetesAutoscalersRetainExactTargetsAndPortableReplay(tmp_path):
    """The offline console preserves separate configuration, status and original bytes."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, _, cluster, evidence, source = context
    raw = (FIXTURES / "kubernetes-autoscalers.owned.v1.json").read_bytes()
    source.write_bytes(raw)
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), f"Saved Kubernetes autoscalers did not reach all storage owners: {imported}"
    record = evidence.Get(imported["evidence_id"])
    assert evidence.Read(record.reference) == raw and (
        imported["source_sha256"] == hashlib.sha256(raw).hexdigest()
        and record.provenance.source_version == "owned-kubernetes-list-v1"
        and record.provenance.execution is None
    ), "Offline intake must preserve exact original bytes and source identity"
    saved = LocalModelStore(root).Open()
    resources = {item.Reference(): item for item in saved.objects
                 if item.attributes.get("asset_type") == "kubernetes-resource"}
    autoscalers = {key: item for key, item in resources.items()
                   if item.attributes["resource_kind"] == "HorizontalPodAutoscaler"}
    assert {item.attributes["name"]: (
        item.attributes["scale_target_api_version"], item.attributes["configured_min_replicas"],
        item.attributes["configured_max_replicas"], item.attributes["reported_current_replicas"],
        item.attributes["reported_desired_replicas"],
    ) for item in autoscalers.values()} == {
        "matched": ("apps/v1", 0, 12, 3, 4), "unversioned": (None, None, 6, None, None),
        "outside-only": ("apps/v1", 1, 8, 0, 1),
    }, "Saved HPA facts must distinguish configured limits, reported counts and unknowns"
    links = [edge for edge in saved.relations
             if edge.attributes["association"] == "configured-autoscaler-target"]
    assert len(links) == 1, "Only one exact same-namespace target exists in the original"
    edge = links[0]
    target = resources[edge.target_reference]
    assert autoscalers[edge.source_reference].attributes["name"] == "matched" and (
        target.attributes["resource_kind"], target.attributes["namespace"],
        target.attributes["name"], target.attributes["resource_uid"]
    ) == ("Deployment", "blue", "reviews", "00000000-0000-0000-0000-000000000223"), (
        "The association must point to the exact exported workload identity"
    )
    assert all(item.attributes["effective_scaling"] is None and (
        tuple(part.evidence_references for part in item.provenance) == ((record.reference,),)
    ) for item in (*autoscalers.values(), edge)) and not Findings(saved), (
        "Autoscaler facts and links must remain original and descriptive"
    )

    moved = tmp_path / "Moved Autoscaler Workspace"
    root.rename(moved)
    source.unlink()
    movedEvidence = RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list")
    relocated = (moved, saved, cluster, movedEvidence, source)
    before = {path.relative_to(moved): path.read_bytes()
              for path in moved.rglob("*") if path.is_file()}
    status, replay = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                            profile="kubernetes-list")
    assert status == 0 and replay["created"] == replay["updated"] == 0 and before == {
        path.relative_to(moved): path.read_bytes() for path in moved.rglob("*") if path.is_file()
    }, "Portable replay must preserve the evidence, workspace and model bytes"

    destination = tmp_path / "autoscaler-report.json"
    status, exported = Console(tmp_path, ["report", "export", str(moved), "--format", "json",
        "--output", str(destination), "--json"])
    assert status == 0 and exported["output_published"] is True, "Offline export failed"
    report = destination.read_bytes()
    assert json.loads(report)["model"] == saved.ToDict(), "The report must include the saved facts"
    assert all(marker in raw and marker not in report for marker in (
        b"fixture-only-scaling-pressure", b"FixtureOnlyScalingDecision",
    )), "Unselected metrics or conditions entered the report"


def test_InstalledKubernetesEndpointSlicesRetainCountsServiceLinksAndPortableReplay(tmp_path):
    """The offline console keeps declared readiness, service links and original custody."""

    context = ConsoleContext(tmp_path, profile="kubernetes-list")
    root, _, cluster, evidence, source = context
    raw = (FIXTURES / "kubernetes-endpoint-slices.owned.v1.json").read_bytes()
    source.write_bytes(raw)
    status, imported = Import(tmp_path, context, profile="kubernetes-list")
    assert status == 0 and all(imported[name] == "confirmed" for name in (
        "acquisition_commit", "model_commit", "workspace_commit",
    )), f"Owned EndpointSlice List must reach every storage acknowledgement: {imported}"
    record = evidence.Get(imported["evidence_id"])
    assert record.provenance.source_version == "owned-kubernetes-list-v1" and (
        evidence.Read(record.reference) == raw
    ), "EndpointSlice records must retain original bytes and the existing profile identity"
    saved = LocalModelStore(root).Open()
    resources = {item.Reference(): item for item in saved.objects
                 if item.attributes.get("asset_type") == "kubernetes-resource"}
    slices = {key: item for key, item in resources.items()
              if item.attributes["resource_kind"] == "EndpointSlice"}
    reported = {item.attributes["name"]: (
        item.attributes["reported_address_type"], item.attributes["reported_endpoint_count"],
        item.attributes["reported_readiness_counts"],
    ) for item in slices.values()}
    assert reported == {
        "reviews-v4": ("IPv4", 4, {"ready": 1, "not_ready": 1, "unspecified": 2}),
        "reviews-v6": ("IPv6", 0, {"ready": 0, "not_ready": 0, "unspecified": 0}),
        "unresolved-v6": ("IPv6", None, None),
        "unlabelled": ("FQDN", 1, {"ready": 0, "not_ready": 1, "unspecified": 0}),
    }, "Readiness counts must distinguish explicit flags, empty collections and unknowns"
    assert len(resources) == 9 and all(item.attributes["physical_reachability"] is None and (
        item.identity.kind is ObjectKind.ASSET
        and tuple(part.evidence_references for part in item.provenance) == ((record.reference,),)
    ) for item in slices.values()), "Slice inventory must keep canonical original attribution"
    links = [edge for edge in saved.relations
             if edge.attributes["association"] == "declared-service-endpoint-slice"]
    assert {(resources[edge.source_reference].attributes["namespace"],
             resources[edge.source_reference].attributes["name"],
             slices[edge.target_reference].attributes["name"]) for edge in links} == {
        ("blue", "reviews", "reviews-v4"), ("blue", "reviews", "reviews-v6"),
    }, "Slice Service links must resolve only complete same-namespace source coordinates"
    assert len(links) == 2 and all(edge.attributes["physical_reachability"] is None and (
        tuple(part.evidence_references for part in edge.provenance) == ((record.reference,),)
    ) for edge in links), "Service links must retain source provenance and unknown reachability"
    assert not Findings(saved), "Declared readiness must not become a finding"

    moved = tmp_path / "Moved Slice Workspace"
    root.rename(moved)
    source.unlink()
    movedEvidence = RuntimeEvidenceStore(moved / "evidence", profile="kubernetes-list")
    relocated = (moved, saved, cluster, movedEvidence, source)
    before = {path.relative_to(moved): path.read_bytes()
              for path in moved.rglob("*") if path.is_file()}
    status, replay = Import(tmp_path, relocated, evidence_id=record.evidence_id,
                            profile="kubernetes-list")
    assert status == 0 and replay["created"] == replay["updated"] == 0 and before == {
        path.relative_to(moved): path.read_bytes() for path in moved.rglob("*") if path.is_file()
    }, "Relocated replay must preserve the evidence, workspace and model bytes"

    destination = tmp_path / "slice-report.json"
    status, exported = Console(tmp_path, ["report", "export", str(moved), "--format", "json",
        "--output", str(destination), "--json"])
    assert status == 0 and exported["output_published"] is True, "Offline export failed"
    report = destination.read_bytes()
    assert json.loads(report)["model"] == saved.ToDict(), "The report must include the saved slices"
    assert all(marker in raw and marker not in report for marker in (
        b"private-slice-", b"192.0.2.61",
    )), "Raw endpoint addressing or topology entered the report"
