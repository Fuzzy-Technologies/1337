# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise installed offline policy review against one isolated original K3s session."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.findings import ApplyFindings, Finding, FindingSeverity
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.native_image_completion import VerifyNativeImageScanCompletion
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.e2e.test_runtime_cli import Console, Import
from tests.functional.test_runtime_image_correlation import RuntimeAnchor

_ORACLE = json.loads((Path(__file__).parents[1] / "fixtures" / "trivy" /
                      "runtime_image_oracle.json").read_bytes())
_ROLE = {"delivery": "kubernetes-policy-delivery", "ingress": "kubernetes-ingress-access",
         "audit": "kubernetes-authorization-audit"}
_PHASES = {"permitted": "CONFIRMED", "revoked": "BLOCKED"}


def Retain(root: Path, raw: bytes, role: str, scope: str, start: str, end: str) -> str:
    """Acknowledge one previously captured file with the real local evidence owner.

    Args:
        root: Selected original workspace.
        raw: Exact local source bytes.
        role: The established source profile.
        scope: Existing source attribution scope.
        start: Inclusive capture start time.
        end: Inclusive capture completion time.

    Returns:
        The actual selected immutable evidence manifest ID.
    """

    workspaces = LocalWorkspaceStore(root)
    workspace = workspaces.Open()
    provenance = EvidenceProvenance(
        workspace.workspace_id, scope, "inventory." + role, "1", None, start, end,
    )

    if role == "oci-image-manifest":
        provenance = replace(provenance, source_id="image.oci-manifest")
        media = "application/vnd.oci.image.manifest.v1+json"

    else:
        media = "application/json"

    store = LocalEvidenceStore(root / "evidence")
    record = store.Put(raw, role, media, provenance)
    workspaces.Save(replace(workspace,
        evidence_references=(*workspace.evidence_references, record.reference),
        evidence_record_references=(*workspace.evidence_record_references, record.evidence_id)))

    return record.evidence_id


def Register(directory: Path, root: Path, selection: str, cluster) -> tuple[str, ...]:
    """Import one owned List and retain the independent trace sources for that phase."""

    phase = directory / selection
    store = LocalEvidenceStore(root / "evidence")
    source = phase / "inventory.json"
    delivery = json.loads((phase / "delivery.json").read_bytes())
    status, summary = Import(directory, (root, None, cluster, store, source),
                             profile="kubernetes-list")
    assert status == 0, "The installed product must import the actual source List"
    assert summary["source_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest(), (
        "The original saved List must preserve every selected byte"
    )
    evidence = tuple(Retain(root, (phase / f"{name}.json").read_bytes(), role, "scope:owned",
                            delivery["client_started"], delivery["client_finished"])
                     for name, role in _ROLE.items())

    return summary["evidence_id"], *evidence


def EvidenceDirectory(option: str) -> Path:
    """Select one physical local source directory for genuine installed acceptance."""

    value = os.environ.get(option)

    if value is None:
        pytest.skip(f"Select the original local owned inputs in {option}")

    return Path(value).resolve(strict=True)


def RecordPosture(root: Path, source: str) -> dict[str, str]:
    """Record two observed declaration advisories for the matching and control container.

    Args:
        root: Selected real workspace after imported Kubernetes configuration.
        source: Exact original configuration evidence ID for both advisories.

    Returns:
        Advisory canonical references keyed by the two original container names.
    """

    evidence = LocalEvidenceStore(root / "evidence")
    original = evidence.Get(source)
    models = LocalModelStore(root)
    basis = models.Open()
    candidates = [item for item in basis.objects
        if item.attributes.get("asset_type") == "kubernetes-container-declaration"
        and item.attributes.get("container_name") in {"app", "sample"}]
    assert len(candidates) == 2, "Both actual workload containers must be represented"
    findings = []
    references = {}

    for candidate in candidates:
        assert candidate.attributes["read_only_root_filesystem"] is None, (
            "The selected original leaves the declared filesystem flag absent"
        )
        contexts = tuple(context for context in candidate.provenance
                         if original.reference in context.evidence_references)
        assert len(contexts) == 1, "The advisory must retain only the selected List attribution"
        finding = Finding(candidate.Reference(), "selected-posture-flag-not-recorded",
                          "securityContext.readOnlyRootFilesystem",
                          "The original does not declare the read-only filesystem flag.",
                          contexts, severity=FindingSeverity.INFORMATIONAL, confidence=1.0)
        findings.append(finding)
        references[candidate.attributes["container_name"]] = (
            finding.ToObject(basis.workspace_id).Reference()
        )

    proposed, _ = ApplyFindings(basis, tuple(findings))
    models.Save(proposed, expected_revision=basis.revision)

    return references


def test_LocalKubernetesDeliveryAndBoundWorkloadAuthorization(tmp_path):
    """Reuse the same workload UID across real controller and RBAC observations."""

    source = EvidenceDirectory("FUZZY1337_KUBERNETES_POLICY_RECORDS")
    image = EvidenceDirectory("FUZZY1337_RUNTIME_IMAGE_SOURCE")
    root = tmp_path / "workspace"
    shutil.copytree(image / "workspace", root)
    native = json.loads((image / "native-summary.json").read_bytes())
    scan = native["completion_record_reference"]
    scanScope = VerifyNativeImageScanCompletion(root, scan).native.provenance.scope_reference
    register, _ = Console(tmp_path, ["scope", "create", str(root), "--id", "owned",
                                    "--allow-ip", "192.0.2.40", "--json"])
    assert register == 0, "The real workspace must own the runtime and distinct source scopes"
    cluster = RuntimeAnchor(root, ObjectKind.ASSET, "kubernetes-cluster:m4-policy",
                            {"asset_type": "kubernetes-cluster", "cluster_id": "m4-policy"})
    stamp = datetime.now(UTC).isoformat()
    manifest = Retain(root, (image / "manifest.json").read_bytes(), "oci-image-manifest",
                      scanScope, stamp, stamp)
    repository = _ORACLE["repository"] + "@" + _ORACLE["manifest"]
    imageSelection = ["--scan-completion", scan, "--repository-digest", repository,
                      "--image-manifest", manifest]
    review = {}
    args = {}

    for name in _PHASES:
        inventory, delivery, ingress, audit = Register(source, root, name, cluster)
        args[name] = ["--evidence", inventory, "--delivery", delivery, "--ingress-log", ingress,
                      "--audit", audit]

    findings = RecordPosture(root, args["permitted"][1])

    for name, expected in _PHASES.items():
        status, response = Console(tmp_path, ["runtime", "review-kubernetes-policy", str(root),
                            *args[name], *imageSelection, "--json"])
        assert status == 0, f"Installed verifier did not admit genuine {name} originals"
        result = response["review"]
        assert result["ingress_delivery"]["state"] == "CONFIRMED", "Native ingress was delivered"
        assert result["workload_authorization"]["state"] == expected, "Audited read disagrees"
        assert result["selected_image"]["containers"][0]["reported_runtime_use"] == {
            "manifest_digest": _ORACLE["manifest"], "config_digest": _ORACLE["config"],
        }, "The originally attested container must have the previously scanned image"
        assert result["selected_image"]["containers"][0]["container_name"] == "sample", (
            "The verified sidecar image must never be attributed to the HTTP handler"
        )
        assert result["selected_image"]["finding_references"] == [findings["sample"]], (
            "Attach the real selected sidecar posture and omit the app's unrelated advisory"
        )
        assert result["network_policy_enforcement"] == "UNKNOWN", (
            "A delivered request does not verify general CNI policy enforcement"
        )
        review[name] = result

    pins = [record["components"] for record in review.values()]
    assert len({pin["pod"]["uid"] for pin in pins}) == 1, "The real Pod identity must stay stable"
    assert len({pin["resource"]["uid"] for pin in pins}) == 1, "The same ConfigMap must be read"
    assert pins[0]["role_binding"] is not None and pins[1].get("role_binding") is None, (
        "The same role binding must disappear only after the actual policy change"
    )
    assert LocalModelStore(root).Open().objects, "The ordinary product model must own the graph"
    swapped = [*args["permitted"][:-1], args["revoked"][-1]]
    status, outcome = Console(tmp_path, ["runtime", "review-kubernetes-policy", str(root),
                                         *swapped, *imageSelection, "--json"])
    assert status == 4 and outcome["review"] is None, "A foreign audit event must not join"

    output = os.environ.get("FUZZY1337_KUBERNETES_POLICY_RECEIPT")

    if output is not None:
        Path(output).write_text(json.dumps(review, indent=2, sort_keys=True) + "\n",
                                encoding="utf-8")
