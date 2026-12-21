# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check selection and exact original evidence custody for the Kubernetes policy view."""

from __future__ import annotations

import hashlib
import socket
from dataclasses import replace
from pathlib import Path

import pytest

from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.kubernetes_policy_view import ViewRetainedKubernetesPolicy
from fuzzy1337.model import CanonicalModelJson, LocalModelStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.runtime_helpers import Arguments, KubernetesContext, Run

_START = "2026-12-07T08:03:00.000000+00:00"
_READ = "2026-12-07T08:03:00.100000+00:00"
_COMPLETE = "2026-12-07T08:03:00.110000+00:00"
_RECEIVER = "2026-12-07T08:03:00.120000+00:00"
_END = "2026-12-07T08:03:00.200000+00:00"
_NAMESPACE = "owned"
_CLUSTER = "10000000-0000-0000-0000-000000000001"
_AUDIT = "20000000-0000-0000-0000-000000000002"
_RESOURCE = "30000000-0000-0000-0000-000000000003"
_SOURCE = {
    "delivery": "kubernetes-policy-delivery", "ingress": "kubernetes-ingress-access",
    "audit": "kubernetes-authorization-audit",
}


def FixtureDocuments(allowed: bool) -> tuple[dict, dict, dict, dict]:
    """Build an independent version- and identity-pinned synthetic authorization oracle.

    Args:
        allowed: Select the original installed binding and its 200 or the later 403 case.

    Returns:
        Selected inventory, receiver, controller and audit documents.
    """

    rows = []
    selected = {}

    def Add(kind: str, api: str, name: str, key: str | None = None, **fields: object) -> dict:
        """Register a unique literal object and preserve its exact selection coordinates."""

        uid = "10000000-0000-0000-0000-" + f"{len(rows) + 1:012d}"
        metadata = {"name": name, "uid": uid, "resourceVersion": str(135 + len(rows))}

        if kind != "Namespace":
            metadata["namespace"] = _NAMESPACE

        if key is not None:
            selected[key] = {"name": name, "uid": uid,
                             "resource_version": metadata["resourceVersion"]}

        rows.append({"kind": kind, "apiVersion": api, "metadata": metadata, **fields})

        return metadata

    networking = "networking.k8s.io/v1"
    rbac = "rbac.authorization.k8s.io/v1"
    assert Add("Namespace", "v1", "kube-system")["uid"] == _CLUSTER, (
        "The independent selected source must use the declared cluster UID"
    )
    Add("Namespace", "v1", _NAMESPACE)
    Add("ServiceAccount", "v1", "reader", "service_account")
    Add("Ingress", networking, "status", "ingress", spec={"ingressClassName": "traefik", "rules": [{
        "host": "owned.invalid", "http": {"paths": [{"path": "/", "pathType": "Prefix",
        "backend": {"service": {"name": "status", "port": {"number": 80}}}}]},
    }]})
    Add("Service", "v1", "status", "service",
        spec={"type": "ClusterIP", "clusterIP": "192.0.2.10", "selector": {"app": "sample"},
              "ports": [{"name": "http", "port": 80, "targetPort": 8080}]})
    pod = Add("Pod", "v1", "sample", "pod", spec={"serviceAccountName": "reader",
        "containers": [{"name": "app", "image": "example.invalid/app:owned"}]})
    pod["labels"] = {"app": "sample"}
    Add("NetworkPolicy", networking, "selected", "network_policy", spec={
        "podSelector": {"matchLabels": {"app": "sample"}}, "policyTypes": ["Ingress"],
        "ingress": [],
    })
    Add("Role", rbac, "reader", "role", rules=[{"apiGroups": [""],
        "verbs": ["get"], "resourceNames": ["known-config"], "resources": ["configmaps"]}])
    selected["role_binding"] = None

    if allowed:
        Add("RoleBinding", rbac, "selected", "role_binding", subjects=[
            {"kind": "ServiceAccount", "namespace": _NAMESPACE, "name": "reader"},
        ], roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"})

    selected["resource"] = {"name": "known-config", "uid": _RESOURCE, "resource_version": "177"}
    inventory = {"apiVersion": "v1", "kind": "List", "metadata": {}, "items": rows}
    response = 200 if allowed else 403
    delivery = {"schema_version": 1, "cluster_uid": _CLUSTER, "namespace": _NAMESPACE,
        "inventory_sha256": hashlib.sha256(CanonicalModelJson(inventory)).hexdigest(),
        "client_started": _START, "client_finished": _END, "client_status": 200,
        "components": selected, "receiver": {
            "request_id": "known-original", "pod_uid": pod["uid"], "audit_id": _AUDIT,
            "observed_at": _RECEIVER, "api_status": response, "resource": (
                {"uid": _RESOURCE, "resourceVersion": "177"} if allowed else None
            ),
        }}
    router = {"RequestPath": "/status/known-original", "RequestHost": "owned.invalid",
              "ServiceURL": "http://192.0.2.10:80", "ServiceName": "owned-status-80@kubernetes",
              "RouterName": "owned-status-owned-invalid@kubernetes", "RequestMethod": "GET",
              "DownstreamStatus": 200, "OriginStatus": 200, "StartUTC": _START}
    audit = {"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "Metadata",
             "auditID": _AUDIT, "requestURI": "/api/v1/namespaces/owned/configmaps/known-config",
             "verb": "get", "stage": "ResponseComplete", "responseStatus": {"code": response},
             "requestReceivedTimestamp": _READ, "stageTimestamp": _COMPLETE,
             "annotations": {"authorization.k8s.io/decision": "allow" if allowed else "forbid",
                 "authorization.k8s.io/reason": (
                     'RBAC: allowed by RoleBinding "selected/owned" of Role "reader" '
                     'to ServiceAccount "reader/owned"' if allowed else ""
                 )},
             "user": {"username": "system:serviceaccount:owned:reader",
                      "uid": selected["service_account"]["uid"],
                      "extra": {"authentication.kubernetes.io/pod-name": ["sample"],
                                "authentication.kubernetes.io/pod-uid": [pod["uid"]]}},
             "objectRef": {"resource": "configmaps", "namespace": _NAMESPACE,
                           "name": "known-config", "apiVersion": "v1"}}

    return inventory, delivery, router, audit


def Retain(root: Path, label: str, document: dict | bytes, *, scope: str = "scope:owned",
           acknowledge: bool = True, started: str = _START) -> str:
    """Register one selected fixture proof with the real immutable workspace owners."""

    workspaces = LocalWorkspaceStore(root)
    workspace = workspaces.Open()
    role = _SOURCE[label]
    provenance = EvidenceProvenance(workspace.workspace_id, scope, "inventory." + role, "1",
                                    None, started, _END)
    payload = document if isinstance(document, bytes) else CanonicalModelJson(document)
    store = LocalEvidenceStore(root / "evidence")
    record = store.Put(payload, role, "application/json", provenance)

    if acknowledge:
        workspaces.Save(replace(workspace,
            evidence_references=(*workspace.evidence_references, record.reference),
            evidence_record_references=(*workspace.evidence_record_references, record.evidence_id)))

    return record.evidence_id


def OpenFixture(directory: Path, allowed: bool = True) -> tuple:
    """Import the fixture through the ordinary selected-file runtime product handler."""

    context = KubernetesContext(directory)
    root, _, _, _, source = context
    inventory, delivery, ingress, audit = FixtureDocuments(allowed)
    source.write_bytes(CanonicalModelJson(inventory))
    status, summary = Run(Arguments(context, profile="kubernetes-list"))
    assert status == 0, "The original supported Kubernetes List must import"

    return root, summary["evidence_id"], {"delivery": delivery, "ingress": ingress, "audit": audit}


def Bundle(root: Path, documents: dict) -> tuple[str, str, str]:
    """Retain the three selected proof document roles in CLI invocation order."""

    return (Retain(root, "delivery", documents["delivery"]),
            Retain(root, "ingress", documents["ingress"]),
            Retain(root, "audit", documents["audit"]))


@pytest.mark.parametrize("allowed", (True, False))
def test_SelectedKubernetesPolicyJoinsLateAuditAndOriginalRelations(tmp_path, monkeypatch, allowed):
    """Distinguish confirmed delivery from the workload's authorization in the saved graph."""

    root, selection, documents = OpenFixture(tmp_path, allowed)
    proof = Bundle(root, documents)

    def Forbid(*arguments, **options):
        """Refuse any attempt to open a socket during offline review."""

        pytest.fail("The retained policy review attempted network access")

    monkeypatch.setattr(socket, "socket", Forbid)
    model = LocalModelStore(root).Open()
    workspace = LocalWorkspaceStore(root).Open()
    result = ViewRetainedKubernetesPolicy(root, selection, *proof)

    assert result["ingress_delivery"]["state"] == "CONFIRMED", "The source route was observed"
    assert result["network_policy_enforcement"] == "UNKNOWN", "One allowed route cannot prove CNI"
    assert result["workload_authorization"]["state"] == ("CONFIRMED" if allowed else "BLOCKED"), (
        "The API server's independent decision must control the outcome"
    )
    assert result["workload_authorization"]["subject"] == "system:serviceaccount:owned:reader", (
        "An ingress client must not inherit workload authorization"
    )
    assert len(result["graph"]) == (6 if allowed else 4), "Only selected original links count"
    assert all(row["relation_reference"] in {item.Reference() for item in model.relations}
               for row in result["graph"]), "Every displayed link resolves to the current model"
    assert ViewRetainedKubernetesPolicy(root, selection, *proof) == result, "Review must be stable"
    assert (LocalModelStore(root).Open(), LocalWorkspaceStore(root).Open()) == (model, workspace), (
        "Offline review must preserve both owning snapshots"
    )


@pytest.mark.parametrize(("document", "path", "replacement"), [
    ("delivery", ("inventory_sha256",), "f" * 64),
    ("delivery", ("cluster_uid",), _RESOURCE),
    ("delivery", ("client_started",), "invalid private scalar"),
    ("delivery", ("client_finished",), "2026-12-07T08:04:01.000000+00:00"),
    ("delivery", ("schema_version",), True),
    ("delivery", ("client_status",), 204),
    ("delivery", ("receiver", "pod_uid"), _RESOURCE),
    ("delivery", ("receiver", "audit_id"), _RESOURCE),
    ("delivery", ("receiver", "resource", "resourceVersion"), "178"),
    ("delivery", ("components", "network_policy", "name"), "missing"),
    ("delivery", ("components", "service", "resource_version"), "9"),
    ("delivery", ("components", "role_binding"), None),
    ("ingress", ("ServiceURL",), "http://192.0.2.12:80"),
    ("ingress", ("ServiceURL",), "http://192.0.2.10:bad"),
    ("ingress", ("RequestPath",), "/status/decoy"),
    ("ingress", ("OriginStatus",), 503),
    ("ingress", ("RouterName",), "another-namespace@kubernetes"),
    ("ingress", ("StartUTC",), _COMPLETE.replace("03:00", "04:00")),
    ("audit", ("verb",), "list"),
    ("audit", ("stage",), "ResponseStarted"),
    ("audit", ("user", "username"), "system:serviceaccount:elsewhere:reader"),
    ("audit", ("user", "uid"), _CLUSTER),
    ("audit", ("user", "extra", "authentication.kubernetes.io/pod-uid"), [_CLUSTER]),
    ("audit", ("objectRef", "name"), "other-config"),
    ("audit", ("annotations", "authorization.k8s.io/reason"), "another source"),
    ("audit", ("responseObject",), {"omitted": True}),
    ("audit", ("stageTimestamp",), "2026-12-07T08:12:20.000000+00:00"),
])
def test_UnboundPolicyProofFailsBeforeReturningGraph(tmp_path, document, path, replacement):
    """Reject substituted owner, operation, topology and time fields without echoing inputs."""

    root, selection, documents = OpenFixture(tmp_path)
    target = documents[document]

    for key in path[:-1]:
        target = target[key]

    target[path[-1]] = replacement
    proof = Bundle(root, documents)

    with pytest.raises(ValueError) as caught:
        ViewRetainedKubernetesPolicy(root, selection, *proof)

    assert caught.value.__cause__ is caught.value.__context__ is None, (
        "Internal parser or validation failures cannot retain source-bearing exceptions"
    )
    assert "private scalar" not in str(caught.value), "The bounded diagnostic must redact source"


@pytest.mark.parametrize("selection", ("unregistered", "foreign", "oversize", "duplicate", "late"))
def test_KubernetesPolicyProofRefusesUnreadableOrUnownedOriginal(tmp_path, selection):
    """Require acknowledged bounded strict evidence before presenting an authorization result."""

    root, inventory, sources = OpenFixture(tmp_path)
    kwargs = {}
    audit = sources["audit"]

    if selection == "unregistered":
        kwargs["acknowledge"] = False

    elif selection == "foreign":
        kwargs["scope"] = "scope:elsewhere"

    elif selection == "oversize":
        audit = {"untrusted": "x" * 17000}

    elif selection == "duplicate":
        audit = b'{"sentinel":1,"sentinel":2}'

    else:
        kwargs["started"] = _READ

    proofs = (Retain(root, "delivery", sources["delivery"]),
              Retain(root, "ingress", sources["ingress"]), Retain(root, "audit", audit, **kwargs))

    with pytest.raises(ValueError):
        ViewRetainedKubernetesPolicy(root, inventory, *proofs)


def test_ProductRefusesIncompleteImageSelection(tmp_path):
    """Expose the explicit read-only runtime route with familiar configuration failures."""

    root, selection, documents = OpenFixture(tmp_path)
    proof = Bundle(root, documents)
    arguments = ["review-kubernetes-policy", str(root), "--evidence", selection,
                 "--delivery", proof[0], "--ingress-log", proof[1], "--audit", proof[2]]
    status, result = Run(arguments)
    assert status == 0 and result["status"] == "succeeded", "The real runtime route must succeed"
    status, result = Run([*arguments, "--scan-completion", selection])
    assert status == 2 and result["failure"] == "configuration", "Image selections are explicit"
