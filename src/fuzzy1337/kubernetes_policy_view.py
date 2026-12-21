# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Review a retained, explicitly selected Kubernetes service and authorization observation."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import TextIO, cast
from urllib.parse import urlsplit

from fuzzy1337.evidence import (
    CheckStorageEntry,
    EvidenceError,
    EvidenceRecord,
    LocalEvidenceStore,
    NormalizeEvidenceTime,
    RequireEvidenceDigest,
)
from fuzzy1337.kubernetes_inventory import (
    BuildInventoryCandidates,
    InventoryBatch,
    KubernetesInventoryLimits,
    Name,
    UniqueFields,
)
from fuzzy1337.kubernetes_runtime_view import ViewRetainedKubernetesImageUse
from fuzzy1337.model import CanonicalModelJson, LocalModelStore, ObjectKind, Relation, RelationKind
from fuzzy1337.reachability import ReachabilityState, RejectConstant
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.runtime_commands import (
    ReadAcknowledgedRuntimeSource,
    RuntimeEvidenceStore,
    RuntimeFailure,
    RuntimePath,
)
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

__all__ = ["ViewRetainedKubernetesPolicy"]

_MAX_SOURCE_BYTES = 16_384
_UID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
_REQUEST = re.compile(r"[a-z0-9-]{1,48}")
_VERSION = re.compile(r"[0-9]{1,64}")
_COMPONENTS = {
    "ingress": "Ingress", "service": "Service", "pod": "Pod",
    "network_policy": "NetworkPolicy", "service_account": "ServiceAccount",
    "role": "Role", "role_binding": "RoleBinding",
}
_PROOF_TYPES = {
    "kubernetes-policy-delivery": "inventory.kubernetes-policy-delivery",
    "kubernetes-ingress-access": "inventory.kubernetes-ingress-access",
    "kubernetes-authorization-audit": "inventory.kubernetes-authorization-audit",
}


def Original(store: LocalEvidenceStore, workspace: WorkspaceState, identity: str, role: str,
             scope: str) -> tuple[EvidenceRecord, dict[str, object]]:
    """Read an acknowledged proof after checking its exact workspace, scope and physical bounds.

    Args:
        store: The existing local evidence owner.
        workspace: The saved workspace that acknowledged the proof.
        identity: Explicit original manifest reference.
        role: The selected evidence profile.
        scope: The exact scope owning the selected Kubernetes export.

    Returns:
        The verified original manifest and its bounded JSON object.
    """

    if type(identity) is not str or not identity.startswith("sha256:"):
        raise ValueError("Kubernetes policy proof requires an original manifest identity")

    RequireEvidenceDigest(identity[7:])

    if identity not in workspace.evidence_record_references:
        raise ValueError("Kubernetes policy proof is absent from the saved workspace")

    record = store.ReadManifest(identity)
    source = record.provenance
    reference = record.reference

    if (
        reference not in workspace.evidence_references or reference.role != role
        or reference.media_type != "application/json" or source.source_id != _PROOF_TYPES[role]
        or source.source_version != "1" or source.workspace_id != workspace.workspace_id
        or source.scope_reference != scope or source.invocation_sha256 is not None
        or source.execution is not None or not 1 <= reference.size_bytes <= _MAX_SOURCE_BYTES
        or reference.locator != "blobs/sha256/" + reference.sha256
    ):
        raise ValueError("Kubernetes policy proof differs from its owned evidence profile")

    entry = CheckStorageEntry(store.StoragePath(("blobs", "sha256", reference.sha256)),
                              directory=False)

    if entry.st_size != reference.size_bytes or entry.st_nlink != 1:
        raise ValueError("Kubernetes policy proof differs from its bounded physical original")

    raw = store.Read(reference)

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=UniqueFields,
                          parse_constant=RejectConstant)
        CanonicalModelJson(data)

    except (ValueError, RecursionError, OverflowError):
        data = None

    if not isinstance(data, dict):
        raise ValueError("Kubernetes policy proof requires a strict bounded UTF-8 JSON object")

    return record, data


def Fields(value: object, fields: set[str] | None = None) -> dict[str, object]:
    """Require one object with the selected complete fields when specified.

    Args:
        value: A bounded original document field.
        fields: The complete field names for a private proof schema, or None for a native object.

    Returns:
        The selected object.
    """

    if not isinstance(value, dict) or (fields is not None and value.keys() != fields):
        raise ValueError("Kubernetes policy proof has an invalid shape")

    return cast(dict[str, object], value)


def Literal(value: object, grammar: re.Pattern[str]) -> str:
    """Validate a fixed token without reflecting its rejected value.

    Args:
        value: The selected value from an original record.
        grammar: The bounded token grammar.

    Returns:
        The original exact string.
    """

    if not isinstance(value, str) or not grammar.fullmatch(value):
        raise ValueError("Kubernetes policy proof contains an invalid literal")

    return value


def Clock(value: object) -> datetime:
    """Return one bounded UTC timestamp from a native source.

    Args:
        value: An offset-aware timestamp recorded by the producer.

    Returns:
        The normalized UTC instant.
    """

    if not isinstance(value, str) or not 20 <= len(value) <= 40:
        raise ValueError("Kubernetes policy proof requires an observed UTC timestamp")

    try:
        return datetime.fromisoformat(NormalizeEvidenceTime(value))

    except (ValueError, OverflowError):
        pass

    raise ValueError("Kubernetes policy proof requires an observed UTC timestamp")


def Resource(value: object) -> dict[str, str]:
    """Validate one namespaced resource pin without retaining any resource content.

    Args:
        value: Original name, UID and resourceVersion evidence.

    Returns:
        An exact immutable-resource selection as normalized names and strings.
    """

    item = Fields(value, {"name", "uid", "resource_version"})

    return {"name": Name(item["name"], namespace=True),
            "uid": Literal(item["uid"], _UID),
            "resource_version": Literal(item["resource_version"], _VERSION)}


def Topology(batch: InventoryBatch, namespace: str, selected: dict[str, object],
             savedRelations: Mapping[str, Relation], savedFacts: set[str],
             memberships: set[str],
             ) -> tuple[dict[str, dict[str, str]], list[dict[str, str]]]:
    """Verify selected topology against both its exact export and saved original observations.

    Args:
        batch: Candidates rebuilt from the exact selected List original.
        namespace: The selected owned namespace.
        selected: Caller-observed, UID and resourceVersion-bound components.
        savedRelations: The canonical relations in the saved model.
        savedFacts: The reference identities of the current original observations.
        memberships: The workspace's acknowledged canonical objects.

    Returns:
        Selected resource pins and their existing canonical relationships.
    """

    records = {(item["kind"], Fields(item["metadata"])["name"],
                Fields(item["metadata"]).get("namespace")): item for item in batch.records}
    pins = {"resource": Resource(selected["resource"])}
    references: dict[str, str] = {}

    for key, kind in _COMPONENTS.items():
        if key == "role_binding" and selected[key] is None:
            continue

        pin = Resource(selected[key])
        coordinate = (kind, pin["name"], namespace)
        original = records.get(coordinate)

        if original is None:
            raise ValueError("Kubernetes policy component is absent from the selected export")

        metadata = Fields(original["metadata"])

        if (metadata.get("uid"), metadata.get("resourceVersion")) != (
            pin["uid"], pin["resource_version"],
        ):
            raise ValueError("Kubernetes policy component differs from the original UID/version")

        entity = batch.resources[coordinate]
        reference = entity.Reference()

        if reference not in memberships:
            raise ValueError("Kubernetes policy component is absent from the saved workspace")

        pin["model_reference"] = reference
        pins[key] = pin
        references[key] = reference

    desired = [
        ("ingress", "service", "configured-ingress-service-backend"),
        ("service", "pod", "configured-pod-selector-match"),
        ("network_policy", "pod", "configured-pod-selector-match"),
        ("pod", "service_account", "configured-service-account-use"),
    ]

    if "role_binding" in references:
        desired.extend((("role_binding", "service_account", "nominal-service-account-subject"),
                        ("role_binding", "role", "nominal-role-reference")))

    byPair = {(item.source_reference, item.target_reference): item
              for item in batch.relations.values() if item.kind is RelationKind.RELATED_TO}
    facts = {(item.subject_reference, item.attributes.get("association")): item.Reference()
             for item in batch.observations if item.kind == "kubernetes-list-association"}
    links = []

    for source, target, typeName in desired:
        relation = byPair.get((references[source], references[target]))

        if relation is None:
            raise ValueError("Kubernetes policy proof is missing an original configured relation")

        relationId = relation.Reference()
        stored = savedRelations.get(relationId)
        fact = facts.get((relationId, typeName))

        if (
            stored is None or batch.provenance not in stored.provenance or fact is None
            or fact not in savedFacts
        ):
            raise ValueError("Kubernetes policy proof is missing saved original relation evidence")

        links.append({"source": source, "target": target, "meaning": typeName,
                      "relation_reference": relationId, "observation_reference": fact})

    role = records[("Role", pins["role"]["name"], namespace)]
    rule = {"verbs": ["get"], "resources": ["configmaps"], "apiGroups": [""],
            "resourceNames": [pins["resource"]["name"]]}

    if rule not in cast(list[object], role.get("rules", ())):
        raise ValueError("Kubernetes policy view requires a literal named ConfigMap read rule")

    return pins, links


def Router(proof: dict[str, object], batch: InventoryBatch, namespace: str,
           pins: dict[str, dict[str, str]], request: str, started: datetime,
           finished: datetime) -> None:
    """Confirm observed GET delivery through the exact configured Traefik Service endpoint.

    Args:
        proof: One original Traefik JSON access event.
        batch: The related original configuration.
        namespace: The selected namespace shared by the Ingress and Service.
        pins: The selected original resource identities.
        request: The bounded exact request identifier shared with the receiver.
        started: Inclusive observed client start time.
        finished: Inclusive observed client finish time.
    """

    ingress = pins["ingress"]["name"]
    service = pins["service"]["name"]
    address = batch.resources[("Service", service, namespace)].attributes["configured_cluster_ip"]
    rules = [item for item in batch.records if item["kind"] == "Ingress" and (
        Fields(item["metadata"]).get("uid") == pins["ingress"]["uid"]
    )]
    spec = Fields(rules[0].get("spec"))

    if spec.get("ingressClassName") != "traefik" or address is None:
        raise ValueError("Kubernetes policy view requires a Traefik ClusterIP route")

    endpoints = set()

    for item in cast(list[object], spec.get("rules", [])):
        rule = Fields(item)

        if rule.get("host") != proof.get("RequestHost"):
            continue

        for entry in cast(list[object], Fields(rule["http"]).get("paths", [])):
            path = Fields(entry)

            if path.get("path") != "/" or path.get("pathType") != "Prefix":
                continue

            backend = Fields(Fields(path.get("backend")).get("service"))

            if backend.get("name") == service:
                port = Fields(backend.get("port")).get("number")

                if type(port) is int:
                    endpoints.add(port)

    destination = proof.get("ServiceURL")

    if type(destination) is not str or len(destination) > 160:
        raise ValueError("Kubernetes ingress proof has no bounded original Service endpoint")

    try:
        url = urlsplit(destination)
        expected = f"{namespace}-{service}-{url.port}@kubernetes"
        prefix = f"{namespace}-{ingress}-"

        if (
            url.scheme == "http" and url.hostname == address and url.port in endpoints
            and url.username is None and not url.query and not url.fragment
            and url.path in ("", "/")
            and proof.get("ServiceName") == expected and proof.get("RequestMethod") == "GET"
            and proof.get("RequestPath") == "/status/" + request
            and proof.get("DownstreamStatus") == proof.get("OriginStatus") == 200
            and started <= Clock(proof.get("StartUTC")) <= finished
            and isinstance(proof.get("RouterName"), str)
            and cast(str, proof["RouterName"]).startswith(prefix)
            and cast(str, proof["RouterName"]).endswith("@kubernetes")
        ):
            return

    except ValueError:
        pass

    raise ValueError("Kubernetes ingress proof does not match the selected original Service route")


def Authorization(proof: dict[str, object], namespace: str, pins: dict[str, dict[str, str]],
                  receiver: dict[str, object], started: datetime, finished: datetime
                  ) -> dict[str, object]:
    """Check one literal read against the API server's completed bound-workload audit event.

    Args:
        proof: Original metadata-only Kubernetes API server audit event.
        namespace: The selected namespace and exact tenant boundary.
        pins: Selected Pod, ServiceAccount, Role and resource pins.
        receiver: Original receiver-side request observation, including the returned audit ID.
        started: Inclusive observed client start time.
        finished: Inclusive observed client finish time.

    Returns:
        One exact observed API decision without projecting unselected audit fields.
    """

    account = pins["service_account"]["name"]
    user = Fields(proof.get("user"))
    extra = Fields(user.get("extra"))
    target = Fields(proof.get("objectRef"))
    resource = pins["resource"]
    status = receiver.get("api_status")
    expected = "allow" if status == 200 else "forbid"
    annotations = Fields(proof.get("annotations"))
    observed = Clock(receiver["observed_at"])
    route = f"/api/v1/namespaces/{namespace}/configmaps/{resource['name']}"
    received = Clock(proof.get("requestReceivedTimestamp"))
    completed = Clock(proof.get("stageTimestamp"))

    if (
        status not in (200, 403) or type(status) is not int
        or proof.get("apiVersion") != "audit.k8s.io/v1" or proof.get("kind") != "Event"
        or proof.get("stage") != "ResponseComplete" or proof.get("level") != "Metadata"
        or proof.get("auditID") != Literal(receiver["audit_id"], _UID)
        or proof.get("verb") != "get"
        or any(key in proof for key in ("impersonatedUser", "requestObject", "responseObject"))
        or proof.get("requestURI") != route
        or target.get("resource") != "configmaps" or target.get("namespace") != namespace
        or target.get("name") != resource["name"] or target.get("apiGroup") not in (None, "")
        or target.get("subresource") not in (None, "") or target.get("apiVersion") != "v1"
        or user.get("username") != f"system:serviceaccount:{namespace}:{account}"
        or extra.get("authentication.kubernetes.io/pod-name") != [pins["pod"]["name"]]
        or extra.get("authentication.kubernetes.io/pod-uid") != [pins["pod"]["uid"]]
        or user.get("uid") != pins["service_account"]["uid"]
        or Fields(proof.get("responseStatus")).get("code") != status
        or annotations.get("authorization.k8s.io/decision") != expected
        or not started <= received <= min(completed, observed)
        or max(completed, observed) > finished
    ):
        raise ValueError("Kubernetes API audit differs from the observed bound resource read")

    if status == 200:
        binding = pins.get("role_binding")
        role = pins["role"]["name"]
        reason = annotations.get("authorization.k8s.io/reason")

        if binding is None or reason != (
            f'RBAC: allowed by RoleBinding "{binding["name"]}/{namespace}" of Role "{role}" '
            f'to ServiceAccount "{account}/{namespace}"'
        ) or receiver["resource"] != {
            "uid": resource["uid"], "resourceVersion": resource["resource_version"],
        }:
            raise ValueError("Kubernetes allowed read differs from its binding or resource version")

    elif receiver["resource"] is not None:
        raise ValueError("Kubernetes forbidden read cannot carry returned resource metadata")

    return {"state": ReachabilityState.CONFIRMED if status == 200 else ReachabilityState.BLOCKED,
            "verb": "get", "resource": "configmaps", "namespace": namespace,
            **resource, "subject": user["username"], "status": status, "audit_id": proof["auditID"]}


def ViewRetainedKubernetesPolicy(
    workspaceRoot: Path, listReference: str, deliveryReference: str, ingressReference: str,
    auditReference: str, *, imageSelection: tuple[str, str, str] | None = None,
) -> dict[str, object]:
    """Review one historical, explicitly selected service delivery and API authorization.

    Args:
        workspaceRoot: The existing workspace that acknowledged all chosen original evidence.
        listReference: Exact acknowledged Kubernetes List manifest.
        deliveryReference: Original client/receiver observation manifest.
        ingressReference: Original controller access event manifest.
        auditReference: Original metadata-only Kubernetes API audit event manifest.
        imageSelection: Optional native completion, exact repository digest and OCI manifest IDs.

    Returns:
        Existing graph relationships, distinct verified operations and their original references.
        The network control is reported as configured. The authorization is for the named Pod's
        own request and does not establish access by the Ingress client.
    """

    workspaces = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaces.Open()
    models = LocalModelStore(workspaces.root)
    model = models.Open()

    if workspace.workspace_id != model.workspace_id:
        raise ValueError("Kubernetes policy view owners belong to different workspaces")

    store = RuntimeEvidenceStore(workspaces.root / "evidence", profile="kubernetes-list")
    record, fact, raw = ReadAcknowledgedRuntimeSource(store, workspace, model, listReference)
    batch = BuildInventoryCandidates(model, fact.provenance, fact.subject_reference, raw,
                                     KubernetesInventoryLimits())
    scope = record.provenance.scope_reference
    originals = LocalEvidenceStore(store.root)
    receipt, delivery = Original(originals, workspace, deliveryReference,
                                 "kubernetes-policy-delivery", scope)
    router, routing = Original(originals, workspace, ingressReference,
                               "kubernetes-ingress-access", scope)
    audit, decision = Original(originals, workspace, auditReference,
                               "kubernetes-authorization-audit", scope)
    Fields(delivery, {"schema_version", "cluster_uid", "inventory_sha256", "namespace",
                      "client_started", "client_finished", "components", "client_status",
                      "receiver"})
    cluster = batch.resources.get(("Namespace", "kube-system", None))
    started = Clock(delivery["client_started"])
    finished = Clock(delivery["client_finished"])

    if (
        type(delivery["schema_version"]) is not int or delivery["schema_version"] != 1
        or delivery["inventory_sha256"] != record.reference.sha256 or cluster is None
        or delivery["cluster_uid"] != cluster.attributes["resource_uid"]
        or not 0 <= (finished - started).total_seconds() <= 60
        or delivery["client_status"] != 200
        or any(not (
            Clock(item.provenance.started_at) <= started <= finished
            <= Clock(item.provenance.finished_at)
        ) for item in (receipt, router, audit))
    ):
        raise ValueError("Kubernetes policy evidence differs from the selected cluster or interval")

    namespace = Name(delivery["namespace"], namespace=True)
    selected = Fields(delivery["components"], {*_COMPONENTS, "resource"})
    pins, links = Topology(batch, namespace, selected,
                           {item.Reference(): item for item in model.relations},
                           {item.Reference() for item in model.observations},
                           set(workspace.object_references))
    receiver = Fields(delivery["receiver"], {"request_id", "pod_uid", "observed_at",
                                            "audit_id", "api_status", "resource"})
    request = Literal(receiver["request_id"], _REQUEST)

    if receiver["pod_uid"] != pins["pod"]["uid"]:
        raise ValueError("Kubernetes policy receiver differs from the selected Pod")

    Router(routing, batch, namespace, pins, request, started, finished)
    result = Authorization(decision, namespace, pins, receiver, started, finished)
    binding = pins.get("role_binding")
    result.update(pod_reference=pins["pod"]["model_reference"],
                  service_account_reference=pins["service_account"]["model_reference"],
                  role_reference=pins["role"]["model_reference"],
                  binding_reference=binding["model_reference"] if binding is not None else None,
                  original_manifest=auditReference, receiver_manifest=deliveryReference)
    image = None

    if imageSelection is not None:
        if type(imageSelection) is not tuple or len(imageSelection) != 3 or any(
            type(item) is not str or not item for item in imageSelection
        ):
            raise ValueError("Kubernetes policy image proof requires three explicit selections")

        imageView = ViewRetainedKubernetesImageUse(
            workspaces.root, listReference, imageSelection[0], imageSelection[1], imageSelection[2],
        )
        containers = [item for item in cast(list[dict[str, object]], imageView["containers"])
                      if item["resource_uid"] == pins["pod"]["uid"]
                      and item.get("reported_runtime_use") is not None]

        if not containers:
            raise ValueError("Kubernetes policy selected image is unobserved on the named Pod")

        imageReference = imageView["scan_image_config_reference"]
        subjects = {imageReference, *(item["container_reference"] for item in containers)}
        findings = [item.Reference() for item in model.Objects(ObjectKind.FINDING)
                    if item.attributes.get("subject_reference") in subjects]

        image = {"config_reference": imageReference,
                 "manifest_reference": imageView["manifest_record_reference"],
                 "scan_reference": imageView["scan_completion_record_reference"],
                 "containers": containers, "finding_references": findings}

    if workspaces.Open() != workspace or models.Open() != model or any(
        originals.ReadManifest(item.evidence_id) != item
        for item in (record, receipt, router, audit)
    ):
        raise ValueError("Kubernetes policy view saved basis changed during verification")

    return {"schema_version": 1, "cluster_reference": fact.subject_reference,
            "workspace_revision": workspace.revision, "model_revision": model.revision,
            "snapshot_sha256": ReportSnapshot(model).SnapshotDigest(),
            "interval": {"from": started.isoformat(), "to": finished.isoformat()},
            "originals": {"inventory": listReference, "delivery": deliveryReference,
                          "ingress": ingressReference, "audit": auditReference},
            "components": pins, "graph": links, "network_policy_enforcement": (
                ReachabilityState.UNKNOWN
            ), "ingress_delivery": {"state": ReachabilityState.CONFIRMED,
                                   "request_id": request, "status": 200,
                                   "relation_references": [
                                       link["relation_reference"] for link in links[:2]],
                                   "original_manifest": ingressReference,
                                   "receiver_manifest": deliveryReference},
            "workload_authorization": result, "selected_image": image}


def RunRetainedKubernetesPolicy(parser: argparse.ArgumentParser, arguments: Sequence[str],
                                output: TextIO, *, jsonOutput: bool) -> int:
    """Render the explicitly selected historical policy view or a fixed terminal outcome.

    Args:
        parser: The owning runtime parser with value-free configuration errors.
        arguments: Literal workspace and original evidence selections.
        output: Caller-owned terminal stream.
        jsonOutput: Whether to emit the schema-one envelope.

    Returns:
        Zero on success, two on configuration rejection, four on proof rejection or 130
        on interruption.
    """

    command = "runtime.review-kubernetes-policy"
    phase = "configuration"
    failure = None
    result = None
    status = 0

    try:
        options = parser.parse_args(arguments)
        selected = options.evidence, options.delivery, options.ingress_log, options.audit
        image = options.scan_completion, options.repository_digest, options.image_manifest

        if any(image) and not all(image):
            raise RuntimeFailure("configuration", 2)

        manifests = (*selected, image[0], image[2]) if all(image) else selected

        for manifest in manifests:
            if not manifest.startswith("sha256:"):
                raise RuntimeFailure("configuration", 2)

            RequireEvidenceDigest(manifest[7:])

        root = RuntimePath(options.workspace)
        phase = "integrity"
        result = ViewRetainedKubernetesPolicy(root, *selected,
                                               imageSelection=image if all(image) else None)

    except RuntimeFailure as error:
        failure, status = error.category, error.status

    except (EvidenceError, OSError, ValueError):
        failure, status = phase, 2 if phase == "configuration" else 4

    except KeyboardInterrupt:
        failure, status = "interrupted", 130

    if jsonOutput:
        outcome = {"schema_version": 1, "command": command, "status": "succeeded" if not status
                   else "failed", "review": result, "failure": failure}
        output.write(CanonicalModelJson(outcome).decode("utf-8") + "\n")

    elif result is None:
        output.write(f"{command}: failed\nfailure: {failure}\n")

    else:
        authorization = Fields(result["workload_authorization"])
        output.write(f"{command}: succeeded\nIngress delivery: CONFIRMED\n"
                     f"Workload authorization: {authorization['state']}\n")

    return status
