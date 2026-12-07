# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read a named resource or one namespace page from an authorized local Kubernetes API."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import ssl
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from fuzzy1337.adapters import AdapterInvocation, AdapterRequest, ImpactLevel
from fuzzy1337.evidence import CheckStorageEntry
from fuzzy1337.executors.contracts import CapabilityDescriptor
from fuzzy1337.kubernetes_inventory import (
    AutoscalerFacts,
    Decode,
    DisruptionBudgetFacts,
    EndpointSliceFacts,
    Fields,
    FiniteFloat,
    ImageDeclaration,
    Items,
    KubernetesInventoryLimits,
    Name,
    OptionalBool,
    OptionalFields,
    PodSpec,
    RejectConstant,
    ResourceRoute,
    ResourceVersion,
    Rules,
    ServicePorts,
    UniqueFields,
)
from fuzzy1337.kubernetes_runtime_view import ViewRetainedKubernetesRollout
from fuzzy1337.model import LocalModelStore, ModelState
from fuzzy1337.nucleiscan import ReadConfiguration, ReadNucleiPolicy
from fuzzy1337.policy import PolicyContext, PolicyEngine, UtcNow
from fuzzy1337.runtime_commands import (
    ReadAcknowledgedRuntimeSource,
    RequireRuntimeAnchor,
    RuntimeEvidenceStore,
    RuntimePath,
)
from fuzzy1337.scope import LocalScopeStore, Target, TargetKind
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceState

_LIMITS = KubernetesInventoryLimits()
_METADATA = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
_WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
_OPAQUE_VERSION = re.compile(r"[!-~]{1,253}")
_UID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def Select(config: dict[str, object], section: str, singular: str, name: object
           ) -> dict[str, object]:
    """Resolve exactly one named entry in the caller's kubeconfig.

    Args:
        config: Strictly decoded operator-selected kubeconfig.
        section: Kubeconfig section containing the named entries.
        singular: Payload member of the selected kubeconfig entry.
        name: Exact entry name in the selected section.

    Returns:
        Unique selected kubeconfig payload.
    """

    entries = Items(config.get(section), 128)
    matches = [Fields(entry) for entry in entries if Fields(entry).get("name") == name]

    if not isinstance(name, str) or not name or len(matches) != 1:
        raise ValueError("ambiguous Kubernetes context selection")

    return Fields(matches[0].get(singular))


def Certificate(directory: Path, value: object) -> Path:
    """Accept only a singly linked, bounded regular file beside the explicit kubeconfig.

    Args:
        directory: Physical directory containing the selected kubeconfig.
        value: Configured certificate or key filename.

    Returns:
        Checked physical PEM path.
    """

    if not isinstance(value, str) or not value:
        raise ValueError("missing Kubernetes TLS file")

    selected = directory / value

    if selected.parent != directory:
        raise ValueError("Kubernetes TLS files must be siblings of the selected config")

    info = CheckStorageEntry(RuntimePath(selected), False)

    if info.st_nlink != 1 or not 1 <= info.st_size <= 65536:
        raise ValueError("invalid Kubernetes TLS file")

    return selected


def Connection(config: Path, context: str, cluster: object
               ) -> tuple[str, int, Callable[[], ssl.SSLContext]]:
    """Bind the selected model cluster to a literal local address and verified file-backed mTLS.

    Args:
        config: Explicit JSON kubeconfig path using sibling PEM files.
        context: Operator-selected kubeconfig context.
        cluster: Declared identity of the selected cluster.

    Returns:
        Verified local address, port and a deferred loader for the client credentials.
    """

    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,252}", context):
        raise ValueError("invalid Kubernetes context")

    config = RuntimePath(config)
    data = Fields(ReadConfiguration(config))

    if data.get("apiVersion") != "v1" or data.get("kind") != "Config":
        raise ValueError("unsupported kubeconfig")

    selected = Select(data, "contexts", "context", context)
    server = Select(data, "clusters", "cluster", selected.get("cluster"))
    user = Select(data, "users", "user", selected.get("user"))
    url = server.get("server")

    if (selected.get("cluster") != cluster or set(server) != {"server", "certificate-authority"}
        or set(user) != {"client-certificate", "client-key"} or not isinstance(url, str)):
        raise ValueError("unapproved Kubernetes identity or transport")

    origin = urlsplit(url)
    host = ipaddress.ip_address(origin.hostname or "")

    if (not host.is_loopback or origin.scheme != "https" or origin.query or origin.fragment
        or origin.path not in ("", "/") or origin.username is not None
        or origin.password is not None or origin.port == 0 or "%" in str(host)):
        raise ValueError("Kubernetes endpoint must be a literal loopback HTTPS origin")

    def Credentials() -> ssl.SSLContext:
        """Load the explicit PEM material only after the operation is authorized."""

        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        authority = Certificate(config.parent, server["certificate-authority"])
        tls.load_verify_locations(cafile=authority)
        tls.load_cert_chain(Certificate(config.parent, user["client-certificate"]),
                            Certificate(config.parent, user["client-key"]), password="")

        return tls

    return str(host), origin.port or 443, Credentials



async def ReadBody(reader: asyncio.StreamReader, maximum: int) -> bytes:
    """Read one bounded, unencoded HTTP/1.1 JSON body with unambiguous length or chunk framing.

    Args:
        reader: Authenticated HTTP response stream for this request.
        maximum: Inclusive maximum size of the decoded JSON body in bytes.

    Returns:
        Complete original JSON bytes without HTTP framing.
    """

    head = await reader.readuntil(b"\r\n\r\n")
    status, *lines = head[:-4].split(b"\r\n")

    if status.split(b" ", 2)[:2] != [b"HTTP/1.1", b"200"]:
        raise ValueError("Kubernetes API refused the selected resource")

    headers: dict[bytes, list[bytes]] = {}

    for line in lines:
        key, separator, value = line.partition(b":")

        if not separator or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9a-zA-Z-]+", key):
            raise ValueError("invalid Kubernetes response header")

        headers.setdefault(key.lower(), []).append(value.strip())

    if headers.get(b"content-type") != [b"application/json"] or b"content-encoding" in headers:
        raise ValueError("unsupported Kubernetes response media type")

    lengths = headers.get(b"content-length", [])

    if b"transfer-encoding" not in headers:
        if (len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,5}", lengths[0])
            or not 1 <= int(lengths[0]) <= maximum):
            raise ValueError("invalid Kubernetes response length")

        return await reader.readexactly(int(lengths[0]))

    if headers[b"transfer-encoding"] != [b"chunked"] or lengths:
        raise ValueError("unsupported Kubernetes response framing")

    raw = bytearray()

    for _ in range(129):
        line = await reader.readuntil(b"\r\n")

        if not re.fullmatch(rb"[0-9A-Fa-f]{1,5}\r\n", line):
            raise ValueError("invalid Kubernetes chunk framing")

        size = int(line[:-2], 16)

        if len(raw) + size > maximum:
            raise ValueError("Kubernetes response exceeds its byte budget")

        if size:
            raw.extend(await reader.readexactly(size))

        if await reader.readexactly(2) != b"\r\n":
            raise ValueError("invalid Kubernetes chunk terminator")

        if not size:
            if not raw:
                raise ValueError("empty Kubernetes response")

            return bytes(raw)

    raise ValueError("Kubernetes response exceeds its chunk budget")


async def ReadJson(host: str, port: int, tls: ssl.SSLContext, route: str, accept: str,
                   validate: Callable[[], None], maximum: int) -> bytes:
    """Send exactly one authorized GET within the common five-second wall-clock budget.

    Args:
        host: Verified loopback IP literal from the selected kubeconfig.
        port: Port of the selected local Kubernetes API server.
        tls: TLS context with server verification and the admitted client certificate.
        route: Complete path of the selected resource, subresource or bounded page.
        accept: Exact media representation requested from the selected API.
        validate: Recheck the original authority and current saved owner basis.
        maximum: Inclusive maximum size of the decoded JSON body in bytes.

    Returns:
        Complete bounded JSON response bytes.
    """

    async with asyncio.timeout(5):
        validate()
        reader, writer = await asyncio.open_connection(host, port, ssl=tls, server_hostname=host,
                                                       limit=8192)

        try:
            validate()
            authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            writer.write((f"GET {route} HTTP/1.1\r\nHost: {authority}\r\nAccept: {accept}\r\n"
                          "Accept-Encoding: identity\r\nConnection: close\r\n\r\n").encode("ascii"))

            await writer.drain()

            return await ReadBody(reader, maximum)

        finally:
            writer.transport.abort()


def Configuration(record: dict[str, object], kind: str) -> dict[str, object]:
    """Project configuration without raw annotations, environment, commands or subject names.

    Args:
        record: Explicit Kubernetes resource from the validated response.
        kind: Declared supported Kubernetes resource kind.

    Returns:
        Selected configured fields and explicitly unknown values.
    """

    spec = OptionalFields(record.get("spec"))

    if kind in _WORKLOADS:
        pod = PodSpec(record)
        state: dict[str, object] = {}

        if kind == "Pod":
            phase = OptionalFields(record.get("status")).get("phase")

            if phase not in (None, "Pending", "Running", "Succeeded", "Failed", "Unknown"):
                raise ValueError("unsupported Kubernetes Pod phase")

            state["reported_pod_phase"] = phase

        if pod is None:
            return {**state, "containers": None, "pod_spec_known": False}

        if not Items(pod.get("containers"), _LIMITS.max_containers):
            raise ValueError("the supplied Pod specification needs regular containers")

        containers = []
        names: set[str] = set()

        for section in ("containers", "initContainers", "ephemeralContainers"):
            for value in Items(pod.get(section, []), _LIMITS.max_containers):
                container = Fields(value)
                name = Name(container.get("name"), namespace=True)

                if name in names or len(names) >= _LIMITS.max_containers:
                    raise ValueError("invalid Kubernetes container count or duplicate name")

                names.add(name)
                security = OptionalFields(container.get("securityContext"))
                image = container.get("image")
                containers.append({
                    "name": name, "category": section,
                    "configured_image": ImageDeclaration(image) if image is not None else None,
                    **{flag: OptionalBool(security.get(flag)) for flag in (
                        "privileged", "allowPrivilegeEscalation", "readOnlyRootFilesystem",
                        "runAsNonRoot",
                    )},
                })

        account = pod.get("serviceAccountName")

        return {**state, "containers": containers, "pod_spec_known": True,
                "service_account": Name(account) if account is not None else None,
                **{flag: OptionalBool(pod.get(flag)) for flag in (
                    "hostNetwork", "hostPID", "hostIPC", "automountServiceAccountToken",
                )}}

    if kind in {"Role", "ClusterRole"}:
        rules = record.get("rules")

        return {"rules": None if rules is None else [
            {key: rule[key] for key in ("api_groups", "resources", "verbs")}
            | {"resource_name_count": len(Items(rule["resource_names"] or [], _LIMITS.max_entries)),
               "non_resource_url_count": len(Items(rule["non_resource_urls"] or [],
                                                   _LIMITS.max_entries))}
            for rule in Rules(record, _LIMITS)
        ]}

    if kind in {"RoleBinding", "ClusterRoleBinding"}:
        role = Fields(record.get("roleRef"))
        allowed = ("ClusterRole",) if kind == "ClusterRoleBinding" else ("ClusterRole", "Role")

        if role.get("apiGroup") != "rbac.authorization.k8s.io" or role.get("kind") not in allowed:
            raise ValueError("unsupported Kubernetes binding")

        subjects = record.get("subjects")
        counts = None

        if subjects is not None:
            counts = {"User": 0, "Group": 0, "ServiceAccount": 0}

            for item in Items(subjects, _LIMITS.max_entries):
                subject = Fields(item).get("kind")

                if not isinstance(subject, str) or subject not in counts:
                    raise ValueError("unsupported Kubernetes binding subject")

                counts[subject] += 1

        return {"role_kind": role["kind"], "role_name": Name(role.get("name")),
                "subject_counts": counts}

    if kind == "Service":
        mode = spec.get("type")

        if mode not in (None, "ClusterIP", "NodePort", "LoadBalancer", "ExternalName"):
            raise ValueError("unsupported Kubernetes Service type")

        return {"type": mode, "ports": ServicePorts(spec.get("ports"), _LIMITS)}

    if kind == "ServiceAccount":
        token = OptionalBool(record.get("automountServiceAccountToken"))

        return {"automountServiceAccountToken": token}

    if kind == "NetworkPolicy":
        types = spec.get("policyTypes")

        if types is not None and any(item not in ("Ingress", "Egress") for item in Items(types, 2)):
            raise ValueError("unsupported Kubernetes policy type")

        return {"policy_types": types, **{
            section + "_count": len(Items(spec[section], _LIMITS.max_entries))
            if spec.get(section) is not None else None for section in ("ingress", "egress")
        }}

    if kind == "Ingress":
        return {key + "_count": len(Items(spec[key], _LIMITS.max_entries))
                if spec.get(key) is not None else None for key in ("rules", "tls")}

    if kind == "EndpointSlice":
        return EndpointSliceFacts(record, _LIMITS)

    if kind == "PodDisruptionBudget":
        return DisruptionBudgetFacts(spec)

    if kind == "HorizontalPodAutoscaler":
        return AutoscalerFacts(record, spec)

    phase = OptionalFields(record.get("status")).get("phase")

    if phase not in (None, "Active", "Terminating"):
        raise ValueError("unsupported Kubernetes namespace phase")

    return {"phase": phase}


def ResourceRows(observed: dict[str, object], kind: str, name: str | None,
                 namespace: str | None, limit: int | None, configuration: bool
                 ) -> tuple[list[dict[str, object]], str | None, bool]:
    """Bind the negotiated response to the selected kind, namespace, object and collection limit.

    Args:
        observed: Decoded Kubernetes response for this single request.
        kind: Declared supported Kubernetes resource kind.
        name: Exact resource name, omitted for a namespaced list.
        namespace: Explicit namespace for a namespaced selection.
        limit: Inclusive single-page ceiling of one to eight resources, absent for a named
            read.
        configuration: Whether the caller requested the separate configuration permission.

    Returns:
        Projected rows, collection resource version and page completeness.
    """

    representation = kind if configuration else "PartialObjectMetadata"
    api = ResourceVersion(kind) if configuration else "meta.k8s.io/v1"
    expected = representation if name is not None else representation + "List"

    if observed.get("apiVersion") != api or observed.get("kind") != expected:
        raise ValueError("unexpected Kubernetes response representation")

    version = None
    continuation = ""

    if limit is None:
        records: list[object] = [observed]

    else:
        records = Items(observed.get("items"), limit)
        listing = Fields(observed.get("metadata"))
        marker = listing.get("continue", "")
        remaining = listing.get("remainingItemCount")
        revision = listing.get("resourceVersion")

        if (not isinstance(marker, str) or not isinstance(revision, str)
            or not _OPAQUE_VERSION.fullmatch(revision)
            or (remaining is not None and (type(remaining) is not int or remaining < 0))
            or (remaining and not marker)):
            raise ValueError("invalid Kubernetes collection metadata")

        version, continuation = revision, marker

    rows = []
    names: set[str] = set()
    uids: set[str] = set()

    for item in records:
        record = Fields(item)

        if (record.get("apiVersion", api) != api
            or record.get("kind", representation) != representation
            or (not configuration and set(record) - {"apiVersion", "kind", "metadata"})):
            raise ValueError("unexpected Kubernetes resource representation")

        meta = Fields(record.get("metadata"))
        selected = Name(meta.get("name"))
        uid = meta.get("uid")
        resourceVersion = meta.get("resourceVersion")

        if (meta.get("namespace") != namespace or type(uid) is not str or not _UID.fullmatch(uid)
            or type(resourceVersion) is not str
            or not _OPAQUE_VERSION.fullmatch(resourceVersion)
            or selected in names or uid in uids or (name is not None and selected != name)):
            raise ValueError("unexpected Kubernetes resource identity")

        names.add(selected)
        uids.add(uid)
        row: dict[str, object] = {"kind": kind, "namespace": namespace, "name": selected,
                                 "resource_uid": uid, "resource_version": resourceVersion}

        if configuration:
            row["configuration"] = Configuration({**record, "kind": kind}, kind)

        rows.append(row)

    return rows, version, not bool(continuation)


def ReadAuthorized(root: Path, model: ModelState, workspace: WorkspaceState, cluster: str,
                   route: str, mode: str, identity: dict[str, str], accept: str, maximum: int, *,
                   config: Path, context: str, scope: str, policy: Path
                   ) -> tuple[dict[str, object], dict[str, object], Callable[[], None]]:
    """Acquire one authenticated JSON response and bind it to its original authority and basis.

    Args:
        root: Existing workspace directory owning the registered cluster.
        model: Current model snapshot containing the checked cluster anchor.
        workspace: Current workspace snapshot associated with the model.
        cluster: Declared identity of the selected cluster.
        route: Complete path of the selected resource, subresource or bounded page.
        mode: Metadata, inventory, configuration or scale capability selected by the command.
        identity: Literal resource selectors bound into the authorization request.
        accept: Exact media representation requested from the selected API.
        maximum: Inclusive maximum size of the decoded JSON body in bytes.
        config: Explicit JSON kubeconfig path using sibling PEM files.
        context: Operator-selected kubeconfig context.
        scope: Current workspace scope authorizing the full URL and local IP.
        policy: Operator-selected policy containing the exact required capability.

    Returns:
        Decoded response, redacted receipt and final authority recheck.
    """

    anchor = next(item for item in model.objects if item.Reference() == cluster)
    host, port, credentials = Connection(config, context, anchor.attributes.get("cluster_id"))
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    endpoint = Target(TargetKind.URL, f"https://{authority}{route}")
    address = Target(TargetKind.IP, host)
    capability = CapabilityDescriptor("runtime.kubernetes." + mode, "runtime.kubernetes",
                                      ImpactLevel.SAFE)
    request = AdapterRequest(capability.identifier, endpoint.Reference(), ImpactLevel.SAFE,
                             {"context": context, "cluster": cluster, **identity})
    invocation = AdapterInvocation(capability.adapter_id, request, ("GET", endpoint.value), 5, "1")
    engine = PolicyEngine()

    def Current() -> PolicyContext:
        """Read the current scope and policy for the selected API coordinates."""

        snapshot = LocalScopeStore(root).Open(scope)

        if snapshot.workspace_id != workspace.workspace_id:
            raise ValueError("Kubernetes scope belongs to another workspace")

        return PolicyContext(snapshot, ReadNucleiPolicy(policy), endpoint, (endpoint, address))

    grant = engine.Authorize(invocation, capability, Current(), at=UtcNow())

    if grant.authorization.granted_privileges:
        raise ValueError("Kubernetes observations require an unprivileged grant")

    def Validate() -> None:
        """Stop when the original plan, model, workspace or authority has changed."""

        engine.Validate(grant, invocation, capability, Current(), at=UtcNow())

        if LocalModelStore(root).Open() != model or LocalWorkspaceStore(root).Open() != workspace:
            raise ValueError("the Kubernetes observation basis changed")

    Validate()
    tls = credentials()

    try:
        body = asyncio.run(ReadJson(host, port, tls, route, accept, Validate, maximum))
        finished = UtcNow().isoformat()
        observed = Fields(json.loads(body.decode("utf-8"), object_pairs_hook=UniqueFields,
                                     parse_float=FiniteFloat, parse_constant=RejectConstant))

    except (asyncio.LimitOverrunError, asyncio.IncompleteReadError, RecursionError):
        raise ValueError("invalid bounded Kubernetes API response") from None

    receipt: dict[str, object] = {
        "context": context, "target": endpoint.value, "policy": grant.plan.policy_reference,
        "scope": grant.plan.scope_reference, "workspace_id": workspace.workspace_id,
        "cluster_reference": cluster, "response_sha256": hashlib.sha256(body).hexdigest(),
        "observed_at": finished,
    }

    return observed, receipt, Validate


def OriginalMetadata(raw: bytes, kind: str, name: str | None,
                      namespace: str | None) -> dict[str, object]:
    """Select the original resource and validate its optional opaque version.

    Args:
        raw: Acknowledged, integrity-checked Kubernetes collection bytes.
        kind: Exact Kubernetes kind selected by the operator.
        name: Selected resource name.
        namespace: Selected namespace for a namespaced resource.

    Returns:
        Original metadata for the matching resource identity.
    """

    for record in Decode(raw, _LIMITS):
        metadata = Fields(record["metadata"])

        if (record["kind"], metadata["name"], metadata.get("namespace") or None) == (
            kind, name, namespace,
        ):
            version = metadata.get("resourceVersion")

            if version is not None and (
                not isinstance(version, str) or not _OPAQUE_VERSION.fullmatch(version)
            ):
                raise ValueError("invalid original Kubernetes resource version")

            return metadata

    raise ValueError("the selected resource is absent from the retained original")


def ObserveResource(root: Path, cluster: str, kind: str, name: str | None, namespace: str | None,
                    manifest: str | None, *, config: Path, context: str, policy: Path,
                    scope: str, limit: int | None = None,
                    configuration: bool = False) -> dict[str, object]:
    """Read one local resource or namespace page with continuously checked explicit authority.

    When supplied, the acknowledged original binds a named read to the same cluster and UID.
    The returned digest identifies the API response. Raw bytes and credentials are discarded.

    Args:
        root: Existing workspace directory owning the registered cluster.
        cluster: Declared identity of the selected cluster.
        kind: Declared supported Kubernetes resource kind.
        name: Exact resource name, omitted for a namespaced list.
        namespace: Explicit namespace for a namespaced selection.
        manifest: Acknowledged retained Kubernetes List manifest for the selected cluster.
        config: Explicit JSON kubeconfig path using sibling PEM files.
        context: Operator-selected kubeconfig context.
        policy: Operator-selected policy containing the exact required capability.
        scope: Current workspace scope authorizing the full URL and local IP.
        limit: Inclusive single-page ceiling of one to eight resources, absent for a named
            read.
        configuration: Whether the caller requested the separate configuration permission.

    Returns:
        Read-only observation with provenance and optional comparison to the retained
        UID/version.
    """

    route = ResourceRoute(kind, name, namespace)

    if name is None:
        if manifest is not None or type(limit) is not int or not 1 <= limit <= 8:
            raise ValueError("invalid Kubernetes collection budget or source")

        route += f"?limit={limit}"

    elif limit is not None:
        raise ValueError("a named observation cannot use a page limit")

    models = LocalModelStore(root)
    workspaces = LocalWorkspaceStore(root)
    model = models.Open()
    workspace = workspaces.Open()

    if workspace.workspace_id != model.workspace_id:
        raise ValueError("Kubernetes model belongs to another workspace")

    RequireRuntimeAnchor(model, "kubernetes-list", cluster)
    evidence = RuntimeEvidenceStore(root / "evidence", profile="kubernetes-list")
    source = None
    original = None

    if manifest is not None:
        source, fact, raw = ReadAcknowledgedRuntimeSource(evidence, workspace, model, manifest)

        if fact.subject_reference != cluster:
            raise ValueError("the selected original belongs to another cluster")

        original = OriginalMetadata(raw, kind, name, namespace)

    mode = "configuration" if configuration else ("inventory" if limit is not None else "metadata")
    accept = "application/json" if configuration else _METADATA

    if not configuration and limit is not None:
        accept = accept.replace("PartialObjectMetadata;", "PartialObjectMetadataList;")

    identity = {"resource_kind": kind, **({"name": name} if name is not None
                                          else {"limit": str(limit)})}
    observed, receipt, validate = ReadAuthorized(
        root, model, workspace, cluster, route, mode, identity, accept,
        65536 if configuration or limit is not None else 16384,
        config=config, context=context, scope=scope, policy=policy,
    )
    rows, version, complete = ResourceRows(observed, kind, name, namespace, limit, configuration)

    if original is not None and rows[0]["resource_uid"] != original["uid"]:
        raise ValueError("the selected Kubernetes resource was replaced")

    if source and evidence.ReadManifest(source.evidence_id) != source:
        raise ValueError("the selected Kubernetes evidence changed")

    validate()

    if limit is not None:
        return {**receipt, "kind": kind, "namespace": namespace, "limit": limit,
                "complete": complete, "resource_version": version, "resources": rows}

    saved = original.get("resourceVersion") if original else None

    return {**receipt, **rows[0], "source_manifest": manifest,
            "source_sha256": source.reference.sha256 if source else None,
            "matches_saved_version": rows[0]["resource_version"] == saved if saved else None}


def ObserveScale(root: Path, manifest: str, *, namespace: str, deployment: str, config: Path,
                 context: str, scope: str, policy: Path) -> dict[str, object]:
    """Compare the desired and reported replica counts for one source-bound live Deployment.

    Args:
        root: Existing workspace directory owning the registered cluster.
        manifest: Acknowledged retained Kubernetes List manifest for the selected cluster.
        namespace: Explicit namespace for a namespaced selection.
        deployment: Exact name of the Deployment in the retained original.
        config: Explicit JSON kubeconfig path using sibling PEM files.
        context: Operator-selected kubeconfig context.
        scope: Current workspace scope authorizing the full URL and local IP.
        policy: Operator-selected policy containing the exact required capability.

    Returns:
        Retained inventory with a separately attributed live replica observation.
    """

    original = ViewRetainedKubernetesRollout(root, manifest)
    model = LocalModelStore(root).Open()
    workspace = LocalWorkspaceStore(root).Open()
    cluster = original["list_cluster_reference"]
    rows = original["workloads"]
    route = ResourceRoute("Deployment", deployment, namespace) + "/scale"

    if (not isinstance(rows, list) or not isinstance(cluster, str)
        or model.workspace_id != original["workspace_id"]
        or workspace.workspace_id != model.workspace_id
        or model.revision != original["model_revision"]
        or workspace.revision != original["workspace_revision"]):
        raise ValueError("the retained inventory and current model or workspace differ")

    matches = [row for row in rows if row["resource_kind"] == "Deployment"
               and row["name"] == deployment and row["namespace"] == namespace]

    if len(matches) != 1 or not isinstance(matches[0]["resource_uid"], str):
        raise ValueError("the selected Deployment is absent from the retained workload source")

    expected = matches[0]["resource_uid"]
    evidence = RuntimeEvidenceStore(root / "evidence", profile="kubernetes-list")
    record, fact, raw = ReadAcknowledgedRuntimeSource(evidence, workspace, model, manifest)
    saved = OriginalMetadata(raw, "Deployment", deployment, namespace)

    if (fact.subject_reference != cluster or saved["uid"] != expected
        or record.reference.sha256 != original["list_source_sha256"]):
        raise ValueError("the retained scale source differs from the original workload")

    savedVersion = saved.get("resourceVersion")
    observed, receipt, validate = ReadAuthorized(
        root, model, workspace, cluster, route, "scale", {"resource_uid": expected},
        "application/json", 16384, config=config, context=context, scope=scope, policy=policy,
    )
    meta = Fields(observed.get("metadata"))

    liveVersion = meta.get("resourceVersion")

    if not isinstance(liveVersion, str) or not _OPAQUE_VERSION.fullmatch(liveVersion):
        raise ValueError("invalid Kubernetes scale version")

    if (observed.get("kind") != "Scale" or observed.get("apiVersion") != "autoscaling/v1"
        or meta.get("uid") != expected or meta.get("name") != deployment
        or meta.get("namespace") != namespace):
        raise ValueError("the scale response has a different Deployment identity")

    desired = Fields(observed.get("spec")).get("replicas")
    reported = Fields(observed.get("status")).get("replicas")

    if (type(desired) is not int or type(reported) is not int
        or not 0 <= desired <= 2147483647 or not 0 <= reported <= 2147483647):
        raise ValueError("invalid Deployment scale replica counts")

    if ViewRetainedKubernetesRollout(root, manifest) != original:
        raise ValueError("the retained workload changed during scale acquisition")

    validate()

    versionMatches = liveVersion == savedVersion if savedVersion is not None else None

    return {**original, "live_scale": {**receipt, "namespace": namespace, "name": deployment,
            "resource_uid": expected, "resource_version": liveVersion,
            "saved_resource_version": savedVersion,
            "matches_saved_version": versionMatches,
            "desired_replicas": desired, "reported_replicas": reported}}
