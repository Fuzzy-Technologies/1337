# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify explicit local Kubernetes inventory authority, framing, projection and identity."""

from __future__ import annotations

import asyncio
import hashlib
import json
from unittest.mock import AsyncMock, Mock

import pytest

from fuzzy1337 import _kubernetes_observation as inventory
from fuzzy1337.evidence import EvidenceError
from fuzzy1337.kubernetes_inventory import Decode, KubernetesInventoryLimits, ResourceRoute
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from tests.docker_helpers import FIXTURES
from tests.e2e.test_runtime_cli import ConsoleContext, Import

_ORIGIN = "https://127.0.0.1:31001"
_UID = "b27aa46c-564a-4061-934f-893cb15f66c3"
_NS = "owned-inventory"
_NAME = "owned-demo"
_DEPLOYMENTS = f"/apis/apps/v1/namespaces/{_NS}/deployments"
_METADATA = {"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadata"}
_DEPLOYMENT = {"apiVersion": "apps/v1", "kind": "Deployment"}
_META = {"name": _NAME, "namespace": _NS, "uid": _UID, "resourceVersion": "temporary-42"}
_OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"


@pytest.mark.parametrize(("kind", "namespace", "name", "expected"), [
    ("Service", "local", "api", "/api/v1/namespaces/local/services/api"),
    ("Ingress", "local", None, "/apis/networking.k8s.io/v1/namespaces/local/ingresses"),
    ("NetworkPolicy", "local", None, "/apis/networking.k8s.io/v1/namespaces/local/networkpolicies"),
    ("Namespace", None, "local", "/api/v1/namespaces/local"),
    ("ClusterRole", None, None, None), ("Pod", None, "name", None),
    ("ClusterRoleBinding", "unexpected", "name", None), ("Secret", "local", "token", None),
    ("ConfigMap", "local", "config", None), ("Pod", "../outside", "name", None),
    ("Pod", "local", "other/../name", None),
])
def test_OneResourceRoute(kind, namespace, name, expected):
    """Support only declared resource kinds and a single namespace or named cluster resource."""

    if expected is None:
        with pytest.raises(ValueError):
            ResourceRoute(kind, name, namespace)

    else:
        assert ResourceRoute(kind, name, namespace) == expected, "The Kubernetes route changed"


@pytest.mark.parametrize(("framing", "result"), [
    (b"Content-Length: 2\r\n\r\n{}", b"{}"),
    (b"Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n", b"{}"),
    (b"Content-Length: 4\r\n\r\nxxxx", None), (b"Content-Length: 0\r\n\r\n", None),
    (b"Content-Length: +2\r\n\r\n{}", None), (b" Bad: 2\r\n\r\n", None),
    (b"Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}", None),
    (b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}", None),
    (b"Transfer-Encoding: gzip\r\n\r\n", None),
    (b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n", None),
    (b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", None),
    (b"Transfer-Encoding: chunked\r\n\r\n1;extra\r\na\r\n0\r\n\r\n", None),
    (b"Transfer-Encoding: chunked\r\n\r\nFF\r\n", None),
    (b"Transfer-Encoding: chunked\r\n\r\n1\r\nx\n!0\r\n\r\n", None),
    (b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", None),
])
def test_BoundedWireFraming(framing, result):
    """Use complete bounded HTTP byte streams and reject inconsistent framing."""

    async def Run():
        """Supply bounded independent bytes, then signal end of input."""

        reader = asyncio.StreamReader()
        reader.feed_data(_OK + framing)
        reader.feed_eof()

        return await inventory.ReadBody(reader, 2)

    if result is None:
        with pytest.raises(ValueError):
            asyncio.run(Run())

    else:
        assert asyncio.run(Run()) == result, "The accepted JSON bytes changed"


@pytest.mark.parametrize("stage", ["success", "denied", "after-connect", "server-refusal"])
def test_RecheckBeforeTransmitting(stage, monkeypatch):
    """Open one socket and send one GET only while current authority permits each step."""

    writer = Mock()
    writer.drain = AsyncMock()
    validations = []

    async def Run():
        """Make the product request against an in-memory instrumented stream."""

        reader = asyncio.StreamReader()
        response = _OK + b"Content-Length: 2\r\n\r\n{}"

        if stage == "server-refusal":
            response = response.replace(b"200 OK", b"403 Forbidden")

        reader.feed_data(response)
        reader.feed_eof()
        connection = AsyncMock(return_value=(reader, writer))
        monkeypatch.setattr(asyncio, "open_connection", connection)

        def Validate():
            """Refuse the request at the selected point without writing application data."""

            validations.append(True)

            if stage == "denied" or (len(validations) == 2 and stage == "after-connect"):
                raise ValueError("revoked test grant")

        return await inventory.ReadJson("::1", 443, Mock(), "/one", "application/json",
                                        Validate, 1024)

    if stage == "success":
        assert asyncio.run(Run()) == b"{}", "The requested body changed"

    else:
        with pytest.raises(ValueError):
            asyncio.run(Run())

    assert writer.write.call_count == int(stage in {"success", "server-refusal"}), (
        "Application data was sent outside the current grant"
    )
    assert writer.transport.abort.call_count == int(stage != "denied"), "Opened stream leaked"


@pytest.fixture(name="transport")
def Transport(request, monkeypatch):
    """Prepare a synthetic kubeconfig with no real PKI or external processes."""

    directory = request.getfixturevalue("tmp_path")
    filename = directory / "context.json"
    pem = directory / "fixture.pem"
    pem.write_text("test data for the mocked TLS context")
    data = {"apiVersion": "v1", "kind": "Config", "current-context": "not-selected",
            "clusters": [{"name": "owned-cluster", "cluster": {
                "server": _ORIGIN, "certificate-authority": pem.name}}],
            "users": [{"name": "one", "user": {
                "client-certificate": pem.name, "client-key": pem.name}}],
            "contexts": [{"name": "local", "context": {"cluster": "owned-cluster", "user": "one"}}]}
    tls = Mock()
    monkeypatch.setattr(inventory.ssl, "SSLContext", Mock(return_value=tls))

    return filename, pem, data, tls


@pytest.mark.parametrize("reason", [
    "ok", "identity", "ambiguous", "invalid-context", "cluster", "plugin", "proxy", "http",
    "external", "host", "username", "query", "fragment", "port", "path", "version", "parent",
    "empty-cert", "large-cert", "duplicate-keys", "hardlink",
])
def test_SelectLocalVerifiedContext(transport, reason):
    """Explicit named loopback mTLS rejects plugins, redirects, weak identities and unsafe files."""

    filename, pem, data, tls = transport
    server = data["clusters"][0]["cluster"]
    target = "local"
    anchor = "owned-cluster"
    urls = {"http": "http://127.0.0.1", "external": "https://192.0.2.1",
            "host": "https://localhost", "username": "https://one@127.0.0.1",
            "query": "https://127.0.0.1/?q=1", "fragment": "https://127.0.0.1/#part",
            "port": "https://127.0.0.1:0", "path": "https://127.0.0.1/unapproved"}

    if reason in urls:
        server["server"] = urls[reason]

    elif reason == "identity":
        target = "different"

    elif reason == "ambiguous":
        data["contexts"] *= 2

    elif reason == "invalid-context":
        target = "../local"

    elif reason == "cluster":
        anchor = "elsewhere"

    elif reason == "plugin":
        data["users"][0]["user"]["exec"] = {}

    elif reason == "proxy":
        server["proxy-url"] = "https://127.0.0.1"

    elif reason == "version":
        data["apiVersion"] = "v2"

    elif reason == "parent":
        server["certificate-authority"] = "../outside.pem"

    elif reason == "empty-cert":
        server["certificate-authority"] = ""

    elif reason == "large-cert":
        pem.write_bytes(bytes(65537))

    elif reason == "hardlink":
        try:
            (pem.parent / "other.pem").hardlink_to(pem)

        except OSError:
            pytest.skip("Filesystem does not permit hard links")

    raw = json.dumps(data)

    if reason == "duplicate-keys":
        raw = raw.replace('"apiVersion":', '"apiVersion": "v1", "apiVersion":')

    filename.write_text(raw)

    if reason == "ok":
        host, port, credentials = inventory.Connection(filename, target, anchor)
        result = credentials()
        assert (host, port, result) == ("127.0.0.1", 31001, tls), "Unselected TLS identity"
        assert tls.minimum_version == inventory.ssl.TLSVersion.TLSv1_2, "TLS minimum changed"

    else:
        with pytest.raises((ValueError, EvidenceError)):
            inventory.Connection(filename, target, anchor)[2]()


@pytest.mark.parametrize(("kind", "fields", "expected"), [
    ("Pod", {"status": {"phase": "Running"}}, {"reported_pod_phase": "Running",
                                                "containers": None, "pod_spec_known": False}),
    ("Deployment", {}, {"containers": None, "pod_spec_known": False}),
    ("Role", {}, {"rules": None}),
    ("RoleBinding", {"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                                 "name": "read"}}, {"role_kind": "Role", "role_name": "read",
                                                   "subject_counts": None}),
    ("ClusterRole", {"rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"],
                                "resourceNames": ["private"]}]}, {"rules": [{"api_groups": [""],
       "resources": ["pods"], "verbs": ["get"], "resource_name_count": 1,
       "non_resource_url_count": 0}]}),
    ("ClusterRoleBinding", {"roleRef": {"apiGroup": "rbac.authorization.k8s.io",
        "kind": "ClusterRole", "name": "read"}, "subjects": [{"kind": "User", "name": "private"}]},
     {"role_kind": "ClusterRole", "role_name": "read",
      "subject_counts": {"User": 1, "Group": 0, "ServiceAccount": 0}}),
    ("Ingress", {"spec": {"tls": [{"secretName": "private"}]}}, {"rules_count": None,
                                                                 "tls_count": 1}),
    ("NetworkPolicy", {"spec": {"policyTypes": ["Egress"], "ingress": []}},
     {"policy_types": ["Egress"], "ingress_count": 0, "egress_count": None}),
    ("Service", {"spec": {"type": "ClusterIP"}}, {"type": "ClusterIP", "ports": None}),
    ("ServiceAccount", {"secrets": [{"name": "private"}]}, {"automountServiceAccountToken": None}),
    ("Namespace", {"status": {"phase": "Active"}}, {"phase": "Active"}),
])
def test_RedactedConfiguration(kind, fields, expected):
    """Retain supported configured fields and keep omitted declarations distinct from empty ones."""

    assert inventory.Configuration({"kind": kind, **fields}, kind) == expected, "Projection changed"


@pytest.mark.parametrize(("kind", "fields"), [
    ("Pod", {"spec": {}}), ("Pod", {"spec": {"containers": []}}),
    ("Pod", {"spec": {"containers": [{"name": "app"}], "initContainers": [{"name": "app"}]}}),
    ("Pod", {"spec": {"containers": [{"name": "app"}], "serviceAccountName": False}}),
    ("Pod", {"status": {"phase": "Ready"}}), ("Service", {"spec": {"type": "invalid"}}),
    ("ServiceAccount", {"automountServiceAccountToken": 1}),
    ("Namespace", {"status": {"phase": 0}}),
    ("NetworkPolicy", {"spec": {"policyTypes": ["sideways"]}}), ("RoleBinding", {"roleRef": {}}),
    ("RoleBinding", {"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                                 "name": "ok"}, "subjects": [{"kind": "foreign"}]}),
])
def test_MalformedConfigurationFailsClosed(kind, fields):
    """Reject malformed selected value types without inventing unknown-safe states."""

    with pytest.raises(ValueError):
        inventory.Configuration({"kind": kind, **fields}, kind)


@pytest.mark.parametrize("row", ["ok", "partial", "none", "revision", "remaining", "continuation",
                                 "too-many", "api", "type", "duplicate", "extra", "uid",
                                 "namespace", "version", "config", "name"])
def test_BindResourcePage(row):
    """Validate metadata-only lists and named configuration against the exact selection."""

    selection = None
    limit = 1
    item = {"metadata": {**_META, "annotations": {"hidden": "PRIVATE"}}}
    document = {**_METADATA, "kind": "PartialObjectMetadataList", "items": [item],
                "metadata": {"resourceVersion": "opaque"}}

    if row == "partial":
        document["metadata"]["continue"] = "private-token"

    elif row == "none":
        document["items"] = []

    elif row == "revision":
        document["metadata"]["resourceVersion"] = ""

    elif row == "remaining":
        document["metadata"]["remainingItemCount"] = -1

    elif row == "continuation":
        document["metadata"]["remainingItemCount"] = 2

    elif row == "too-many":
        document["items"] *= 2

    elif row == "api":
        document["apiVersion"] = "v1"

    elif row == "type":
        item["kind"] = "Secret"

    elif row == "duplicate":
        limit = 2
        document["items"] *= 2

    elif row == "extra":
        item["spec"] = {}

    elif row == "uid":
        item["metadata"]["uid"] = "bad"

    elif row == "namespace":
        item["metadata"]["namespace"] = "foreign"

    elif row == "version":
        item["metadata"]["resourceVersion"] = ""

    elif row in ("config", "name"):
        document = {**_DEPLOYMENT, **item, "spec": {"template": {"spec": {
            "containers": [{"name": "app", "image": "example.invalid/a:v1",
                            "env": [{"name": "X", "value": "PRIVATE"}]}]}}}}
        selection = _NAME if row == "config" else "other"
        limit = None

    def Read():
        """Project one selected profile without following any returned data."""

        return inventory.ResourceRows(document, "Deployment", selection, _NS, limit,
                                      row in ("config", "name"))

    if row in ("ok", "partial", "none", "config"):
        rows, _, complete = Read()
        assert complete is (row != "partial"), "Pagination status changed"
        assert "PRIVATE" not in json.dumps(rows), "Raw private fields entered the projection"

        if row == "config":
            assert rows[0]["configuration"]["containers"][0]["name"] == "app", "Container missing"

    else:
        with pytest.raises(ValueError):
            Read()


@pytest.fixture(scope="module", name="basis")
def Basis(request):
    """Make one real stable workspace with an acknowledged API server DeploymentList."""

    parent = request.getfixturevalue("tmp_path_factory").mktemp("kubernetes")
    context = ConsoleContext(parent, profile="kubernetes-list")
    root, _, cluster, _, source = context
    source.write_bytes((FIXTURES / "kubernetes-deployments.apiserver-v1.32.0.json").read_bytes())
    status, summary = Import(parent, context, profile="kubernetes-list")
    assert status == 0, "A genuine owned DeploymentList failed to import"
    metadata = json.loads(source.read_bytes())["items"][0]["metadata"]
    routes = [_DEPLOYMENTS + "/" + _NAME, _DEPLOYMENTS + "?limit=1",
              _DEPLOYMENTS + "/" + _NAME + "/scale"]
    targets = (Target(TargetKind.IP, "127.0.0.1"),
               *(Target(TargetKind.URL, _ORIGIN + route) for route in routes))
    LocalScopeStore(root).Create(ScopeSnapshot("owned-live", "runtime-console",
        ScopeAuthorization(AuthorizationState.GRANTED, "test-owner", "inventory"),
        targets=targets, allow=targets))
    policy = parent / "local-policy.json"
    policy.write_text(json.dumps({"policy_id": "read", "revision": 0, "maximum_impact": "SAFE",
         "permissions": [{"capability_id": "runtime.kubernetes." + mode,
                          "adapter_id": "runtime.kubernetes", "maximum_impact": "SAFE",
                          "granted_privileges": []} for mode in ("inventory", "metadata", "scale")],
         "max_authorization_seconds": 30}))

    return root, cluster.Reference(), summary["evidence_id"], metadata, policy


@pytest.mark.parametrize("mode", ["original", "new", "page", "changed", "replaced", "absent",
                                  "invalid-limit", "named-limit", "malformed", "out-of-scope"])
def test_ObserveExplicitResource(basis, mode, monkeypatch):
    """Recheck a current grant and an optionally selected original without a live socket."""

    root, cluster, receipt, meta, policy = basis
    credentials = Mock(return_value=Mock())
    monkeypatch.setattr(inventory, "Connection", lambda *_: ("127.0.0.1", 31001, credentials))
    listing = mode in ("page", "invalid-limit")
    metadata = {k: meta[k] for k in ("name", "namespace", "uid", "resourceVersion")}

    if mode == "changed":
        metadata["resourceVersion"] += "-new"

    elif mode == "replaced":
        metadata["uid"] = _UID

    doc = {**_METADATA, "metadata": metadata}

    if listing:
        doc = {**_METADATA, "kind": "PartialObjectMetadataList", "items": [doc],
               "metadata": {"resourceVersion": "page-version"}}

    raw = json.dumps(doc).encode()
    calls = []

    async def Read(host, port, tls, route, accept, validate, maximum):
        """Require current authority and record one exact planned request."""

        validate()
        calls.append((route, accept))

        return b"{bad" if mode == "malformed" else raw

    monkeypatch.setattr(inventory, "ReadJson", Read)
    name = None if listing else ("unselected" if mode in ("absent", "out-of-scope") else _NAME)
    original = receipt if mode in ("original", "changed", "replaced", "absent") else None
    limit = 1 if listing or mode == "named-limit" else None

    def Run():
        """Exercise actual workspace and scope attribution around the instrumented reader."""

        return inventory.ObserveResource(root, cluster, "Deployment", name, _NS, original,
            config=policy, context="owned", policy=policy, scope="owned-live",
            limit=9 if mode == "invalid-limit" else limit)

    if mode in ("original", "new", "page", "changed"):
        result = Run()
        assert result["response_sha256"] == hashlib.sha256(raw).hexdigest(), "Digest changed"

        if listing:
            assert result["complete"] is True and len(result["resources"]) == 1, "Wrong page"

        else:
            assert result["matches_saved_version"] is {
                "original": True, "new": None, "changed": False,
            }[mode], "Version comparison lost unknown, changed or matching identity"

    else:
        with pytest.raises((ValueError, PermissionError)):
            Run()

    admitted = mode not in ("absent", "invalid-limit", "named-limit", "out-of-scope")
    assert bool(calls) is admitted, "An invalid selection contacted the API or a valid read failed"
    assert credentials.call_count == int(admitted), "Credential material read before authorization"


@pytest.mark.parametrize(("kind", "version", "namespace"), [
    ("Pod", "v1", _NS), ("Service", "v1", _NS), ("ServiceAccount", "v1", _NS),
    ("Namespace", "v1", None), ("ClusterRole", "rbac.authorization.k8s.io/v1", None),
    ("Deployment", "apps/v1", _NS), ("CronJob", "batch/v1", _NS),
    ("Ingress", "networking.k8s.io/v1", _NS),
])
@pytest.mark.parametrize("issue", ("implicit", "explicit", "wrong-kind", "wrong-version",
                                   "partial"))
def test_TypedCollectionMemberIdentity(kind, version, namespace, issue):
    """Require type/version inheritance only inside a matching complete native collection."""

    item = {"metadata": {"name": "one", "uid": _UID}}

    if namespace:
        item["metadata"]["namespace"] = namespace

    if issue in {"explicit", "wrong-kind", "wrong-version"}:
        item.update(kind="Secret" if issue == "wrong-kind" else kind,
                    apiVersion="v99" if issue == "wrong-version" else version)

    document = {"apiVersion": version, "kind": kind + "List", "items": [item]}

    if issue == "partial":
        document["metadata"] = {"continue": "private"}

    raw = json.dumps(document).encode()

    if issue in {"implicit", "explicit"}:
        selected, = Decode(raw, KubernetesInventoryLimits())
        assert (selected["kind"], selected["apiVersion"]) == (kind, version), "Wrong item identity"

    else:
        with pytest.raises(ValueError):
            Decode(raw, KubernetesInventoryLimits())


@pytest.mark.parametrize("version", [None, "opaque-234", "", "two\nlines", 12])
def test_OriginalOpaqueVersion(version):
    """Allow older sources without versions and validate any retained value before comparison."""

    path = FIXTURES / "kubernetes-deployments.apiserver-v1.32.0.json"
    document = json.loads(path.read_bytes())
    meta = document["items"][0]["metadata"]

    if version is None:
        del meta["resourceVersion"]

    else:
        meta["resourceVersion"] = version

    def Select():
        """Resolve the retained version using the original named source."""

        return inventory.OriginalMetadata(json.dumps(document).encode(), "Deployment", _NAME, _NS)

    if version in (None, "opaque-234"):
        assert Select().get("resourceVersion") == version, "Incorrect original resource version"

    else:
        with pytest.raises(ValueError):
            Select()


@pytest.mark.parametrize("case", ["ok", "changed-version", "bad-version", "wrong-uid",
                                  "wrong-name", "wrong-kind", "wrong-namespace",
                                  "negative", "bool", "missing", "foreign", "replaced-source"])
def test_CompareOneScaleAgainstRetainedDeployment(basis, case, monkeypatch):
    """Report one separately sourced replica observation only for the retained Deployment UID."""

    root, _, manifest, meta, policy = basis
    monkeypatch.setattr(inventory, "Connection", lambda *_: ("127.0.0.1", 31001, Mock()))
    source = {"kind": "Scale", "apiVersion": "autoscaling/v1", "metadata": {
              k: meta[k] for k in ("name", "uid", "namespace", "resourceVersion")},
              "spec": {"replicas": 2},
              "status": {"replicas": 0, "selector": "PRIVATE_LABEL"}}
    coordinates = {"wrong-uid": "uid", "wrong-name": "name", "wrong-namespace": "namespace"}

    if case in coordinates:
        source["metadata"][coordinates[case]] = "elsewhere"

    elif case in ("changed-version", "bad-version"):
        source["metadata"]["resourceVersion"] = "new-opaque" if case == "changed-version" else ""

    elif case == "wrong-kind":
        source["kind"] = "Pod"

    elif case in ("negative", "bool"):
        source["status"]["replicas"] = -1 if case == "negative" else False

    calls = []

    async def Read(host, port, tls, route, accept, validate, maximum):
        """Return one independent scale observation after revalidating its exact plan."""

        validate()
        calls.append((route, accept, maximum))

        return json.dumps(source).encode()

    monkeypatch.setattr(inventory, "ReadJson", Read)

    if case == "replaced-source":
        original = inventory.ViewRetainedKubernetesRollout(root, manifest)
        monkeypatch.setattr(inventory, "ViewRetainedKubernetesRollout",
                            Mock(side_effect=[original, {**original, "workload_count": 0}]))

    def Observe():
        """Use a current capability policy and an exact saved source."""

        return inventory.ObserveScale(root, manifest, config=policy, context="owned", policy=policy,
            scope="owned-live", namespace="different" if case == "foreign" else _NS,
            deployment="missing" if case == "missing" else _NAME)

    if case in ("ok", "changed-version"):
        result = Observe()
        scale = result["live_scale"]
        assert scale["desired_replicas"] == 2 and scale["reported_replicas"] == 0, "Wrong replicas"
        assert scale["saved_resource_version"] == meta["resourceVersion"], "Wrong saved revision"
        assert scale["resource_version"] == source["metadata"]["resourceVersion"], "Wrong live RV"
        assert scale["matches_saved_version"] is (case == "ok"), "Opaque versions were miscompared"
        assert "PRIVATE_LABEL" not in json.dumps(result), "Raw label selector entered output"

    else:
        with pytest.raises(ValueError):
            Observe()

    assert calls == ([] if case in ("missing", "foreign") else [
        (_DEPLOYMENTS + "/" + _NAME + "/scale", "application/json", 16384)
    ]), "Unexpected scale scope or transport activity"
