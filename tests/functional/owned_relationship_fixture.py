# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Prepare named, non-networked test workloads on a disposable local K3s node."""

from __future__ import annotations

import base64
import json
import subprocess
import time
from contextlib import ExitStack, contextmanager
from uuid import UUID

_NAMESPACE = "owned-relationships"
_ACTOR = "owned-relationship-reader"
_GROUP = "rbac.authorization.k8s.io"
_NODE = "owned-node"
_IMAGE = "registry.invalid/owned/pause:v1"


def Command(argv, *, payload=None, directory=None):
    """Run a bounded fixture command without forwarding its raw output to test logs."""

    return subprocess.run(argv, input=json.dumps(payload).encode() if payload is not None else None,
                          cwd=directory, capture_output=True, check=True, timeout=30).stdout


@contextmanager
def Prepare(directory, config):
    """Own fixture resources on one selected node until the product checks finish."""

    base = ["kubectl", "--kubeconfig", str(config), "--request-timeout=8s"]

    def Kubectl(*args, payload=None):
        """Use only the explicitly selected disposable context."""

        return Command([*base, *args], payload=payload)

    def Create(kind, name, *, version="v1", scoped=True, **fields):
        """Create a fresh object, refusing to take over an existing name."""

        meta = {"name": name, **({"namespace": _NAMESPACE} if scoped else {})}

        uid = Kubectl("create", "-o", "jsonpath={.metadata.uid}", "-f", "-", payload={
            "apiVersion": version, "kind": kind, "metadata": meta, **fields}).decode()

        return str(UUID(uid))

    def DeleteOwned(kind, name, uid):
        """Remove only the cluster-scoped object returned by this invocation's create."""

        routes = {"namespace": "/api/v1/namespaces/", "csr":
                  "/apis/certificates.k8s.io/v1/certificatesigningrequests/"}
        Kubectl("delete", "--raw", routes[kind] + name, "-f", "-", payload={"apiVersion": "v1",
                "kind": "DeleteOptions", "preconditions": {"uid": uid}})
        deadline = time.monotonic() + 90

        while time.monotonic() < deadline:
            current = Kubectl("get", kind, name, "--ignore-not-found", "-o",
                              "jsonpath={.metadata.uid}").decode()

            if current != uid:
                return

            time.sleep(1)

        raise RuntimeError("The disposable fixture did not finish deletion")

    origin = Kubectl("config", "view", "--minify", "-o",
                     "jsonpath={.clusters[0].cluster.server}").decode()
    assert origin == "https://127.0.0.1:6443", "Use a disposable local K3s server on loopback"
    version = json.loads(Kubectl("get", "--raw", "/version"))["gitVersion"]
    assert version == "v1.32.13+k3s1", "Use the pinned K3s fixture version"
    node = json.loads(Kubectl("get", "node", _NODE, "-o", "json"))
    assert node["metadata"]["name"] == _NODE, "The fixture requires its explicitly named node"

    with ExitStack() as cleanup:
        previous = Create("Namespace", _NAMESPACE, scoped=False)
        DeleteOwned("namespace", _NAMESPACE, previous)
        current_uid = Create("Namespace", _NAMESPACE, scoped=False)
        cleanup.callback(DeleteOwned, "namespace", _NAMESPACE, current_uid)
        assert current_uid != previous, "The replacement must have a fresh UID"

        try:
            DeleteOwned("namespace", _NAMESPACE, previous)
        except subprocess.CalledProcessError as conflict:
            if b"(Conflict)" not in conflict.stderr:
                raise
        else:
            raise AssertionError("The API accepted a stale UID for namespace deletion")

        surviving = json.loads(Kubectl("get", "namespace", _NAMESPACE, "-o", "json"))["metadata"]
        assert surviving["uid"] == current_uid and not surviving.get("deletionTimestamp"), (
            "The stale cleanup affected a replacement namespace"
        )
        Create("ServiceAccount", "owned-account", automountServiceAccountToken=False)
        spec = {"automountServiceAccountToken": False, "serviceAccountName": "owned-account",
                "hostNetwork": True, "enableServiceLinks": False,
                "terminationGracePeriodSeconds": 1, "containers": [{
                    "name": "idle", "image": _IMAGE, "imagePullPolicy": "Never",
                    "securityContext": {"privileged": False, "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True, "runAsNonRoot": True, "runAsUser": 65532}}]}
        template = {"metadata": {"labels": {"app": "owned-template"}}, "spec": spec}
        Create("Deployment", "owned-template", version="apps/v1", spec={"replicas": 0,
            "selector": {"matchLabels": template["metadata"]["labels"]}, "template": template})

        Create("Pod", "owned-running", spec={**spec, "nodeName": _NODE})
        Create("Pod", "owned-pending", spec={**spec, "nodeSelector": {
            "kubernetes.io/hostname": "absent-fixture-node"}})

        rules = [{"apiGroups": ["apps"], "resources": ["deployments"],
                  "resourceNames": ["owned-template"], "verbs": ["get"]},
                 {"apiGroups": [""], "resources": ["pods"],
                  "resourceNames": ["owned-running", "owned-pending"], "verbs": ["get"]}]
        Create("Role", _ACTOR, version=_GROUP + "/v1", rules=rules)
        Create("RoleBinding", _ACTOR, version=_GROUP + "/v1",
               subjects=[{"kind": "User", "name": _ACTOR, "apiGroup": _GROUP}],
               roleRef={"kind": "Role", "name": _ACTOR, "apiGroup": _GROUP})
        (directory / "request.cnf").write_text("[req]\ndistinguished_name=subject\n[subject]\n",
                                               encoding="ascii")
        Command(["openssl", "req", "-config", "request.cnf", "-new", "-newkey", "rsa:2048",
                 "-nodes", "-sha256",
                 "-subj", "/CN=" + _ACTOR, "-keyout", "reader.key", "-out", "reader.csr"],
                directory=directory)
        csr = base64.b64encode((directory / "reader.csr").read_bytes()).decode("ascii")
        csr_uid = Create("CertificateSigningRequest", _ACTOR, version="certificates.k8s.io/v1",
                         scoped=False, spec={"request": csr, "expirationSeconds": 900,
                         "signerName": "kubernetes.io/kube-apiserver-client",
                         "usages": ["client auth"]})
        cleanup.callback(DeleteOwned, "csr", _ACTOR, csr_uid)
        Kubectl("certificate", "approve", _ACTOR)

        for _ in range(30):
            certificate = Kubectl("get", "csr", _ACTOR, "-o", "jsonpath={.status.certificate}")

            if certificate:
                break

            time.sleep(1)

        else:
            raise RuntimeError("The disposable cluster did not issue the named reader certificate")

        ca = Kubectl("config", "view", "--minify", "--flatten", "--raw", "-o",
                     "jsonpath={.clusters[0].cluster.certificate-authority-data}")
        (directory / "ca.crt").write_bytes(base64.b64decode(ca, validate=True))
        (directory / "reader.crt").write_bytes(base64.b64decode(certificate, validate=True))
        reader = {"apiVersion": "v1", "kind": "Config", "current-context": "owned-here",
                  "contexts": [{"name": "owned-here", "context": {"cluster": "owned-cluster",
                                                                  "user": _ACTOR}}],
                  "clusters": [{"name": "owned-cluster", "cluster": {"server": origin,
                                                                    "certificate-authority":
                                                                    "ca.crt"}}],
                  "users": [{"name": _ACTOR, "user": {"client-certificate": "reader.crt",
                                                      "client-key": "reader.key"}}]}
        (directory / "reader.json").write_text(json.dumps(reader), encoding="utf-8")
        deadline = time.monotonic() + 90

        while time.monotonic() < deadline:
            current = json.loads(Kubectl("get", "pod", "owned-running", "-n", _NAMESPACE,
                                         "-o", "json"))
            statuses = current.get("status", {}).get("containerStatuses", [])

            waiting = json.loads(Kubectl("get", "pod", "owned-pending", "-n", _NAMESPACE,
                                         "-o", "json"))
            pending = waiting.get("status", {})

            if (len(statuses) == 1 and statuses[0].get("ready")
                and not waiting["spec"].get("nodeName") and pending.get("phase") == "Pending"
                and any(condition.get("type") == "PodScheduled" and
                        condition.get("status") == "False" and
                        condition.get("reason") == "Unschedulable"
                        for condition in pending.get("conditions", []))):
                break

            time.sleep(1)

        else:
            raise RuntimeError("The fixture did not reach ready and unschedulable states")

        for phase in ("running", "pending"):
            original = Kubectl("get", "-n", _NAMESPACE, "deployment/owned-template", "pod/owned-"
                               + phase, "-o", "json")
            (directory / (phase + ".json")).write_bytes(original)

        running = json.loads((directory / "running.json").read_bytes())
        pod = next(item for item in running["items"] if item["kind"] == "Pod")
        reference = pod["status"]["containerStatuses"][0]["containerID"]
        assert reference.startswith("containerd://"), "The fixture must use local containerd"
        runtime = Command(["k3s", "crictl", "--runtime-endpoint",
                           "unix:///run/k3s/containerd/containerd.sock", "inspect",
                           reference.removeprefix("containerd://")])
        (directory / "cri.json").write_bytes(runtime)

        yield version
