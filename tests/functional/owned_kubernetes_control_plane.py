# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Own an isolated loopback Kubernetes API and datastore with two short-lived mTLS identities."""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

_BINARIES = {
    "kube-apiserver": "6a7a8d3ad88a85f6a52dd36a0a3f927826e65238b0ca84d02680657269964c91",
    "kubectl": "646d58f6d98ee670a71d9cdffbf6625aeea2849d567f214bc43a35f8ccb7bf70",
    "etcd": "17d19f93c2919f9f40f650521a56417508770ea1a658e62ef80919286a7ee79d",
}
READER = "inventory-acceptance-reader"
CONTEXT = "owned-here"


@dataclass(frozen=True)
class LocalApi:
    """Hold only explicit paths and the server address of this test's local API."""

    directory: Path
    root: Path
    url: str

    def Kubectl(self, *arguments: str, payload: dict | None = None) -> bytes:
        """Run the pinned administration client in the explicit test context."""

        command = [self.directory / "kubectl", "--kubeconfig", self.root / "admin.json",
                   "--context", CONTEXT, "--request-timeout=5s", *arguments]

        return subprocess.run(command, input=json.dumps(payload).encode() if payload else None,
                              capture_output=True, check=True, timeout=12).stdout

    def ReaderRequests(self) -> list:
        """Read completed audit metadata of the restricted identity, excluding fixture setup."""

        events = map(json.loads, (self.root / "audit.jsonl").read_text().splitlines())

        return [(event["verb"], event["requestURI"], event["responseStatus"]["code"])
                for event in events if event["user"]["username"] == READER]


def CreateCertificates(root: Path) -> None:
    """Create one-day certificates for this disposable fixture and its service-account signer."""

    def OpenSsl(*args):
        """Generate the local fixture's credentials without printing private material."""

        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=15)

    OpenSsl("req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
            "-subj", "/CN=inventory-test-ca", "-keyout", "ca.key", "-out", "ca.pem")

    for name, subject, usage in (
        ("server", "/CN=127.0.0.1", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth"),
        ("admin", "/CN=inventory-fixture/O=system:masters", "extendedKeyUsage=clientAuth"),
        ("reader", "/CN=" + READER, "extendedKeyUsage=clientAuth"),
    ):
        (root / "usage.ext").write_text(usage + "\n")
        OpenSsl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", subject,
                "-keyout", name + ".key", "-out", name + ".csr")
        OpenSsl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", name + ".pem", "-days", "1", "-extfile", "usage.ext")

    OpenSsl("genrsa", "-out", "sa.key", "2048")
    OpenSsl("rsa", "-in", "sa.key", "-pubout", "-out", "sa.pub")


def Stop(process: subprocess.Popen) -> None:
    """Release the child process even when setup or an assertion fails."""

    if process.poll() is not None:
        return

    process.terminate()

    try:
        process.wait(timeout=8)

    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


@contextmanager
def OwnControlPlane(root: Path, directory: Path):
    """Start the checksum-pinned API and store on local ports, destroying both on exit."""

    for name, expected in _BINARIES.items():
        with (directory / name).open("rb") as binary:
            assert hashlib.file_digest(binary, "sha256").hexdigest() == expected, name

    with ExitStack() as ports:
        listeners = [ports.enter_context(socket.socket()) for _ in range(3)]

        for listener in listeners:
            listener.bind(("127.0.0.1", 0))

        client, peer, api = [listener.getsockname()[1] for listener in listeners]

    CreateCertificates(root)
    server = LocalApi(directory, root, f"https://127.0.0.1:{api}")

    for role in ("admin", "reader"):
        credentials = {"client-certificate": str(root / (role + ".pem")),
                       "client-key": str(root / (role + ".key"))}
        config = {"apiVersion": "v1", "kind": "Config", "current-context": CONTEXT,
                  "contexts": [{"name": CONTEXT, "context": {"cluster": "owned-cluster",
                                                             "user": role}}],
                  "clusters": [{"name": "owned-cluster", "cluster": {
                      "server": server.url, "certificate-authority": str(root / "ca.pem")}}],
                  "users": [{"name": role, "user": credentials}]}
        (root / (role + ".json")).write_text(json.dumps(config))

    policy = {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "omitStages": ["RequestReceived"],
              "rules": [{"level": "Metadata", "users": [READER]}, {"level": "None"}]}
    (root / "audit-policy.json").write_text(json.dumps(policy))
    clients = f"http://127.0.0.1:{client}"
    peers = f"http://127.0.0.1:{peer}"

    with ExitStack() as processes:
        def Start(name, *arguments):
            """Start a test child using its own files and register teardown immediately."""

            log = processes.enter_context((root / (name + ".log")).open("wb"))
            process = subprocess.Popen([directory / name, *arguments], cwd=root,
                                       stdout=log, stderr=log)
            processes.callback(Stop, process)

            return process

        store = Start("etcd", "--name", "owned", "--data-dir", "etcd", "--listen-client-urls",
                      clients, "--advertise-client-urls", clients, "--listen-peer-urls", peers,
                      "--initial-advertise-peer-urls", peers, "--initial-cluster", "owned=" + peers)
        endpoint = Start("kube-apiserver", "--audit-policy-file=audit-policy.json",
                         "--audit-log-mode=blocking", "--audit-log-path=audit.jsonl",
                         "--etcd-servers", clients, "--bind-address=127.0.0.1",
                         "--advertise-address=127.0.0.1", "--secure-port", str(api),
                         "--tls-cert-file=server.pem", "--tls-private-key-file=server.key",
                         "--service-cluster-ip-range=10.82.0.0/24", "--client-ca-file=ca.pem",
                         "--service-account-issuer=https://kubernetes.default.svc",
                         "--service-account-key-file=sa.pub",
                         "--service-account-signing-key-file=sa.key",
                         "--authorization-mode=RBAC", "--anonymous-auth=false")
        deadline = time.monotonic() + 90

        while time.monotonic() < deadline and store.poll() is None and endpoint.poll() is None:
            try:
                if server.Kubectl("get", "--raw", "/readyz") == b"ok":
                    break

            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass

            time.sleep(0.4)

        else:
            raise RuntimeError(f"Local API readiness failed (etcd={store.poll()}, "
                               f"API={endpoint.poll()})")

        yield server
