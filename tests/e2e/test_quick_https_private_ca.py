# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed single-endpoint HTTPS checks with an owned server and a public test CA."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import socket
import socketserver
import ssl
import threading
from pathlib import Path

import pytest

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.proxy_regression_helpers import PreservePacket, Product, Scan, Setup

ROOT = Path(__file__).resolve().parents[2]
CERTIFICATES = ROOT / "tests" / "fixtures" / "native_http_tls"
PUBLIC_KEY_FIXTURE = ROOT / "labs/targets/proxy-regression/synthetic-public-test-key.pem"


@pytest.mark.parametrize(("scenario", "error", "contacts"), [
    ("trusted", None, (1, 1, 1)), ("truncated", "protocol", (1, 1, 1)),
    ("invalid-header", "protocol", (1, 1, 1)), ("expired", "tls", (1, 0, 0)),
    ("missing-intermediate", "tls", (1, 0, 0)), ("default-trust", "tls", (1, 0, 0)),
    ("wrong-ip", "tls", (1, 0, 0)), ("trusted-gzip", None, (1, 1, 1)),
    ("trusted-keepalive", None, (1, 1, 1)), ("denied", None, (0, 0, 0)),
])
def test_InstalledScopedCaPreservesVerifiedTransportEvidence(tmp_path, scenario, error, contacts):
    """Observe actual handshakes, HTTP requests, retained records and offline reopen."""

    host = "::1" if scenario == "wrong-ip" else "127.0.0.1"
    family = socket.AF_INET6 if scenario == "wrong-ip" else socket.AF_INET
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    leaf = "expired-peer.crt" if scenario == "expired" else "peer.crt"
    chain = (CERTIFICATES / leaf).read_bytes()

    if scenario != "missing-intermediate":
        chain += (CERTIFICATES / "intermediate.crt").read_bytes()

    chainFile = tmp_path / "chain.pem"
    chainFile.write_bytes(chain)
    context.load_cert_chain(chainFile, PUBLIC_KEY_FIXTURE)
    observed = [0, 0, 0]
    handlerErrors: list[str] = []

    class Handler(socketserver.BaseRequestHandler):
        """Serve one fixed status response per completed TLS connection."""

        def Handle(self):
            """Count transport contacts independently of the product's persisted record."""

            observed[0] += 1
            self.request.settimeout(3)

            try:
                connection = context.wrap_socket(self.request, server_side=True)

            except ssl.SSLError:
                return

            with connection:
                observed[1] += 1

                with connection.makefile("rb") as stream:
                    request = stream.readline(2048)

                    if request != b"GET /health HTTP/1.1\r\n":
                        return

                    while stream.readline(2048) not in (b"\r\n", b""):
                        pass

                observed[2] += 1
                body = b"private"
                extra = b""

                if scenario == "trusted-gzip":
                    body = gzip.compress(body, mtime=0)
                    extra = b"Content-Encoding: gzip\r\n"

                if scenario == "trusted-keepalive":
                    extra = b"Connection: keep-alive\r\n"

                field = b"Content-Length: " + str(len(body)).encode()

                if scenario == "truncated":
                    body = body[:-1]

                elif scenario == "invalid-header":
                    field = b"bad field"

                connection.sendall(b"HTTP/1.1 200 OK\r\n" + extra + field + b"\r\n\r\n" + body)

                if scenario == "trusted-keepalive":
                    assert connection.recv(1) == b"", "A completed GET must close without reuse"

        handle = Handle

    class LoopbackServer(socketserver.TCPServer):
        """Use the declared literal address family for this single owned service."""

        address_family = family

        def RecordError(self, request, address):
            """Expose a worker-thread exception to the owning test."""

            handlerErrors.append("owned TLS handler failed")

        handle_error = RecordError

    with LoopbackServer((host, 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()

        try:
            root = tmp_path / "workspace"
            authority = "[::1]" if family == socket.AF_INET6 else host
            url = f"https://{authority}:{server.server_address[1]}/health"
            Setup(root, (url,), installed=True, allowedIp=host)
            args = Scan(root, (url,), approved=scenario != "denied", request_timeout=3)

            if scenario != "default-trust":
                publicCa = ssl.PEM_cert_to_DER_cert((CERTIFICATES / "root.crt").read_text())
                args.extend(["--tls-ca-der", base64.b64encode(publicCa).decode("ascii")])

            status, _ = Product(args, installed=True)
            workspace = LocalWorkspaceStore(root).Open()
            store = LocalEvidenceStore(root / "evidence")
            originals = [json.loads(store.Read(store.Get(ref).reference))
                         for ref in workspace.evidence_record_references]
            endpoints = LocalModelStore(root).Open().Objects(ObjectKind.ENDPOINT)

            PreservePacket({
                "case_id": "owned-verified-https-" + scenario,
                "profile_version": 1, "openssl": ssl.OPENSSL_VERSION, "url": url,
                "public_ca_sha256": hashlib.sha256((CERTIFICATES / "root.crt").read_bytes()
                                                   ).hexdigest(),
                "server_chain_sha256": hashlib.sha256(chain).hexdigest(),
                "fixture_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "private_ca_selected": scenario != "default-trust",
                "observed_tcp_tls_http": list(observed), "original_records": originals,
                "cli_exit": status,
            })
            assert (status == 0) == scenario.startswith("trusted"), "Unexpected installed outcome"
            assert tuple(observed) == contacts, "TLS or HTTP contact differs from observed policy"

            if scenario.startswith("trusted"):
                assert originals == [{"schema_version": 1, "url": url, "address": "127.0.0.1",
                    "port": server.server_address[1], "scheme": "https", "status": 200}], (
                    "The saved record must contain only the original status and endpoint"
                )
                assert len(endpoints) == 1, "Missing verified service observation"

            else:
                assert not endpoints, "Failed transport created a successful endpoint observation"
                expected = [] if scenario == "denied" else [{"schema_version": 1, "error": error}]
                assert originals == expected, "Refusal or partial transport lost its true outcome"

            assert Product(["workspace", "open", str(root)], installed=True)[0] == 0, (
                "Retained transport evidence failed to reopen"
            )
            assert tuple(observed) == contacts, "Offline evidence reopen contacted the service"

        finally:
            server.shutdown()
            thread.join(3)

        assert not thread.is_alive(), "The owned TLS fixture did not stop"
        assert not handlerErrors, "Owned TLS handler encountered an unexpected exception"
