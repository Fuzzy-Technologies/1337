# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Optional installed status-only GETs through an owned, version-pinned CRS reverse proxy."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from string import Template

import pytest

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.proxy_regression_helpers import ROOT, PreservePacket, Product, Scan, Setup

ASSETS = ROOT / "labs" / "targets" / "proxy-regression"


def test_InstalledGetObservesPinnedCrsIntermediary(tmp_path):
    """Match original statuses and independent backend contacts through genuine ModSecurity."""

    selection = os.environ.get("FUZZY1337_CRS_DEBS")

    if selection is None:
        pytest.skip("Optional pinned WAF requires operator-supplied Debian packages")

    assert os.name == "posix" and os.getuid() != 0, "Run this owned fixture as a non-root user"
    oracle = json.loads((ASSETS / "crs-oracle.v1.json").read_text())
    packages = tmp_path / "packages"
    packages.mkdir()

    for name, digest in oracle["files"].items():
        package = Path(selection) / name

        with package.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()

        assert actual == digest, f"Unexpected bytes for pinned package {name}"
        subprocess.run(["dpkg-deb", "-x", str(package), str(packages)], check=True, timeout=20)

    backendHits: list[str] = []

    class Backend(http.server.BaseHTTPRequestHandler):
        """Own one fixed HTTP response and count actual backend requests."""

        def Get(self):
            """Serve two bytes and expose the path only to the fixture's independent counter."""

            backendHits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def Log(self, *args):
            """Keep the original counters independent of server console formatting."""

        do_GET = Get
        log_message = Log

    with http.server.HTTPServer(("127.0.0.1", 0), Backend) as backend:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]

        template = (ASSETS / "crs-httpd.conf.in").read_bytes()
        config = tmp_path / "httpd.conf"
        config.write_text(Template(template.decode()).substitute(
            server_root=tmp_path, package_root=packages, frontend_port=port,
            modules=packages / "usr/lib/apache2/modules", uid=os.getuid(), gid=os.getgid(),
            backend_port=backend.server_port,
        ))
        command = [str(packages / "usr/sbin/apache2"), "-f", str(config)]
        environment = {**os.environ, "LD_LIBRARY_PATH": str(packages / "usr/lib/x86_64-linux-gnu")}
        subprocess.run([*command, "-t"], env=environment, check=True, timeout=10)
        thread = threading.Thread(target=backend.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()

        try:
            with subprocess.Popen([*command, "-X"], env=environment) as server:
                try:
                    deadline = time.monotonic() + 5

                    while not (tmp_path / "httpd.pid").is_file():
                        assert server.poll() is None, "Pinned Apache failed to start"
                        assert time.monotonic() < deadline, "Pinned Apache startup timed out"
                        time.sleep(0.02)

                    root = tmp_path / "workspace"
                    urls = tuple(f"http://127.0.0.1:{port}{case['path']}"
                                 for case in oracle["cases"])
                    Setup(root, urls, installed=True)
                    status, summary = Product(Scan(root, urls, request_timeout=3), installed=True)
                    store = LocalEvidenceStore(root / "evidence")
                    workspace = LocalWorkspaceStore(root).Open()
                    originals = [json.loads(store.Read(store.Get(ref).reference))
                                 for ref in workspace.evidence_record_references]
                    logs = (tmp_path / "errors.log").read_text()
                    versions = {key: oracle[key] for key in ("apache", "modsecurity", "crs")}
                    configured = f"ModSecurity for Apache/{versions['modsecurity']}" in logs
                    loadedCrs = f'[ver "OWASP_CRS/{versions["crs"]}"]' in logs
                    deniedByRule = '[id "10001"]' in logs and "owned fixture access policy" in logs
                    PreservePacket({
                        "case_id": oracle["profile"], "versions": versions,
                        "debian_package_sha256": oracle["files"],
                        "configuration": config.read_text(),
                        "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
                        "backend_profile": "owned-two-byte-http.v1",
                        "fixture_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                        "config_template_sha256": hashlib.sha256(template).hexdigest(),
                        "original_safe_records": originals, "product_summary": summary,
                        "backend_paths": backendHits, "engine_configured": configured,
                        "crs_rule_observed": loadedCrs, "fixture_deny_observed": deniedByRule,
                    })
                    assert configured and loadedCrs and deniedByRule, (
                        "Runtime evidence must distinguish loaded CRS from the local deny policy"
                    )
                    assert status == 0, "A complete frontend response must remain observable"
                    expected = {url: case["status"] for url, case in zip(urls, oracle["cases"],
                                                                         strict=True)}
                    assert len(originals) == len(expected) and {
                        record["url"]: record["status"] for record in originals
                    } == expected, "Original statuses differ from the per-route oracle"
                    assert backendHits == [case["path"] for case in oracle["cases"]
                                           for _ in range(case["backend_requests"])], (
                        "The denied request reached the backend or the permitted request was lost"
                    )
                    assert not LocalModelStore(root).Open().Objects(ObjectKind.FINDING), (
                        "The intermediary alone must not produce vulnerability findings"
                    )

                finally:
                    server.terminate()

                    try:
                        server.wait(timeout=3)

                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=3)

        finally:
            backend.shutdown()
            thread.join(3)

        assert not thread.is_alive(), "The owned backend did not stop"
