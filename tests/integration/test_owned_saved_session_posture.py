# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify passive saved posture against an independent owned HTTPS application."""

from __future__ import annotations

import json
import socket
import ssl
from http.client import HTTPSConnection
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qsl, urlsplit

from fuzzy1337.cli import Main

_FIXTURE = Path(__file__).resolve().parents[2] / "labs/targets/proxy-regression"
_CERT = _FIXTURE / "synthetic-self-signed-cert.pem"
_KEY = _FIXTURE / "synthetic-public-test-key.pem"
_MARKER = "synthetic-disposable-session-417"


def test_OwnedHttpsSessionFactsReopenAfterTheSelectedResponsesDisappear(tmp_path, capsys,
                                                                       monkeypatch):
    """Acquire benign responses, review redacted inputs offline, and compare independent truth."""

    visits = []

    class Handler(BaseHTTPRequestHandler):
        """Return synthetic forms based on the fixture's known credential and expiry state."""

        def ServeForm(self):
            """Serve public, expired or active forms without changing application state."""

            path = urlsplit(self.path).path
            authorized = self.headers.get("Cookie") == f"sid={_MARKER}"
            visits.append((path, authorized))
            status = 200
            markup = "<form method='post'><input name='public'></form>"

            if path == "/expired":
                status = 401

            elif path in ("/settings", "/fixed") and not authorized:
                status = 403

            elif path == "/fixed":
                markup = "<form method='post'><input type='hidden' name='_csrf'></form>"

            self.send_response_only(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")

            if path == "/expired":
                self.send_header("Set-Cookie", f"sid={_MARKER}; Max-Age=0; Secure; HttpOnly")

            elif path == "/public":
                self.send_header("Set-Cookie", "display=compact; SameSite=Lax")

            else:
                flags = "HttpOnly; SameSite=Lax" if path == "/settings" else (
                    "HttpOnly; SameSite=Lax; Secure"
                )
                self.send_header("Set-Cookie", f"sid={_MARKER}; {flags}")

            raw = markup.encode()
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = ServeForm

    serverTls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    serverTls.minimum_version = ssl.TLSVersion.TLSv1_2
    serverTls.load_cert_chain(_CERT, _KEY)
    clientTls = ssl.create_default_context(cafile=str(_CERT))
    clientTls.minimum_version = ssl.TLSVersion.TLSv1_2
    sources = []
    paths = (f"/settings?session_id={_MARKER}", "/fixed", "/expired", "/public")

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        port = server.server_port
        server.socket = serverTls.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()

        try:
            for index, (path, declared) in enumerate(zip(
                paths, ("applicable", "applicable", "expired", "unrelated"), strict=True,
            )):
                client = HTTPSConnection("127.0.0.1", port, context=clientTls, timeout=3)

                try:
                    client.request("GET", path, headers={"Cookie": f"sid={_MARKER}"}
                                   if declared != "unrelated" else {})
                    response = client.getresponse()
                    assert response.status == (401 if declared == "expired" else 200), (
                        "Independent fixture session outcome did not match the case"
                    )
                    html = response.read(2048).decode()
                    cookie = SimpleCookie()
                    cookie.load(response.getheader("Set-Cookie", ""))

                finally:
                    client.close()

                cookieFacts = [
                    {"applicability": declared, "secure": bool(value["secure"]),
                     "http_only": bool(value["httponly"]),
                     "same_site": value["samesite"].lower() or "omitted"}
                    for value in cookie.values()
                ]
                documentUrl = f"https://127.0.0.1:{port}{urlsplit(path).path}"
                selected = [
                    {"profile": "session-form", "document_url": documentUrl,
                     "html": html, "form_contexts": [declared]},
                    {"profile": "session-url", "url_facts": [{"applicability": declared,
                     "query_parameter_names": [key for key, _ in parse_qsl(urlsplit(path).query)],
                     "path_parameter_names": []}]},
                ]

                if cookieFacts:
                    selected.append({"profile": "session", "html": None, "document_url": None,
                                     "cookie_facts": cookieFacts})

                for selection in selected:
                    source = tmp_path / f"{index}-{selection['profile']}.json"
                    source.write_text(json.dumps({"schema_version": 1, **selection}))
                    sources.append(source)

        finally:
            server.shutdown()
            worker.join(timeout=3)

    assert not worker.is_alive() and visits == [
        ("/settings", True), ("/fixed", True), ("/expired", True), ("/public", False),
    ], "The source fixture received unexpected requests or failed to clean up"

    def RejectNetwork(*args, **kwargs):
        """Fail if native review attempts to acquire or submit anything."""

        raise AssertionError("Offline posture attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", RejectNetwork)
    monkeypatch.setattr(socket, "socket", RejectNetwork)
    output = tmp_path / "posture"
    assert Main(["response", "scan-saved", str(output), *map(str, sources)]) == 0, (
        "Native saved scan could not process acquired redacted facts"
    )
    receipt = json.loads(capsys.readouterr().out)
    summary = json.loads((output / "scan-summary.json").read_bytes())
    observed = [row["observations"] for row in summary["inputs"]]
    assert observed == [
        {"no-recognized-hidden-token-field": 1}, {"session-parameter-in-query": 1},
        {"missing-secure": 1}, {}, {}, {}, {}, {}, {}, {}, {}, {},
    ], "Native posture disagrees with active, fixed, expired or public source truth"
    assert [row["status"] for row in summary["inputs"]] == (
        ["assessed"] * 6 + ["not-applicable"] * 6
    ), "Expired and public form, URL and cookie facts must have no assessed checks"
    assert receipt["finding_count"] == 3, "The canonical findings diverged from one result per code"

    for source in sources:
        source.unlink()

    moved = output.rename(tmp_path / "moved")
    assert Main(["workspace", "open", str(moved / "workspace"), "--json"]) == 0, (
        "Acquired passive evidence did not survive relocation"
    )
    assert json.loads(capsys.readouterr().out)["verified_evidence_records"] == 1, (
        "Reopening failed to verify the retained redacted evidence"
    )
    assert all(_MARKER.encode() not in path.read_bytes()
               for path in moved.rglob("*") if path.is_file()), (
        "A fixture credential reached retained evidence, a report or workspace state"
    )
