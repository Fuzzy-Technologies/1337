"""Verify retained evidence and owner state after local OpenAPI imports."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.model import LocalModelStore
from fuzzy1337.openapi import MAX_OPENAPI_DEPTH, MAX_OPENAPI_NODES
from fuzzy1337.workspace import LocalWorkspaceStore

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))
from tests.e2e.test_openapi_product_cli import ImportArguments, Setup  # noqa: E402

CASES = (
    "oas", "swagger", "max-depth", "excess-depth", "max-nodes", "excess-nodes",
    "local-file-reference", "web-reference", "quoted-structure",
)

AUDIT_HOOK = """import os
import sys

def Observe(event, arguments):
    selected_file = event == 'open' and arguments[0] == os.environ['PROTECTED_SOURCE']
    selected_network = event in {'socket.connect', 'socket.getaddrinfo'}

    if selected_file or selected_network:
        with open(os.environ['AUDIT_RESULTS'], 'a') as log:
            log.write(event + '\\n')
        raise AssertionError('Unexpected external access')

sys.addaudithook(Observe)
with open(os.environ["AUDIT_READY"], "w") as marker:
    marker.write("active")
"""


def NodeCount(item):
    """Count mapping keys and values, array elements, scalars and containers."""

    if isinstance(item, dict):
        return 1 + len(item) + sum(NodeCount(value) for value in item.values())

    if isinstance(item, list):
        return 1 + sum(NodeCount(value) for value in item)

    return 1


def SetCase(document, case_name, external_file):
    """Add the selected finite condition to the ordinary registered-endpoint fixture."""

    if case_name.endswith("depth"):
        extension = []

        for _ in range(MAX_OPENAPI_DEPTH - 1 + int(case_name == "excess-depth")):
            extension = [extension]

        document["x-boundary"] = extension

    elif case_name.endswith("nodes"):
        document["x-boundary"] = []
        limit = MAX_OPENAPI_NODES + int(case_name == "excess-nodes")
        document["x-boundary"] = [0] * (limit - NodeCount(document))
        assert NodeCount(document) == limit

    elif case_name.endswith("reference"):
        reference = external_file.as_uri()

        if case_name == "web-reference":
            reference = "https://reference.invalid/schema.json"

        parameter = document["paths"]["/ping"]["get"]["parameters"][0]
        parameter["schema"] = {"$ref": reference}

    elif case_name == "quoted-structure":
        document["x-boundary"] = [
            text * 150 for text in ('[{}]', '"', '\\', '\n', 'Пример', '😀')
        ]


def RunCase(base, name, hook, external_file):
    """Run the installed console, verify its custody and return measured outcomes."""

    cwd = base / name
    cwd.mkdir()
    dialect = "swagger" if name == "swagger" else "oas"
    workspace, source, _ = Setup(cwd, dialect)
    document = json.loads(source.read_text())
    SetCase(document, name, external_file)
    raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
    source.write_bytes(raw)
    before_model = LocalModelStore(workspace).Open()
    before_workspace = LocalWorkspaceStore(workspace).Open()
    arguments = ImportArguments(workspace, source=source, kind=dialect)
    audit_file = cwd / "audit.log"
    environment = {
        **os.environ,
        "PYTHONPATH": str(hook),
        "PROTECTED_SOURCE": str(external_file),
        "AUDIT_RESULTS": str(audit_file),
        "AUDIT_READY": str(cwd / "audit-ready"),
    }
    start = perf_counter()
    result = subprocess.run(
        [str(Path(sys.executable).parent / "1337"), *arguments, "--json"],
        cwd=cwd, env=environment, capture_output=True, timeout=20, check=False,
    )
    elapsed = round((perf_counter() - start) * 1000, 1)
    outcome = json.loads(result.stdout)
    refused = name.startswith("excess-") or name.endswith("reference")
    assert result.returncode == (4 if refused else 0), (name, outcome)
    assert (cwd / "audit-ready").read_text() == "active"
    assert not result.stderr and not audit_file.exists()
    assert outcome["acquisition_commit"] == "confirmed"
    evidence = LocalEvidenceStore(workspace / "evidence")
    assert evidence.Read(evidence.Get(outcome["evidence_id"]).reference) == raw

    if refused:
        assert outcome["failure"] == "normalization"
        assert outcome["model_commit"] == outcome["workspace_commit"] == "not-attempted"
        assert LocalModelStore(workspace).Open() == before_model
        assert LocalWorkspaceStore(workspace).Open() == before_workspace

    else:
        assert outcome["model_commit"] == outcome["workspace_commit"] == "confirmed"

    return {
        "bytes": len(raw), "nodes": NodeCount(document), "exit": result.returncode,
        "failure": outcome["failure"], "original_sha256": hashlib.sha256(raw).hexdigest(),
        "original_bytes_verified": True, "model_commit": outcome["model_commit"],
        "workspace_commit": outcome["workspace_commit"], "elapsed_ms": elapsed,
        "external_open_or_connect_events": 0,
    }


def Main():
    """Report each real CLI outcome with its exact Git revision."""

    with tempfile.TemporaryDirectory(dir=ROOT / "_build") as directory:
        base = Path(directory)
        external_file = base / "synthetic-external.json"
        external_file.write_text('{"type":"integer"}')
        hook = base / "instrument"
        hook.mkdir()
        (hook / "sitecustomize.py").write_text(AUDIT_HOOK)
        cases = {name: RunCase(base, name, hook, external_file) for name in CASES}

    source = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report = {"source": source, "cases": cases}
    (ROOT / "_build/acceptance/installed-checks.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    print({name: case["exit"] for name, case in cases.items()})


if __name__ == "__main__":
    Main()
