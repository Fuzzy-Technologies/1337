"""Check an installed wheel with synthetic acknowledged originals; uses no network."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import traceback
from dataclasses import replace
from pathlib import Path

from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.grpc_inventory import CompareRetainedGrpcInventory, ViewRetainedGrpcInventory
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.websocket_inventory import ViewRetainedWebSocketInventory
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

STAMP = "2026-12-07T08:00:00+00:00"
MARKER = "offline-protocol-synthetic-marker"
VALID_GRPC = b'{"file":[{"service":[{"name":"Catalog"}]}]}'
VALID_WEBSOCKET = b'{"schema_version":1,"session_key":"local","capture_state":"complete","frames":[]}'
PROFILES = {
    "grpc": ("grpc-descriptor-set", "inventory.grpc-descriptor", VALID_GRPC,
             ViewRetainedGrpcInventory, "gRPC descriptor set is outside the declaration profile"),
    "websocket": ("websocket-session-metadata", "inventory.websocket-session", VALID_WEBSOCKET,
                  ViewRetainedWebSocketInventory,
                  "WebSocket record is outside the saved session metadata profile"),
}


def Snapshot(root):
    """Fingerprint every regular owner file using its relative pathname and exact bytes."""

    return {f.relative_to(root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in root.rglob("*") if f.is_file()}


def AddOwned(root, role, source, raw):
    """Register one operator-supplied original under a real saved workspace and scope."""

    owners = LocalWorkspaceStore(root)

    if not root.is_dir():
        workspace = owners.Create(WorkspaceConfiguration("Protocol review"), "local-review")
        scope = LocalScopeStore(root).Create(ScopeSnapshot("owned", workspace.workspace_id))
        owners.Save(replace(workspace, scope_references=(scope.Reference(),)))

    workspace = owners.Open()
    provenance = EvidenceProvenance(workspace.workspace_id, workspace.scope_references[0], source,
                                    "local-v1", "fixture-v1", STAMP, STAMP)
    evidence = LocalEvidenceStore(root / "evidence").Put(raw, role, "application/json", provenance)
    owners.Save(replace(workspace, evidence_references=workspace.evidence_references + (evidence.reference,),
                        evidence_record_references=workspace.evidence_record_references + (evidence.evidence_id,)))

    return evidence


def Console(args, format_flag):
    """Run the actual installed console and capture both output streams."""

    cli = Path(sys.executable).with_name("1337")

    return subprocess.run([cli, "api", *args, *format_flag], capture_output=True, text=True, timeout=30)


def InspectInvalid(root, name, args, review, ids, expected, json_failure, kind):
    """Compare exceptions, console output and evidence bytes before and after each refusal."""

    before = Snapshot(root)

    try:
        review(root, *ids)
    except ValueError as refusal:
        assert refusal.args == (expected,)
        assert refusal.__cause__ is None and refusal.__context__ is None
        details = "".join(traceback.format_exception(refusal))
        assert MARKER not in details and MARKER not in repr(refusal)
    else:
        raise AssertionError("SDK returned a result for a malformed original")

    for flag in ([], ["--json"]):
        result = Console(args, flag)
        assert result.returncode == 4 and result.stderr == "" and MARKER not in result.stdout
        if flag:
            outcome = json.loads(result.stdout)
            assert outcome["inventory"] is None and outcome["failure"] == json_failure
        else:
            assert f"failure: {json_failure}" in result.stdout
    assert Snapshot(root) == before

    return {"profile":name, "case":kind, "sdk_error":"ValueError", "cause":None, "context":None,
            "original_in_traceback":False, "console_text_exit":4, "console_json_exit":4,
            "stdout_contains_original":False, "stderr_empty":True, "owner_files_unchanged":True}


def Main():
    """Exercise UTF-8/JSON decoding, duplicate keys, both comparison roles and custody."""

    report = {"python":sys.version.split()[0], "input":"synthetic retained files",
              "invalid":[], "valid":[], "integrity":[]}
    invalid={
        "malformed-json":('{"private":"'+MARKER+'"').encode(),
        "invalid-utf8":('{"private":"'+MARKER+'"}').encode()+b'\xff',
        "duplicate-key":('{"'+MARKER+'":1,"'+MARKER+'":2}').encode(),
    }
    with tempfile.TemporaryDirectory() as working:
        for name,(role,source,valid,review,expected) in PROFILES.items():
            root=Path(working)/name
            original=AddOwned(root,role,source,valid)
            okay=["review-"+name,str(root),"--evidence",original.evidence_id]
            before=Snapshot(root)
            value=review(root,original.evidence_id)
            success=Console(okay,["--json"])
            assert success.returncode==0 and success.stderr=="" and json.loads(success.stdout)["inventory"]==value
            assert Snapshot(root)==before
            report["valid"].append({"profile":name,"sdk_console_equal":True,"console_exit":0,"owner_files_unchanged":True})
            failure="descriptor" if name=="grpc" else "session"
            for kind,raw in invalid.items():
                bad=AddOwned(root,role,source,raw)
                args=["review-"+name,str(root),"--evidence",bad.evidence_id]
                report["invalid"].append(InspectInvalid(root,name,args,review,[bad.evidence_id],expected,failure,kind))
                if name=="grpc" and kind=="malformed-json":
                    for where,pair in [("baseline",(bad,original)),("comparison",(original,bad))]:
                        ids=[r.evidence_id for r in pair]
                        args=["review-grpc",str(root),"--evidence",ids[0],"--compare-evidence",ids[1]]
                        report["invalid"].append(InspectInvalid(root,"grpc-compare",args,CompareRetainedGrpcInventory,
                                                               ids,expected,failure,where))
            (root/"evidence"/original.reference.locator).write_bytes(b"?"*len(valid))
            before=Snapshot(root)
            try:
                review(root,original.evidence_id)
            except EvidenceIntegrityError:
                pass
            else:
                raise AssertionError("SDK lost original integrity rejection")
            rejected=Console(okay,["--json"])
            assert rejected.returncode==4 and json.loads(rejected.stdout)["failure"]=="integrity"
            assert Snapshot(root)==before
            report["integrity"].append({"profile":name,"sdk_error":"EvidenceIntegrityError",
                                        "cli_failure":"integrity","console_exit":4,"owner_files_unchanged":True})
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    Main()
