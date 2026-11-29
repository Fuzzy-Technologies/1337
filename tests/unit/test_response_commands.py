# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Shared explicit response CLI/shell contract over real canonical owners and controlled wire."""

from __future__ import annotations

import hashlib
import io
import json
import shlex
import sys
from types import SimpleNamespace

import pytest

from fuzzy1337 import owned_response_capture as parent
from fuzzy1337 import response_commands as commands
from fuzzy1337.adapters import SerializeContract
from fuzzy1337.cli import Main
from fuzzy1337.command_registry import COMMAND_REGISTRY
from fuzzy1337.model import LocalModelStore
from fuzzy1337.shell import InteractiveShell
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.unit.test_owned_response_parent import AT, URL
from tests.unit.test_owned_response_parent import private_system as private_system
from tests.unit.test_owned_response_parent import runner as runner
from tests.unit.test_owned_response_workflow import owned as owned


def Arguments(root):
    """Declare explicit fixed inputs without discovering policy or supplying approval."""

    return ["response", "capture", str(root), "--target", URL, "--scope", "lab", "--owner",
            "operator:execution", "--policy", str(root / "explicit-policy.json")]


@pytest.fixture
def response_cli(owned, runner, monkeypatch):
    """Use the unchanged SDK with the controlled fixture's clock and already initialized loop."""

    (owned.root / "explicit-policy.json").write_text(
        SerializeContract(owned.authority[0].context.policy), encoding="utf-8")
    plan = commands.PlanOwnedResponseCapture
    capture = commands.RunOwnedResponseCapture

    def Plan(*args, **kwargs):
        """Delegate actual planning with the deterministic original decision clock."""

        return plan(*args, **kwargs, clock=lambda: AT)

    async def Capture(*args, **kwargs):
        """Delegate the real owner composition; no successful result is fabricated."""

        return await capture(*args, **kwargs, clock=lambda: AT)

    monkeypatch.setattr(commands, "PlanOwnedResponseCapture", Plan)
    monkeypatch.setattr(commands, "RunOwnedResponseCapture", Capture)
    monkeypatch.setattr(commands.asyncio, "run", runner.run)

    return owned


@pytest.mark.parametrize("flag", ["--target", "--scope", "--owner", "--policy"])
def test_CaptureRequiresAllIndependentInputsBeforeWorkspaceRead(tmp_path, flag):
    """Source scope, owner and policy cannot be replaced by approval or implicit defaults."""

    root = tmp_path / "absent"
    args = Arguments(root)
    index = args.index(flag)
    del args[index:index + 2]

    with pytest.raises(SystemExit) as caught:
        Main([*args, "--approve-safe-response-capture"])

    assert caught.value.code == 2 and not root.exists(), "Argument refusal precedes workspace I/O."


@pytest.mark.parametrize("extra", [["--plan", "--approve-safe-response-capture"],
    ["--plan", "--events-json"], ["--json", "--events-json"], ["--timeout", "30"],
    ["--header", "PRIVATE_SECRET_MARKER"], ["--executable", "other-runtime"]])
def test_AmbiguousPresentationAndRuntimeExtensionsNeverReachSource(tmp_path, capsys, extra):
    """The fixed recipe cannot accept generic flags, dynamic headers or mixed execution intent."""

    with pytest.raises(SystemExit) as caught:
        Main([*Arguments(tmp_path / "absent"), *extra])

    assert caught.value.code == 2 and "PRIVATE_SECRET_MARKER" not in capsys.readouterr().err, (
        "Unsupported input refusal must not echo potentially sensitive supplied values."
    )


@pytest.mark.parametrize("url", ["http://localhost:19008/zap-passive/missing",
    "http://127.0.0.1:019008/zap-passive/missing", "http://127.0.0.1:19008/zap-passive/missing?",
    "http://127.0.0.1:19008/zap-passive/../missing"])
def test_OriginalUrlSpellingRefusesBeforeMissingWorkspace(tmp_path, capsys, url):
    """Selection is validated before canonical target conversion can hide an alternate spelling."""

    assert Main([*Arguments(tmp_path / "absent"), "--target", url, "--plan", "--json"]) == 2, (
        "Invalid original target syntax must remain configuration refusal before workspace read."
    )
    assert json.loads(capsys.readouterr().out)["failure"]["code"] == "invalid_configuration", (
        "Invalid original target must not be relabelled as unrelated state storage failure."
    )


def test_CliPlanAndMissingApprovalNeverPersistOrAcquire(response_cli, capsys):
    """One nonexecuting plan and missing approval preserve the exact canonical source bases."""

    root = response_cli.root
    workspace = LocalWorkspaceStore(root).Open()
    model = LocalModelStore(root).Open()
    assert Main([*Arguments(root), "--plan", "--json"]) == 0, "Descriptive planning must be usable."
    plan = json.loads(capsys.readouterr().out)
    assert plan["state"] == "planned" and not plan["execution_authorized"], (
        "The CLI must never present a plan as a capability or execution grant."
    )
    assert Main([*Arguments(root), "--json"]) == 3, "Policy permission cannot approve the workflow."
    assert json.loads(capsys.readouterr().out)["failure"]["code"] == "authorization", (
        "Explicit approval refusal must remain distinct from storage failure."
    )
    assert LocalWorkspaceStore(root).Open() == workspace and (
        LocalModelStore(root).Open() == model
    ), (
        "Planning and denied workflow approval must not write model or workspace state."
    )
    assert not tuple(root.glob("owned-response-*")), "Neither route creates private capture work."


def test_ControlledCliUsesScopedPortableParentViewWithoutChangingGlobalPlatform(
    response_cli, monkeypatch, capsys,
):
    """A controlled unsupported-host view still needs the shared parent fixture before execution."""

    originalPlatform = sys.platform
    monkeypatch.setattr(parent, "sys", SimpleNamespace(platform="darwin",
                                                      executable=sys.executable))
    status = Main([*Arguments(response_cli.root), "--approve-safe-response-capture", "--json"])
    capsys.readouterr()
    assert status == 0, "The controlled CLI must request its shared portable parent fixture."
    assert sys.platform == originalPlatform, "Portable units cannot change global platform state."


@pytest.mark.parametrize("presentation", ["json", "events", "human"])
def test_SharedCliCaptureAndShellReplayPreserveOriginalAssociations(
    response_cli, capsys, presentation,
):
    """Actual SDK composition reaches CLI and shell without changing provider attribution."""

    root = response_cli.root
    extra = [] if presentation == "human" else [
        "--events-json" if presentation == "events" else "--json"]
    assert Main([*Arguments(root), "--approve-safe-response-capture", *extra]) == 0, (
        "The explicit product route must acknowledge real original source persistence."
    )
    output = capsys.readouterr().out

    if presentation == "human":
        assert "Response capture: completed" in output, "Human output describes source acquisition."
        source = next(item for item in LocalModelStore(root).Open().observations
                      if item.kind == "owned-response-source")
        receiptId = source.attributes["original_receipt_id"]

    else:
        rows = [json.loads(line) for line in output.splitlines()]
        summary = rows[-1]["summary"] if presentation == "events" else rows[-1]
        receiptId = summary["original_receipt_id"]
        assert summary["state"] == "completed" and summary["acquisition_outcome"] == "captured", (
            "Only complete guarded acquisition and persistence may produce completed capture."
        )
        assert len(summary["original_role_ids"]) == 7 and summary["stage_retained"], (
            "The summary preserves all original acknowledged IDs and honest staging state."
        )

    assert "Reviewed non-secret response." not in output, "Raw response cannot become a job event."
    sink = io.StringIO()
    shell = InteractiveShell(stdout=sink)
    shell.onecmd("response " + shlex.join(["replay", str(root), "--receipt", receiptId, "--json"]))
    replay = json.loads(sink.getvalue())
    assert replay["state"] == "verified" and replay["original_receipt_id"] == receiptId, (
        "The foreground shell must use the same original offline receipt verification route."
    )
    assert replay["original_job_id"] in LocalWorkspaceStore(root).Open().job_references, (
        "Historical replay must recover the original job, not create a replacement job."
    )


@pytest.mark.parametrize("extra", [["--scope", "lab"], ["--owner", "operator:execution"],
    ["--policy", "current.json"], ["--target", URL], ["--approve-safe-response-capture"]])
def test_HistoricalReplayRejectsCurrentAuthorityOrTargetInputs(tmp_path, extra):
    """Historical integrity verification cannot become an acquisition or renewed grant."""

    with pytest.raises(SystemExit) as caught:
        Main(["response", "replay", str(tmp_path), "--receipt", "sha256:" + "a" * 64, *extra])

    assert caught.value.code == 2, "Replay accepts no current runtime, target or authority."


def test_UnknownReplayAssociationRefusesInsteadOfInventingOriginalJob(response_cli, capsys):
    """A stored or supplied receipt address is not a known durable source association."""

    assert Main(["response", "replay", str(response_cli.root), "--receipt",
                 "sha256:" + "a" * 64, "--json"]) == 4, "Unknown custody fails integrity checks."
    document = json.loads(capsys.readouterr().out)
    assert document["failure"]["code"] == "integrity" and "original_job_id" not in document, (
        "Unknown original job attribution must remain unknown rather than synthesized."
    )


def test_ResponseHelpAndRegistryDistinguishAcquisitionFromOfflineHeaderCapability(capsys):
    """The namespace names implemented capabilities without claiming ZAP or a general web scan."""

    with pytest.raises(SystemExit) as caught:
        Main(["response", "--help"])

    helpText = capsys.readouterr().out
    descriptor = COMMAND_REGISTRY.Resolve("response")
    assert caught.value.code == 0 and all(action in helpText for action in (
        "capture", "replay", "check-headers", "replay-headers", "review-fallback", "review-posture"
    )), (
        "Every distinct source/check/replay operation must remain discoverable."
    )
    assert descriptor.capabilities == (
        "http.synthetic-response-capture", "http.owned-response-header-check"
    ), (
        "The policy capability registry must still describe the two policy-gated operations."
    )


def test_ResponseCliReviewsSavedPostureWithoutDisclosingInput(tmp_path, capsys):
    """Run both accepted posture profiles through the actual CLI and verify their redaction."""

    path = tmp_path / "saved-response.json"
    marker = "redaction-example-marker"
    redirect = {"schema_version": 1, "profile": "redirect", "status": 302,
        "source_url": "https://example.invalid/start",
        "location_values": ["http://example.invalid/" + marker]}
    session = {"schema_version": 1, "profile": "session",
        "document_url": "https://example.invalid/" + marker,
        "html": '<form action="http://example.invalid/" method="get">'
                '<input name="secret" type="password"></form>',
        "cookie_facts": [{"secure": False, "http_only": False, "same_site": "omitted",
                          "applicability": "applicable"}]}
    results = []

    for document in (redirect, session):
        raw = json.dumps(document).encode()
        path.write_bytes(raw)
        assert Main(["response", "review-posture", str(path)]) == 0, (
            "A valid explicitly selected posture input must run through the installed CLI grammar"
        )
        output = capsys.readouterr().out
        review = json.loads(output)
        assert review["source_kind"] == "operator-supplied" and review["input_sha256"] == (
            hashlib.sha256(raw).hexdigest()
        ), "A review must identify the exact bytes and supplied source basis"
        assert marker not in output and path.read_bytes() == raw, (
            "A posture review must neither disclose selected locator text nor modify input bytes"
        )
        results.append(review["result"])

    observedCookies = results[1]["cookie_posture"]["cookies"]
    observedForms = results[1]["form_posture"]["forms"]
    assert results[0]["classification"] == "https_downgrade", (
        "Saved HTTP redirect metadata must reach the same transport posture predicate"
    )
    assert "missing-secure" in observedCookies[0]["observations"] and {
        "http-submit", "password-in-get",
    }.issubset(observedForms[0]["observations"]), (
        "The shared CLI must preserve passive credential and cookie policy observations"
    )

    for rejected in (
        json.dumps({**redirect, "unknown_field": marker}),
        '{"schema_version":1,"profile":"redirect","profile":"' + marker + '"}',
    ):
        path.write_text(rejected, encoding="utf-8")
        assert Main(["response", "review-posture", str(path), "--json"]) == 2, (
            "Unexpected or duplicated fields must not be accepted as a posture input"
        )
        output = capsys.readouterr().out
        assert marker not in output and json.loads(output)["state"] == "failed", (
            "Configuration failure must not echo the selected bytes"
        )
