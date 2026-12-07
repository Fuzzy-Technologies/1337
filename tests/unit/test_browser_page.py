# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Network-free offline browser profile grammar, refusal and source-custody boundaries."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import socket
from collections.abc import Iterator
from dataclasses import replace
from datetime import timedelta
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import jsonschema
import pytest
from referencing import Registry, Resource

from fuzzy1337 import browser_page_worker as worker
from fuzzy1337 import page_capture as provider_module
from fuzzy1337.adapters import (
    AdapterExecution,
    AdapterReport,
    AdapterRequest,
    EvidenceReference,
    ExecutionState,
    ImpactLevel,
)
from fuzzy1337.adapters.browser_page import ParseBrowserRecord
from fuzzy1337.adapters.page_capture import (
    BROWSER_FIXTURE_ID,
    CHROMIUM_VERSION,
    PAGE_BROWSER_CAPABILITY,
    PAGE_BROWSER_PROFILE,
    PAGE_CAPTURE_CAPABILITY,
    PLAYWRIGHT_VERSION,
    BrowserPageCaptureLimits,
    CanonicalRecord,
    KnownSyntheticHtmlBody,
    NativeLoopbackPageAdapter,
    PageCaptureLimits,
    PageCaptureRecordError,
    PageRenderer,
    ParseRecord,
)
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.executors import owned_process
from fuzzy1337.executors.local import LocalExecutionError
from fuzzy1337.jobs import JobFailureCode, JobSpec, JobState, ScanJob
from fuzzy1337.model import LocalModelStore
from fuzzy1337.page_capture import LocalPageCaptureProvider
from fuzzy1337.page_capture_worker import (
    PageBodyPolicyError,
    PageProtocolError,
    PageResponsePolicyError,
)
from fuzzy1337.policy import CapabilityPermission, GovernedLocalExecutor
from fuzzy1337.scope import Target, TargetKind
from tests.contract.page_capture_fixture import NOW, Fixture
from tests.unit.test_page_capture import Result, RunJob

URL = "http://127.0.0.1:32123/docs/index"
BODY = (Path(__file__).parents[1] / "contract/fixtures/browser-dom.owned.v1.html").read_bytes()
BODY_SHA256 = "75d60b34385f3c65068edcde7a37da78db796290b95be0ab9beb2cdc03fe3e71"
RELEASED_PLAYWRIGHT = "1.64.1"
RELEASED_CHROMIUM = "156.0.8078.4"


@pytest.fixture(scope="module")
def browser_runner() -> Iterator[asyncio.Runner]:
    """Create the owned Windows loop before the unit network guard; tests never launch a browser."""

    with asyncio.Runner() as runner:
        runner.get_loop()
        yield runner


def NativeRecord():
    """Supply independent fixed native metadata over the handwritten423-byte owned fixture."""

    return {"schema_version": 1, "fixture_id": BROWSER_FIXTURE_ID, "url": URL,
        "address": "127.0.0.1", "port": 32123, "scheme": "http", "http_version": "HTTP/1.1",
        "status": 200, "content_type": "text/html", "declared_charset": "utf-8",
        "content_length": 423, "header_size_bytes": 100, "header_count": 2,
        "body_sha256": BODY_SHA256, "body_base64": base64.b64encode(BODY).decode("ascii")}


def BrowserRecord(**changes):
    """Describe a handwritten report contract; this is no claim of real browser execution."""

    return {**NativeRecord(), "renderer_profile": PAGE_BROWSER_PROFILE,
        "input_body_sha256": BODY_SHA256, "playwright_version": PLAYWRIGHT_VERSION,
        "chromium_version": CHROMIUM_VERSION, "dom_sha256": BODY_SHA256, "dom_size_bytes": 423,
        "element_count": 11, "anchor_count": 1, "form_count": 1, "input_count": 1,
        "blocked_request_count": 1, **changes}


def Request(capability=PAGE_BROWSER_CAPABILITY):
    """Bind exact native request fields to the separately permissioned browser capability."""

    return AdapterRequest(capability, Target(TargetKind.URL, URL).Reference(), ImpactLevel.SAFE,
        {"url": URL, "timeout_seconds": 2.0, "fixture_id": BROWSER_FIXTURE_ID,
         "max_body_bytes": 16384})


def test_BrowserGrammarPreservesCompleteNativeInputAndHandwrittenMetrics():
    """Original source bytes and exact engine/profile fields survive independent validation."""

    assert len(BODY) == 423 and hashlib.sha256(BODY).hexdigest() == BODY_SHA256, (
        "The independently owned body fixture changed."
    )
    record = BrowserRecord()
    assert ParseBrowserRecord(CanonicalRecord(record), URL,
        KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384) == record, "Browser record changed."


@pytest.mark.parametrize("variant", [
    "success", "released", "other-playwright", "other-chromium",
    "error-only", "source-error", "partial", "extra",
])
def test_OfflineJsonSchemaRetainsTheSameClosedSuccessAndCompleteSourceFailureProfiles(variant):
    """Resolve only checked-in schemas locally; no remote schema lookup or renderer is involved."""

    contracts = Path(__file__).parents[2] / "contracts"
    native = json.loads((contracts / "page-capture-record.schema.json").read_bytes())
    schema = json.loads((contracts / "browser-page-record.schema.json").read_bytes())
    registry = Registry().with_resource(native["$id"], Resource.from_contents(native))
    validator = jsonschema.Draft202012Validator(schema, registry=registry)
    jsonschema.Draft202012Validator.check_schema(schema)
    record = BrowserRecord()

    if variant in ("error-only", "source-error", "partial"):
        record = {"schema_version": 1, "renderer_profile": PAGE_BROWSER_PROFILE,
                  "error": "renderer"}

        if variant != "error-only":
            record.update(NativeRecord(), input_body_sha256=BODY_SHA256)

        if variant == "partial":
            del record["body_sha256"]

    elif variant == "extra":
        record["unknown"] = "PRIVATE_REPORT_MARKER"

    if variant in ("released", "other-playwright"):
        record["playwright_version"] = RELEASED_PLAYWRIGHT

    if variant in ("released", "other-chromium"):
        record["chromium_version"] = RELEASED_CHROMIUM

    assert validator.is_valid(record) is (
        variant in ("success", "released", "error-only", "source-error")
    ), (
        "Browser JSON grammar admitted partial source/extra fields or lost a profile."
    )
    jsonschema.Draft202012Validator(native).validate(NativeRecord())


@pytest.mark.parametrize("mutation", [
    {"renderer_profile": "native"}, {"playwright_version": "1.0"},
    {"chromium_version": "156"}, {"input_body_sha256": "f" * 64}, {"dom_sha256": True},
    {"dom_sha256": "F" * 64}, {"element_count": True}, {"element_count": 8193},
    {"anchor_count": 12}, {"form_count": -1}, {"input_count": True},
    {"blocked_request_count": 65}, {"dom_size_bytes": 262145},
    {"body_base64": "unknown"}, {"url": "http://127.0.0.2/docs/index"},
    {"extra": "PRIVATE_DOM_MARKER"}, {"error": "renderer"},
])
def test_BrowserOriginalRecordCannotHidePinsCoercionsBodyOrExtraMetrics(mutation):
    """A different browser/profile/body or incomplete failure cannot become an assessed page."""

    with pytest.raises(PageCaptureRecordError) as error:
        ParseBrowserRecord(CanonicalRecord(BrowserRecord(**mutation)), URL,
            KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)

    assert "PRIVATE_DOM_MARKER" not in str(error.value), "Untrusted DOM/report fields escaped."


@pytest.mark.parametrize("complete", [False, True])
def test_RenderFailureAdmitsOnlyNoBodyOrTheEntireVerifiedNativeSourceGroup(complete):
    """Partial-source custody stays truthful without any DOM result or completed frontier."""

    record = {"schema_version": 1, "renderer_profile": PAGE_BROWSER_PROFILE, "error": "renderer"}

    if complete:
        record.update(NativeRecord(), input_body_sha256=BODY_SHA256)

    assert ParseBrowserRecord(CanonicalRecord(record), URL,
        KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384) == record, "Failure source group changed"

    if complete:
        del record["header_count"]

        with pytest.raises(PageCaptureRecordError):
            ParseBrowserRecord(CanonicalRecord(record), URL,
                KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)


@pytest.mark.parametrize("raw", [b'{}\n', b'{}',
    b'{"schema_version":1,"schema_version":1}\n', b'[]\n'])
def test_BrowserParserRequiresOriginalUniqueCanonicalStream(raw):
    """Normalization cannot discard alternative spellings or overwritten original fields."""

    with pytest.raises(PageCaptureRecordError):
        ParseBrowserRecord(raw, URL, KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)


def test_SelectedAdapterSeparatesNativeAndBrowserCapabilitiesArgvAndRecordGrammar():
    """An explicit browser selection cannot silently consume a legacy permission or report."""

    raw = CanonicalRecord(BrowserRecord())
    browser = NativeLoopbackPageAdapter(lambda reference: raw,
        renderer=PageRenderer.PLAYWRIGHT_OFFLINE)
    native = NativeLoopbackPageAdapter(lambda reference: raw)
    invocation = browser.PrepareInvocation(Request())
    assert invocation.argv[1:4] == ("-I", "-m", "fuzzy1337.browser_page_worker"), (
        "Browser request did not bind its fixed isolated worker."
    )
    assert invocation.timeout_seconds == 9, "Browser process budget changed."
    assert browser.Descriptor.capabilities == (PAGE_BROWSER_CAPABILITY,), (
        "Browser descriptor inherited native execution permission."
    )
    assert native.Descriptor.capabilities == (PAGE_CAPTURE_CAPABILITY,), (
        "Default native capability metadata changed."
    )

    with pytest.raises(ValueError):
        browser.PrepareInvocation(Request(PAGE_CAPTURE_CAPABILITY))

    with pytest.raises(ValueError):
        native.PrepareInvocation(Request())

    with pytest.raises(PageCaptureRecordError):
        ParseRecord(raw, URL, KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)

    digest = hashlib.sha256(raw).hexdigest()
    report = AdapterReport(invocation, AdapterExecution(ExecutionState.SUCCEEDED, 0, 0.1),
        (EvidenceReference("stdout", "blobs/sha256/" + digest, digest,
                           "application/json", len(raw)),))
    result = browser.NormalizeReport(report)
    assert not result.findings and result.observations[0].kind == "http.synthetic-page-browser", (
        "Browser metrics became invented vulnerability findings or a native assessment."
    )


@pytest.mark.parametrize(("playwrightVersion", "chromiumVersion", "retained"), [
    (RELEASED_PLAYWRIGHT, RELEASED_CHROMIUM, True),
    (RELEASED_PLAYWRIGHT, CHROMIUM_VERSION, False),
    (PLAYWRIGHT_VERSION, RELEASED_CHROMIUM, False),
])
def test_OnlyRetainedNormalizationAcceptsTheExactReleasedEnginePair(
    playwrightVersion, chromiumVersion, retained,
):
    """Keep original v1 evidence readable without allowing its engine for a new acquisition."""

    record = BrowserRecord(playwright_version=playwrightVersion, chromium_version=chromiumVersion)
    raw = CanonicalRecord(record)

    with pytest.raises(PageCaptureRecordError):
        ParseBrowserRecord(raw, URL, KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)

    browser = NativeLoopbackPageAdapter(lambda reference: raw,
        renderer=PageRenderer.PLAYWRIGHT_OFFLINE)
    digest = hashlib.sha256(raw).hexdigest()
    report = AdapterReport(browser.PrepareInvocation(Request()),
        AdapterExecution(ExecutionState.SUCCEEDED, 0, 0.1),
        (EvidenceReference("stdout", "blobs/sha256/" + digest, digest,
                           "application/json", len(raw)),))

    if retained:
        observation = browser.NormalizeReport(report).observations[0]
        assert observation.attributes["playwright_version"] == playwrightVersion, (
            "Retained reports must preserve the actual Playwright identity."
        )
        assert observation.attributes["chromium_version"] == chromiumVersion, (
            "Retained reports must preserve the actual Chromium identity."
        )

    else:
        with pytest.raises(PageCaptureRecordError):
            browser.NormalizeReport(report)


@pytest.mark.parametrize("limit", [15, 15.999, 31, True, float("inf")])
def test_BrowserLimitsReserveReadinessCleanupAndSaveBeyondTheWorkerBudget(limit):
    """The new profile cannot use a native total deadline or omit bounded descendant cleanup."""

    with pytest.raises(ValueError):
        BrowserPageCaptureLimits(timeout_seconds=limit)


def test_BrowserLimitsAreExplicitAndNativeDefaultsAndCeilingStayUnchanged():
    """Renderer readiness/cleanup margin belongs only to the separately selected browser profile."""

    assert BrowserPageCaptureLimits().timeout_seconds == 18, "Browser default budget changed."
    assert BrowserPageCaptureLimits(timeout_seconds=16).timeout_seconds == 16, (
        "Exact browser minimum budget was refused."
    )
    assert PageCaptureLimits().timeout_seconds == 10, "Native default budget changed."

    with pytest.raises(ValueError):
        PageCaptureLimits(timeout_seconds=16)


@pytest.mark.parametrize("failure,error", [
    (ValueError("PRIVATE_ERROR"), "input"), (OSError("PRIVATE_ERROR"), "connection"),
    (socket.timeout("PRIVATE_ERROR"), "timeout"),
    (PageProtocolError("PRIVATE_ERROR"), "protocol"),
    (PageResponsePolicyError("PRIVATE_ERROR"), "response-policy"),
    (PageBodyPolicyError("PRIVATE_ERROR"), "body-policy"),
    (LocalExecutionError("PRIVATE_ERROR"), "renderer-unavailable"),
])
def test_ProbeRefusalNeverImportsOrStartsTheOptionalRenderer(monkeypatch, failure, error):
    """All native acquisition/privacy errors happen before any optional dependency or DOM work."""

    output = io.BytesIO()

    def Probe(*args):
        """Refuse the native acquisition before a source body has been proved."""

        raise failure

    def Render(*args):
        """Reject any attempt to acquire renderer authority from a failed native probe."""

        pytest.fail("A failed native probe reached the optional renderer.")

    monkeypatch.setattr(worker, "RequireLinuxOwnership", lambda: None)
    monkeypatch.setattr(worker, "Probe", Probe)
    monkeypatch.setattr(worker, "Render", Render)
    monkeypatch.setattr(worker, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=output)))
    status = worker.Main((URL, "2.0", BROWSER_FIXTURE_ID, "16384"))
    raw = output.getvalue()
    record = ParseBrowserRecord(raw, URL, KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)
    assert record == {"schema_version": 1, "renderer_profile": PAGE_BROWSER_PROFILE,
                      "error": error}, "Probe refusal gained invented source/DOM metadata."
    assert status != 0 and b"PRIVATE_ERROR" not in raw, "Failed probe leaked private diagnostics."


@pytest.mark.parametrize("failure,error", [
    (worker.BrowserRenderError("renderer-unavailable"), "renderer-unavailable"),
    (worker.BrowserRenderError("renderer-version"), "renderer-version"),
    (worker.BrowserRenderError("renderer-timeout"), "renderer-timeout"),
    (worker.BrowserRenderError("renderer-policy"), "renderer-policy"),
    (worker.BrowserRenderError("PRIVATE_ERROR"), "renderer"),
    (OSError("PRIVATE_ERROR"), "renderer"), (RuntimeError("PRIVATE_ERROR"), "renderer"),
])
def test_RendererFailureRetainsOnlyCompleteVerifiedNativeSourceWithoutDOMAssessment(
    monkeypatch, browser_runner, failure, error,
):
    """Real source custody can survive an unassessed render; an error cannot invent DOM facts."""

    output = io.BytesIO()
    calls = []

    def Probe(*args):
        """Return fixed independently validated source facts before any fake renderer failure."""

        calls.append("native-probe")

        return NativeRecord()

    async def Render(body, expected):
        """Fail after proving the unchanged native body reached this boundary exactly once."""

        assert calls == ["native-probe"] and body == BODY, "Renderer preceded source verification."
        assert expected == KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), "Body identity changed."
        calls.append("render-refusal")

        raise failure

    monkeypatch.setattr(worker, "RequireLinuxOwnership", lambda: None)
    monkeypatch.setattr(worker, "Probe", Probe)
    monkeypatch.setattr(worker, "Render", Render)
    monkeypatch.setattr(worker, "asyncio", SimpleNamespace(run=browser_runner.run))
    monkeypatch.setattr(worker, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=output)))
    status = worker.Main((URL, "2.0", BROWSER_FIXTURE_ID, "16384"))
    raw = output.getvalue()
    record = ParseBrowserRecord(raw, URL, KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)
    assert record == {**NativeRecord(), "renderer_profile": PAGE_BROWSER_PROFILE, "error": error,
                      "input_body_sha256": BODY_SHA256}, "Failure source custody was partial."
    assert status != 0 and b"PRIVATE_ERROR" not in raw and "dom_sha256" not in record, (
        "Failed renderer claimed completion or leaked private engine/DOM diagnostics."
    )


def test_UnavailableLinuxOwnershipRefusesBeforeTheNativeAcquisition(monkeypatch):
    """The worker cannot rely on merely having Playwright installed on an unsupported owner."""

    output = io.BytesIO()

    def Refuse():
        """Represent missing Linux primitives before the original approved GET."""

        raise LocalExecutionError("PRIVATE_KERNEL_ERROR")

    def Probe(*args):
        """Reject acquisition after missing ownership support."""

        pytest.fail("Missing descendant ownership still acquired a page.")

    monkeypatch.setattr(worker, "RequireLinuxOwnership", Refuse)
    monkeypatch.setattr(worker, "Probe", Probe)
    monkeypatch.setattr(worker, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=output)))
    assert worker.Main((URL, "2.0", BROWSER_FIXTURE_ID, "16384")) == 78, (
        "Missing Linux ownership did not fail closed before acquisition."
    )
    assert b"PRIVATE_KERNEL_ERROR" not in output.getvalue(), "Kernel diagnostics escaped."


@pytest.mark.parametrize("body", [b"arbitrary", bytearray(BODY), BODY[:-1], b"x" * 423])
def test_RenderBoundaryIndependentlyRefusesArbitraryBytesBeforeAnyOptionalImport(
    monkeypatch, browser_runner, body,
):
    """The internal helper cannot become an alternate arbitrary-content or code entry point."""

    def RefuseImport(*args):
        """Reject any optional dependency access before the exact catalog bytes have been proved."""

        pytest.fail("Unreviewed renderer bytes reached optional dependency discovery.")

    monkeypatch.setattr(worker, "metadata", SimpleNamespace(version=RefuseImport))
    monkeypatch.setattr(worker, "import_module", RefuseImport)

    with pytest.raises(worker.BrowserRenderError, match="renderer-policy"):
        browser_runner.run(worker.Render(body, KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID)))


@pytest.mark.parametrize(("mode", "exitCode", "error"), [
    ("version", 78, "renderer-version"),
    ("chromium-version", 78, "renderer-version"),
    ("missing-package", 78, "renderer-unavailable"),
    ("import", 78, "renderer-unavailable"),
    ("timeout", 124, "renderer-timeout"),
    ("extra-page", 1, "renderer-policy"),
    ("websocket", 1, "renderer-policy"),
    ("download", 1, "renderer-policy"),
    ("navigation", 1, "renderer-policy"),
    ("dom-type", 1, "renderer-policy"),
    ("dom-size", 1, "renderer-policy"),
    ("count", 1, "renderer"),
    ("stop", 1, "renderer"),
    ("api-launch-timeout", 124, "renderer-timeout"),
    ("api-content-timeout", 124, "renderer-timeout"),
])
def test_OfflineRendererErrorPathsPreserveFixedControlsAndNeverCompleteAnAssessment(
    tmp_path, monkeypatch, browser_runner, mode, exitCode, error,
):
    """Inject one renderer fault and require its exact refusal and retained source."""

    class ApiTimeout(Exception):
        """Model the API timeout independently from the builtin timeout."""

    output = io.BytesIO()
    callbacks = {}
    monotonic = Mock(return_value=10.0)
    http = SimpleNamespace(abort=AsyncMock())
    websocket = SimpleNamespace(close=AsyncMock())
    download = SimpleNamespace(cancel=AsyncMock())
    extraPage = SimpleNamespace(close=AsyncMock())
    diagnostic = "PRIVATE_ENGINE_DIAGNOSTIC"

    async def Intercept(name, pattern, callback):
        """Register an interception callback only for the full request scope."""

        assert pattern == "**/*", "Browser interception was narrowed."
        callbacks[name] = callback

    async def SetContent(body, *, wait_until, timeout):
        """Inject the selected response, navigation, or resource event after setup."""

        if mode == "api-content-timeout":
            raise ApiTimeout(diagnostic)

        await callbacks["route"](http)
        event = {"websocket": ("socket", websocket), "download": ("download", download)}.get(mode)

        if event is not None:
            name, resource = event
            await callbacks[name](resource)

        if mode == "navigation":
            page.url = "http://unexpected.invalid/"

    dom = {"dom-type": b"invalid-type", "dom-size": "x" * 262145}.get(mode, BODY.decode("utf-8"))
    locators = {selector: SimpleNamespace(count=AsyncMock(
        return_value=8193 if mode == "count" else 1,
    )) for selector in ("*", "a", "form", "input")}
    page = SimpleNamespace(url="about:blank", on=callbacks.__setitem__,
        set_content=AsyncMock(side_effect=SetContent), content=AsyncMock(return_value=dom),
        locator=Mock(side_effect=locators.__getitem__))

    async def NewPage():
        """Publish the primary page, advancing the fixed startup budget."""

        monotonic.return_value += 0.25
        await callbacks["page"](page)

        if mode == "extra-page":
            await callbacks["page"](extraPage)

        return page

    context = SimpleNamespace(on=callbacks.__setitem__, route=partial(Intercept, "route"),
        route_web_socket=partial(Intercept, "socket"), new_page=NewPage, pages=[page],
        set_default_timeout=Mock(), close=AsyncMock())
    browser = SimpleNamespace(
        version=RELEASED_CHROMIUM if mode == "chromium-version" else CHROMIUM_VERSION,
        new_context=AsyncMock(return_value=context), close=AsyncMock(),
    )
    launchFailure = {"timeout": TimeoutError(diagnostic),
                     "api-launch-timeout": ApiTimeout(diagnostic)}.get(mode)
    launch = AsyncMock(return_value=browser, side_effect=launchFailure)
    manager = SimpleNamespace(chromium=SimpleNamespace(launch=launch),
        stop=AsyncMock(side_effect=RuntimeError(diagnostic) if mode == "stop" else None))
    start = AsyncMock(return_value=manager)
    api = SimpleNamespace(TimeoutError=ApiTimeout,
        async_playwright=lambda: SimpleNamespace(start=start))
    version = Mock(return_value=RELEASED_PLAYWRIGHT if mode == "version" else PLAYWRIGHT_VERSION,
        side_effect=worker.metadata.PackageNotFoundError(diagnostic)
        if mode == "missing-package" else None)
    importEngine = Mock(return_value=api, side_effect=ImportError(diagnostic)
        if mode == "import" else None)

    monkeypatch.setattr(worker, "metadata", SimpleNamespace(version=version,
        PackageNotFoundError=worker.metadata.PackageNotFoundError))
    monkeypatch.setattr(worker, "import_module", importEngine)
    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=monotonic))
    monkeypatch.setattr(worker, "RequireLinuxOwnership", lambda: None)
    monkeypatch.setattr(worker, "Probe", lambda *args: NativeRecord())
    monkeypatch.setattr(worker, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=output)))
    selectedAsyncio = SimpleNamespace(**vars(asyncio))
    selectedAsyncio.run = browser_runner.run
    monkeypatch.setattr(worker, "asyncio", selectedAsyncio)
    status = worker.Main((URL, "2.0", BROWSER_FIXTURE_ID, "16384"))
    record = ParseBrowserRecord(output.getvalue(), URL,
                                KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), 16384)
    assert (status, record["error"]) == (exitCode, error) and "dom_sha256" not in record, (
        "The selected fault produced the wrong refusal or an assessed DOM."
    )
    assert record["body_sha256"] == BODY_SHA256 and b"PRIVATE_" not in output.getvalue(), (
        "Failure lost original source custody or exposed engine diagnostics."
    )

    version.assert_called_once_with("playwright")

    if mode in {"version", "missing-package"}:
        importEngine.assert_not_called()
    else:
        importEngine.assert_called_once_with("playwright.async_api")

    if mode in {"version", "missing-package", "import"}:
        start.assert_not_awaited()
        launch.assert_not_awaited()
        manager.stop.assert_not_awaited()
    else:
        start.assert_awaited_once_with()
        launch.assert_awaited_once_with(headless=True, timeout=6000)

        if mode == "stop":
            assert manager.stop.await_count >= 1, "Close failure path was untested."

        else:
            manager.stop.assert_awaited_once_with()

    if mode in {"version", "missing-package", "import", "chromium-version", "timeout",
                "api-launch-timeout"}:
        browser.new_context.assert_not_awaited()

        if mode == "chromium-version":
            browser.close.assert_awaited_once_with()

    else:
        browser.new_context.assert_awaited_once_with(offline=True, java_script_enabled=False,
            service_workers="block", accept_downloads=False)
        context.set_default_timeout.assert_called_once_with(6000)
        page.set_content.assert_awaited_once_with(BODY.decode("utf-8"), wait_until="load",
                                                timeout=5750)
        context.close.assert_awaited_once()
        browser.close.assert_awaited_once()

        if mode != "api-content-timeout":
            http.abort.assert_awaited_once_with(error_code="blockedbyclient")

    if mode == "websocket":
        websocket.close.assert_awaited_once_with()

    if mode == "download":
        download.cancel.assert_awaited_once_with()

    if mode == "extra-page":
        extraPage.close.assert_awaited_once_with(run_before_unload=False)

    if mode in ("api-launch-timeout", "api-content-timeout"):
        fixture = Fixture.Create(tmp_path / "workspace")
        provider = BrowserProvider(fixture)
        before = LocalModelStore(fixture.root).Open()
        result = replace(Result(output.getvalue()),
            execution=AdapterExecution(ExecutionState.FAILED, status, 0.1))

        async def Execute(*args, **options):
            """Pass only the actual timeout record through real job/evidence/model owners."""

            assert options["own_descendants"] is True, "API timeout lost strong ownership."

            return result

        monkeypatch.setattr(owned_process, "RequireLinuxOwnership", lambda: None)
        monkeypatch.setattr(GovernedLocalExecutor, "Execute", Execute)
        snapshot = RunJob(BrowserJob(fixture, provider), browser_runner)
        assert snapshot.state is JobState.FAILED and snapshot.failure is not None, (
            "API timeout became a completed browser/page assessment."
        )
        assert snapshot.failure.code is JobFailureCode.TIMEOUT, "API timeout lost TIMEOUT truth."
        assert LocalModelStore(fixture.root).Open() == before, "API timeout committed model state."
        records = tuple(artifact.evidence for artifact in snapshot.artifacts)
        assert {item.reference.role for item in records} == {"stdout", "response-body"}, (
            "API timeout lost complete verified native source custody."
        )

        for item in records:
            expected = BODY if item.reference.role == "response-body" else output.getvalue()
            assert LocalEvidenceStore(fixture.root / "evidence").Read(item.reference) == expected, (
                "API timeout changed original source/report evidence."
            )
            assert item.provenance.tool_version is None, "API timeout invented an engine version."


def BrowserProvider(fixture, *, clock=lambda: NOW):
    """Select separate browser permission, limit type and reviewed body over real owners."""

    policy = replace(fixture.policy, permissions=(CapabilityPermission(PAGE_BROWSER_CAPABILITY,
        "native.loopback-page", ImpactLevel.SAFE),))

    return LocalPageCaptureProvider(fixture.root, fixture.source,
        KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), "local", policy,
        renderer=PageRenderer.PLAYWRIGHT_OFFLINE, limits=BrowserPageCaptureLimits(), clock=clock)


def BrowserJob(fixture, provider, *, timeout=20):
    """Use the real job/evidence owner with the browser's explicit cleanup/custody margin."""

    return ScanJob(JobSpec("job:browser-unit", "synthetic", "scope:local", "owner:test",
        "native.loopback-page", timeout), provider,
        evidence_store=LocalEvidenceStore(fixture.root / "evidence"))


@pytest.mark.parametrize("renderer,limits", [
    (PageRenderer.NATIVE, BrowserPageCaptureLimits()),
    (PageRenderer.PLAYWRIGHT_OFFLINE, PageCaptureLimits()),
    ("playwright-chromium-offline.v1", BrowserPageCaptureLimits()),
])
def test_ProviderRejectsMismatchedRendererLimitsBeforeAnyAcquisition(tmp_path, renderer, limits):
    """Raw strings/native budgets cannot select unbounded or implicit browser execution."""

    fixture = Fixture.Create(tmp_path / "workspace")

    with pytest.raises(ValueError):
        LocalPageCaptureProvider(fixture.root, fixture.source,
            KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), "local", fixture.policy,
            renderer=renderer, limits=limits)


@pytest.mark.parametrize("mode", ["owner", "job-budget", "permission"])
def test_BrowserPreflightRefusesBeforeNativeAcquisitionOrAnyWorker(
    tmp_path, monkeypatch, browser_runner, mode,
):
    """Missing ownership, cleanup margin or separate permission cannot start the original GET."""

    fixture = Fixture.Create(tmp_path / "workspace")
    provider = BrowserProvider(fixture)
    before = LocalModelStore(fixture.root).Open()

    def RequireOwner():
        """Model only the Linux capability check and never inspect other test processes."""

        if mode == "owner":
            raise LocalExecutionError("PRIVATE_OWNERSHIP_DIAGNOSTIC")

        if mode == "job-budget":
            pytest.fail("Insufficient job budget reached process ownership setup.")

    async def Execute(*args, **kwargs):
        """Refuse any worker/acquisition after preflight should already have denied it."""

        pytest.fail("Denied browser preflight reached an execution worker.")

    if mode == "permission":
        provider = LocalPageCaptureProvider(fixture.root, fixture.source,
            KnownSyntheticHtmlBody(BROWSER_FIXTURE_ID), "local", fixture.policy,
            renderer=PageRenderer.PLAYWRIGHT_OFFLINE, limits=BrowserPageCaptureLimits())

    monkeypatch.setattr(owned_process, "RequireLinuxOwnership", RequireOwner)
    monkeypatch.setattr(GovernedLocalExecutor, "Execute", Execute)
    job = BrowserJob(fixture, provider, timeout=18 if mode == "job-budget" else 20)
    snapshot = RunJob(job, browser_runner)
    assert snapshot.state is JobState.FAILED and snapshot.failure is not None, (
        "Refused browser preflight did not fail the owning job."
    )
    assert snapshot.failure.code is (JobFailureCode.AUTHORIZATION if mode == "permission"
                                     else JobFailureCode.PROVIDER), "Wrong preflight failure class."
    assert not snapshot.artifacts and LocalModelStore(fixture.root).Open() == before, (
        "Refused preflight acquired evidence or modified canonical state."
    )


@pytest.mark.parametrize("body,error", [(False, "renderer-unavailable"), (True, "renderer"),
                                       (True, "renderer-timeout")])
def test_FailedRendererRetainsVerifiedSourceCustodyWithoutFrontierOrModel(
    tmp_path, monkeypatch, browser_runner, body, error,
):
    """Only error seams are faked; real job/evidence/model owners remain active."""

    fixture = Fixture.Create(tmp_path / "workspace")
    provider = BrowserProvider(fixture)
    before = LocalModelStore(fixture.root).Open()
    record = {"schema_version": 1, "renderer_profile": PAGE_BROWSER_PROFILE, "error": error}

    if body:
        record.update(NativeRecord(), input_body_sha256=BODY_SHA256)

    raw = CanonicalRecord(record)
    result = replace(Result(raw), execution=AdapterExecution(ExecutionState.FAILED,
        124 if error == "renderer-timeout" else 78 if not body else 1, 0.1))

    async def Execute(self, request, **options):
        """Return a failed renderer and assert current source authority plus strong ownership."""

        assert options["own_descendants"] is True, "Browser worker lost descendant ownership."
        assert request.capability.identifier == PAGE_BROWSER_CAPABILITY, (
            "Browser execution reused native permission."
        )
        assert options["context_provider"]().target == provider._target, (
            "Browser launch did not reread the exact source authority."
        )

        return result

    monkeypatch.setattr(owned_process, "RequireLinuxOwnership", lambda: None)
    monkeypatch.setattr(GovernedLocalExecutor, "Execute", Execute)
    snapshot = RunJob(BrowserJob(fixture, provider), browser_runner)
    assert snapshot.state is JobState.FAILED and snapshot.failure is not None, (
        "A failed renderer became completed browser/page work."
    )
    assert snapshot.failure.code is (JobFailureCode.TIMEOUT if error == "renderer-timeout"
                                     else JobFailureCode.PROVIDER), "Wrong renderer failure class."
    assert LocalModelStore(fixture.root).Open() == before, "Failed render committed model state."
    records = tuple(artifact.evidence for artifact in snapshot.artifacts)
    assert {item.reference.role for item in records} == ({"stdout", "response-body"} if body
                                                        else {"stdout"}), (
        "Failure evidence lost complete source custody or invented an unverified body."
    )
    store = LocalEvidenceStore(fixture.root / "evidence")

    for item in records:
        expected = BODY if item.reference.role == "response-body" else raw
        assert store.Read(item.reference) == expected, (
            "Failure evidence changed original verified source bytes."
        )
        assert item.provenance.tool_version is None, "Failed render invented an engine version."


def test_BrowserGrantMustStillBeCurrentAfterAllEvidenceAndModelComposition(
    tmp_path, monkeypatch, browser_runner,
):
    """Post-render grant expiry retains raw custody but cannot become a canonical completed page."""

    fixture = Fixture.Create(tmp_path / "workspace")
    clock = [NOW]
    provider = BrowserProvider(fixture, clock=lambda: clock[0])
    before = LocalModelStore(fixture.root).Open()

    async def Execute(*args, **options):
        """Supply fixed report bytes only for this deterministic final-authority denial path."""

        return Result(CanonicalRecord(BrowserRecord()))

    project = provider_module.ProjectCapturedWebFrontier

    def Project(*args, **kwargs):
        """Advance the current clock after all source-body/frontier interpretation has finished."""

        result = project(*args, **kwargs)
        clock[0] = NOW + timedelta(days=1)

        return result

    monkeypatch.setattr(owned_process, "RequireLinuxOwnership", lambda: None)
    monkeypatch.setattr(GovernedLocalExecutor, "Execute", Execute)
    monkeypatch.setattr(provider_module, "ProjectCapturedWebFrontier", Project)
    snapshot = RunJob(BrowserJob(fixture, provider), browser_runner)
    assert snapshot.state is JobState.FAILED and snapshot.failure is not None, (
        "Expired browser authority became completed canonical page work."
    )
    assert snapshot.failure.code is JobFailureCode.AUTHORIZATION, "Grant expiry lost authority."
    assert len(snapshot.artifacts) == 2 and LocalModelStore(fixture.root).Open() == before, (
        "Expiry lost original evidence or committed model state under an expired grant."
    )
