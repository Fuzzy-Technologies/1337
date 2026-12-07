# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Replay closed QA actions in the owned Chromium process and retain redacted observations."""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import sys
import time
from dataclasses import dataclass, field
from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from fuzzy1337.adapters.page_capture import CHROMIUM_VERSION, PLAYWRIGHT_VERSION
from fuzzy1337.browser_journey import (
    LOOPBACK,
    MAX_REQUESTS,
    MEDIA,
    PEER_CREDENTIALS,
    RESPONSE_MEDIA,
    SESSION_SOCKET,
    USER,
    BrowserJourneyError,
    Encode,
    RequestShape,
    SelectAction,
)
from fuzzy1337.journeys import JourneyAssertionKind, JourneyOperation, JourneyScenario, JourneyStep
from fuzzy1337.policy import UtcNow
from fuzzy1337.scope import ScopeSnapshot, Target, TargetKind


# Playwright stores callback wrappers on the instance that owns a bound method.
@dataclass
class Replay:
    """Track only the one permitted action request and redacted finite observations."""

    origin: str
    scope: ScopeSnapshot
    scenario: JourneyScenario
    passphrase: str
    deadline: float
    pending: RequestShape | None = None
    stepId: str = ""
    completed: int = 0
    policyRefusals: int = 0
    lastRequestAt: float | None = None
    observations: list[dict[str, object]] = field(default_factory=list)
    requestResult: asyncio.Event = field(default_factory=asyncio.Event)

    def RemainingMilliseconds(self) -> int:
        """Provide a positive timeout from the original deadline, never a new timeout.

        Returns:
            A positive timeout in milliseconds derived from the remaining budget.
        """

        remaining = self.deadline - time.monotonic()

        if remaining <= 0:
            raise TimeoutError

        return max(1, int(remaining * 1000))

    def Refuse(self) -> None:
        """Count an unauthorized browser action within the record's finite bounds."""

        self.policyRefusals = min(self.policyRefusals + 1, MAX_REQUESTS + 1)
        self.requestResult.set()

    async def RouteRequest(self, route: Any) -> None:
        """Permit only the request bound to the current step, with a fresh exact scope check.

        Args:
            route: Browser route for the observed request.
        """

        request = route.request
        shape = self.pending

        if shape is None or request.url != self.origin + shape.path or (
            request.method != shape.method or request.resource_type != shape.resource
            or len(self.observations) >= self.scenario.workload.max_requests
        ):
            self.Refuse()

            await route.abort()

            return

        self.pending = None
        delay = 1 / self.scenario.workload.requests_per_second

        if self.lastRequestAt is not None:
            wait = self.lastRequestAt + delay - time.monotonic()

            if wait > 0:
                await asyncio.sleep(wait)

        media = await request.header_value("content-type")

        if (media or "").split(";", 1)[0] != MEDIA.get(shape.bodyKind, "") or not (
            self.scope.Check(Target(TargetKind.URL, request.url), at=UtcNow()).Allowed()
        ):
            self.Refuse()

            await route.abort()

            return

        self.lastRequestAt = time.monotonic()
        response = await route.fetch(max_redirects=0, max_retries=0,
                                     timeout=self.RemainingMilliseconds())

        try:
            responseMedia = response.headers.get("content-type", "").split(";", 1)[0]

            if 300 <= response.status <= 399 or responseMedia not in RESPONSE_MEDIA:
                self.Refuse()

                await route.abort()

                return

            self.observations.append({
                "step_id": self.stepId, "path": shape.path, "method": shape.method,
                "status": response.status, "resource": shape.resource,
                "request_kind": shape.bodyKind, "response_media": responseMedia,
            })

            await route.fulfill(response=response)
            self.requestResult.set()

        finally:
            await response.dispose()

    async def RefuseSocket(self, route: Any) -> None:
        """Close unexpected sockets without opening an upstream connection.

        Args:
            route: Browser route for the unexpected socket.
        """

        self.Refuse()

        await route.close()

    async def RefuseDownload(self, download: Any) -> None:
        """Reject unexpected downloads without retaining their names or bytes.

        Args:
            download: Download event from the browser.
        """

        self.Refuse()

        await download.cancel()

    async def RefusePopup(self, page: Any) -> None:
        """Close unexpected pages without granting them an action or destination.

        Args:
            page: Unexpected page reported by the browser.
        """

        self.Refuse()

        await page.close(run_before_unload=False)

    async def RunStep(self, page: Any, step: JourneyStep, expect: Any) -> None:
        """Replay a reviewed action and verify the operator's literal assertions.

        Args:
            page: Page owned by the current QA context.
            step: Previously reviewed step for this page.
            expect: Browser assertion function.
        """

        action = SelectAction(step, self.origin)
        before = len(self.observations)
        self.stepId, self.pending = step.step_id, action.request
        self.requestResult.clear()
        timeout = self.RemainingMilliseconds()

        if step.operation is JourneyOperation.NAVIGATE:
            await page.goto(step.target.value, timeout=timeout, wait_until="load")

        else:
            if page.url != step.target.value or step.selector is None:
                raise BrowserJourneyError("assertion")

            locator = page.locator(step.selector)

            if step.operation is JourneyOperation.FILL:
                await locator.fill(USER if action.dataKey == "user" else self.passphrase,
                                   timeout=timeout)

            else:
                await locator.click(timeout=timeout)

        if action.request is not None:
            await asyncio.wait_for(self.requestResult.wait(),
                                   self.RemainingMilliseconds() / 1000)

        for assertion in step.assertions:
            timeout = self.RemainingMilliseconds()

            if assertion.kind is JourneyAssertionKind.HTTP_STATUS:
                if len(self.observations) != before + 1 or (
                    self.observations[-1]["status"] != assertion.expected
                ):
                    raise BrowserJourneyError("assertion")

            elif isinstance(assertion.expected, str):
                if assertion.kind is JourneyAssertionKind.ELEMENT_PRESENT:
                    loc = page.locator(assertion.expected)

                    await loc.wait_for(state="visible", timeout=timeout)

                else:
                    await expect(page.locator("body")).to_contain_text(assertion.expected,
                                                                       timeout=timeout)

        if self.pending is not None:
            raise BrowserJourneyError("assertion")

        if step.think_time_ms:
            await asyncio.sleep(step.think_time_ms / 1000)

        self.completed += 1


async def Execute(replay: Replay) -> str:
    """Run one isolated browser context with closed process and network semantics.

    Args:
        replay: Reviewed replay and its current state.

    Returns:
        The terminal outcome category for the QA run.
    """

    try:
        api = import_module("playwright.async_api")

        if version("playwright") != PLAYWRIGHT_VERSION:
            return "engine"

    except (ImportError, PackageNotFoundError):
        return "engine"

    try:
        async with asyncio.timeout_at(asyncio.get_running_loop().time()
                                      + replay.RemainingMilliseconds() / 1000):
            async with api.async_playwright() as manager:
                browser = await manager.chromium.launch(
                    args=["--disable-background-networking", "--no-proxy-server"],
                    timeout=replay.RemainingMilliseconds(),
                )

                try:
                    if browser.version != CHROMIUM_VERSION:
                        raise BrowserJourneyError("engine")

                    context = await browser.new_context(
                        java_script_enabled=True, service_workers="block", accept_downloads=False,
                    )

                    try:
                        await context.route("**/*", replay.RouteRequest)
                        await context.route_web_socket("**/*", replay.RefuseSocket)
                        page = await context.new_page()
                        context.on("page", replay.RefusePopup)
                        page.on("download", replay.RefuseDownload)

                        for step in replay.scenario.steps:
                            await replay.RunStep(page, step, api.expect)

                            if replay.policyRefusals:
                                return "policy"

                    finally:
                        await context.close()

                finally:
                    await browser.close()

    except TimeoutError:
        return "policy" if replay.policyRefusals else "deadline"

    except (BrowserJourneyError, AssertionError, api.Error) as error:
        if replay.policyRefusals:
            return "policy"

        return str(error) if isinstance(error, BrowserJourneyError) else "assertion"

    return "completed"


def ReadSessionPassphrase() -> str:
    """Receive one bounded fixture credential from the owner's private local channel.

    Returns:
        Transient fixture value received by the worker.
    """

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(SESSION_SOCKET)
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                            PEER_CREDENTIALS.size)
        _, uid, _ = PEER_CREDENTIALS.unpack(credentials)

        if uid != os.getuid():
            raise BrowserJourneyError("session-channel")

        with connection.makefile("rb") as stream:
            frame = stream.readline(66)

    if re.fullmatch(rb"[A-Za-z0-9_-]{1,64}\n", frame) is None:
        raise BrowserJourneyError("session-channel")

    return frame[:-1].decode("ascii")


def Main() -> int:
    """Read the private invocation and emit only a finite response metadata document.

    Returns:
        Worker exit status indicating completion or failure.
    """

    try:
        with Path("worker.json").open("rb") as source:
            config = json.loads(source.read(96 * 1024))

        if type(config) is not dict or set(config) != {"origin", "scope", "scenario"}:
            return 2

        scenario = JourneyScenario.FromDict(config["scenario"])
        scope = ScopeSnapshot.FromDict(config["scope"])
        origin = config["origin"]

        if not origin.startswith(f"http://{LOOPBACK}:") or not origin.split(":")[-1].isdigit():
            return 2

        timeout = scenario.workload.max_duration_seconds
        replay = Replay(origin, scope, scenario, ReadSessionPassphrase(),
                        time.monotonic() + timeout - 1)
        outcome = asyncio.run(Execute(replay))
        sys.stdout.buffer.write(Encode({
            "outcome": outcome, "completed_steps": replay.completed,
            "requests": replay.observations, "policy_refusals": replay.policyRefusals,
        }))

    except (ValueError, KeyError, TypeError, OSError, AttributeError):
        return 2

    return 0 if outcome == "completed" else 4


if __name__ == "__main__":
    raise SystemExit(Main())
