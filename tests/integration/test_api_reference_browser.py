# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise and capture the generated API reference in an actual offline Chrome session."""

from __future__ import annotations

import os
from collections.abc import Iterator
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING
from urllib.parse import urljoin

import pytest

if TYPE_CHECKING:
    from playwright.sync_api import Browser, Page, Route

pytestmark = pytest.mark.skipif(
    os.environ.get("FUZZY1337_RUN_API_REFERENCE_BROWSER") != "1",
    reason="Interactive API reference evidence requires the explicit checkpoint",
)
OUTPUT = Path("_build/docs/api-reference-browser")
WORKSPACE_ROUTE = "api/fuzzy1337.workspace/"
SYMBOL = "fuzzy1337.workspace.LocalWorkspaceStore.Open"
PALETTES = {
    "slate": {"page": "rgb(7, 9, 13)", "highlight": "rgb(32, 51, 63)"},
    "default": {"page": "rgb(244, 248, 250)", "highlight": "rgb(211, 234, 241)"},
}


@pytest.fixture(scope="module", name="referenceChrome")
def ReferenceChrome() -> Iterator[Browser]:
    """Require the runner's real Chrome installation for the explicit documentation checkpoint."""

    from playwright.sync_api import sync_playwright

    with sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome", args=[
            "--disable-background-networking", "--no-proxy-server",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        ], timeout=15000)
        OUTPUT.mkdir(parents=True, exist_ok=True)
        (OUTPUT / "browser-version.txt").write_text(browser.version + "\n", encoding="utf-8")

        try:
            yield browser

        finally:
            browser.close()


@pytest.fixture(scope="module", name="referenceOrigin")
def ReferenceOrigin() -> Iterator[str]:
    """Serve generated API files through an ephemeral loopback-only static server."""

    siteRoot = Path("_build/api-reference").resolve(strict=True)
    assert siteRoot.is_dir() and not any(item.is_symlink() for item in siteRoot.rglob("*")), (
        "The loopback server requires the generated API tree without symlinks"
    )
    handler = partial(SimpleHTTPRequestHandler, directory=siteRoot)

    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()

        try:
            yield f"http://127.0.0.1:{server.server_port}"

        finally:
            server.shutdown()
            worker.join(timeout=5)


def SelectPalette(page: Page, scheme: str) -> None:
    """Choose a theme through Material's keyboard control and verify the applied palette."""

    from playwright.sync_api import expect

    controls = page.locator('[data-md-component="palette"]')
    expect(controls.locator("label:visible")).to_have_count(1)
    body = page.locator("body")
    selected = body.get_attribute("data-md-color-scheme")
    assert selected in PALETTES, f"The theme control selected an unexpected palette {selected!r}"

    if selected != scheme:
        controls.locator(f'input[data-md-color-scheme="{selected}"]').press("Enter")

    expect(body).to_have_attribute("data-md-color-scheme", scheme)
    expect(body).to_have_css("background-color", PALETTES[scheme]["page"])


def CheckViewport(page: Page, width: int) -> None:
    """Require a loaded local brand stylesheet and a page that fits the requested width."""

    assert page.evaluate("""width => {
        const root = document.documentElement;
        return window.innerWidth === width && root.scrollWidth === root.clientWidth &&
            [...document.styleSheets].some(sheet =>
                sheet.href?.endsWith('/assets/stylesheets/1337.css') && sheet.cssRules.length);
    }""", width), f"The API page overflowed or did not load its stylesheet at width {width}"


def CheckKeyboardSearch(page: Page, highlight: str, origin: str) -> None:
    """Open search by keyboard and activate a real result against the local search index."""

    from playwright.sync_api import expect

    page.keyboard.press("s")
    query = page.locator('[data-md-component="search-query"]')
    expect(query).to_be_focused()
    page.keyboard.type("workspace")
    workspace = page.locator(f'.md-search-result__link[href*="{WORKSPACE_ROUTE}"]').first
    expect(workspace).to_be_visible()
    expect(page.locator(".md-search-result__meta")).to_have_css("background-color", highlight)
    page.keyboard.press("ArrowDown")
    result = page.locator(".md-search-result__link:focus")
    expect(result).to_have_count(1)
    destination = urljoin(page.url, result.get_attribute("href") or "")
    assert destination.startswith(f"{origin}/") and destination != page.url, (
        "Search keyboard navigation must select a different page or anchor within the local site"
    )
    page.keyboard.press("Enter")
    expect(page).to_have_url(destination)


def CheckMobileDrawer(page: Page, highlight: str) -> None:
    """Open the narrow drawer and verify the nested navigation title's visible background."""

    from playwright.sync_api import expect

    page.locator('header label[for="__drawer"]').click()
    nested = page.locator(".md-nav--primary .md-nav__item--nested").first
    nested.locator(":scope > label.md-nav__link").click()
    title = nested.locator(":scope > nav > label.md-nav__title")
    expect(title).to_be_in_viewport()
    expect(title).to_have_css("background-color", highlight)


@pytest.mark.timeout(50)
@pytest.mark.parametrize("locale", ("en", "ru", "zh-cn"))
@pytest.mark.parametrize("scheme", ("slate", "default"), ids=("dark", "light"))
@pytest.mark.parametrize(("width", "height"), ((1440, 900), (360, 800)), ids=("desktop", "mobile"))
def test_ApiReferenceBrowserEvidence(
    referenceChrome: Browser, referenceOrigin: str, locale: str, scheme: str,
    width: int, height: int,
) -> None:
    """Verify keyboard controls, responsive layout, search and symbol links in both themes."""

    from playwright.sync_api import expect

    def RouteLocal(route: Route) -> None:
        """Abort any request outside the one generated-file loopback origin before egress."""

        if route.request.url.startswith(f"{referenceOrigin}/"):
            route.continue_()

        else:
            route.abort()

    home = f"{referenceOrigin}/{locale}/"
    prefix = f"{locale}-{scheme}-{width}"
    highlight = PALETTES[scheme]["highlight"]

    with referenceChrome.new_context(
        viewport={"width": width, "height": height}, device_scale_factor=1, service_workers="block",
    ) as context:
        context.set_default_timeout(5000)
        context.set_default_navigation_timeout(10000)
        context.route("**/*", RouteLocal)
        page = context.new_page()
        page.goto(home)
        SelectPalette(page, scheme)
        CheckViewport(page, width)
        page.screenshot(path=OUTPUT / f"{prefix}-landing.png", animations="disabled")

        page.reload()
        expect(page.locator("body")).to_have_attribute("data-md-color-scheme", scheme)
        page.keyboard.press("Tab")
        skipLink = page.locator(".md-skip")
        expect(skipLink).to_be_focused()
        expect(skipLink).to_have_css("outline-width", "2px")
        fragment = skipLink.get_attribute("href")
        assert fragment and fragment.startswith("#"), "Skip link must reference a local anchor"
        page.keyboard.press("Enter")
        expect(page).to_have_url(home + fragment)
        CheckKeyboardSearch(page, highlight, referenceOrigin)

        if width == 360:
            page.goto(home)
            CheckMobileDrawer(page, highlight)

        deepLink = f"{home}{WORKSPACE_ROUTE}#{SYMBOL}"
        page.goto(deepLink)
        SelectPalette(page, scheme)
        CheckViewport(page, width)
        expect(page).to_have_url(deepLink)
        expect(page.locator(f'[id="{SYMBOL}"]')).to_be_in_viewport()
        page.screenshot(path=OUTPUT / f"{prefix}-workspace-open.png", animations="disabled")

        page.locator(".md-select button").press("Tab")
        language = page.locator('.md-select__link[hreflang="en"]')
        expect(language).to_be_focused()
        expect(language).to_have_css("background-color", highlight)
        expect(language).to_have_attribute(
            "href", f"https://fuzzy-technologies.github.io/1337/api/latest/en/{WORKSPACE_ROUTE}#{SYMBOL}",
        )
