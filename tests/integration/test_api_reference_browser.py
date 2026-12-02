# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise and capture the generated API reference in an actual offline Chrome session."""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Iterator
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import TYPE_CHECKING

import pytest

from tools.build_api_reference import ReadApprovedTranslations, ReadManifest

if TYPE_CHECKING:
    from playwright.sync_api import Browser, Locator, Page, Route

pytestmark = pytest.mark.skipif(
    os.environ.get("FUZZY1337_RUN_API_REFERENCE_BROWSER") != "1",
    reason="Interactive API reference evidence requires the explicit checkpoint",
)
OUTPUT = Path("_build/docs/api-reference-browser")
PREVIEW_MOUNT = "preview/1337/api/latest"
WORKSPACE_ROUTE = "api/fuzzy1337.workspace/"
REPORTING_ROUTE = "api/fuzzy1337.reporting/"
REPORTING_SOURCE = Path("api/fuzzy1337.reporting.md")
SYMBOL = "fuzzy1337.workspace.LocalWorkspaceStore.Open"
CHINESE_FONT = "Noto Sans CJK SC"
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
    """Serve the generated API tree at a nested mount without request rewriting."""

    siteRoot = Path("_build/api-reference").resolve(strict=True)
    assert siteRoot.is_dir() and not any(item.is_symlink() for item in siteRoot.rglob("*")), (
        "The loopback server requires the generated API tree without symlinks"
    )
    with TemporaryDirectory(prefix="api-reference-preview-") as temporary:
        preview = Path(temporary)
        shutil.copytree(siteRoot, preview / PREVIEW_MOUNT)
        handler = partial(SimpleHTTPRequestHandler, directory=preview)

        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()

            try:
                yield f"http://127.0.0.1:{server.server_port}"

            finally:
                server.shutdown()
                worker.join(timeout=5)


@pytest.fixture(scope="module", name="reportSources")
def ReportSources() -> tuple[str, dict[str, str]]:
    """Read the canonical report topic and its currently approved translations."""

    root = Path(__file__).resolve().parents[2]
    manifest = ReadManifest(root)
    approved = ReadApprovedTranslations(root, manifest).pages
    canonical = (root / manifest["contentRoot"] / "en" / REPORTING_SOURCE).read_text(
        encoding="utf-8",
    )
    localized = {
        locale: pages[REPORTING_SOURCE]
        for locale, pages in approved.items() if REPORTING_SOURCE in pages
    }

    return canonical, localized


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


def CheckKeyboardSearch(page: Page, highlight: str, destination: str) -> None:
    """Open search by keyboard and activate a real result against the local search index."""

    from playwright.sync_api import expect

    assert "#" not in page.url, "Open search before invoking any anchor navigation"
    page.keyboard.press("s")
    query = page.locator('[data-md-component="search-query"]')
    expect(query).to_be_focused()
    expect(page.locator('[data-md-toggle="search"]')).to_be_checked()
    page.keyboard.type("workspace")
    expect(query).to_have_value("workspace")
    match = f'.md-search-result__link[href^="{destination}"]:visible'
    expect(page.locator(match).first).to_be_visible()
    expect(page.locator(".md-search-result__meta")).to_have_css("background-color", highlight)
    focused = page.locator(f"{match}:focus")

    for _ in range(10):
        page.keyboard.press("ArrowDown")

        if focused.count():
            break

    expect(focused).to_be_focused()
    expect(focused).to_be_in_viewport()
    selected = focused.get_attribute("href")
    assert selected and (selected == destination or selected.startswith(f"{destination}#")), (
        "The focused search result must point to the workspace module or one of its anchors"
    )
    page.keyboard.press("Enter")
    expect(page).to_have_url(selected)


def CheckKeyboardSkipLink(page: Page) -> None:
    """Reach the main content through the first keyboard focus stop."""

    from playwright.sync_api import expect

    page.keyboard.press("Tab")
    skipLink = page.locator(".md-skip")
    expect(skipLink).to_be_focused()
    expect(skipLink).to_have_css("outline-width", "2px")
    fragment = skipLink.get_attribute("href")
    assert fragment and fragment.startswith("#"), "Skip link must reference a local anchor"
    destination = page.url + fragment
    page.keyboard.press("Enter")
    expect(page).to_have_url(destination)


def FocusReferenceControl(page: Page, control: Locator, key: str = "Tab") -> None:
    """Reach a reference control through tab order and verify its visible focus."""

    from playwright.sync_api import expect

    focused = control.and_(page.locator(":focus-visible"))

    for _ in range(12):
        page.keyboard.press(key)

        if focused.count():
            break

    expect(focused).to_be_focused()
    expect(focused).to_be_in_viewport()
    expect(focused).to_have_css("opacity", "1")
    expect(focused).to_have_css("outline-width", "2px")


def FollowReferenceFragment(page: Page, href: str, destination: str, key: str = "Tab") -> None:
    """Activate a content link through the keyboard and verify its visible destination."""

    from playwright.sync_api import expect

    FocusReferenceControl(page, page.locator(f'.md-content a[href="{href}"]'), key)
    page.keyboard.press("Enter")
    expect(page).to_have_url(destination)
    target = page.locator(".md-content :target")
    expect(target).to_have_attribute("id", destination.rsplit("#", 1)[1])
    expect(target).to_be_in_viewport()


def CheckSavedModelSections(page: Page, home: str, scheme: str, width: int) -> None:
    """Traverse the saved-model and reporting reference sections on the narrow viewport."""

    from playwright.sync_api import expect

    model = f"{home}api/fuzzy1337.model/"
    reporting = f"{home}api/fuzzy1337.reporting/"
    reportSection = "#inspect-a-saved-model-revision"
    modelSymbol = "#fuzzy1337.model.LocalModelStore.Open"
    body = page.locator("body")
    page.goto(model)
    expect(body).to_have_attribute("data-md-color-scheme", scheme)
    CheckViewport(page, width)
    CheckKeyboardSkipLink(page)
    FollowReferenceFragment(page, "#open-a-saved-model", model + "#open-a-saved-model")
    FollowReferenceFragment(
        page, "../fuzzy1337.reporting/" + reportSection, reporting + reportSection,
    )
    expect(body).to_have_attribute("data-md-color-scheme", scheme)
    CheckViewport(page, width)

    example = page.locator(".md-content .highlight pre > code").filter(
        has_text="snapshot = ReportSnapshot(",
    )
    FocusReferenceControl(page, example)
    initialScroll = example.evaluate("code => code.scrollLeft")
    page.keyboard.press("ArrowRight")
    page.wait_for_function(
        "offset => document.activeElement.scrollLeft > offset", arg=initialScroll,
    )
    expect(example).to_be_focused()

    FollowReferenceFragment(page, "#verify-linked-evidence", reporting + "#verify-linked-evidence")
    FollowReferenceFragment(
        page, "../fuzzy1337.model/" + modelSymbol, model + modelSymbol, "Shift+Tab",
    )


def CheckReportLanguageSwitch(
    page: Page, latest: str, locale: str, scheme: str, width: int,
    reportSources: tuple[str, dict[str, str]],
) -> None:
    """Follow a native keyboard language link and verify the loaded report section and locale."""

    from playwright.sync_api import expect

    destinations = {"en": ("ru", "zh-cn"), "ru": ("zh-cn", "en"), "zh-cn": ("en", "ru")}

    if width == 360:
        targetLocale = destinations[locale][0]
        fragment = "inspect-a-saved-model-revision"

    else:
        targetLocale = destinations[locale][1]
        fragment = "verify-linked-evidence"

    canonical, localized = reportSources
    source = localized.get(targetLocale, canonical)
    heading = re.search(rf"^## (.+?) +\{{ *#{fragment} *\}} *$", source, re.MULTILINE)
    assert heading, f"The {targetLocale} source must keep the stable {fragment} section"
    language = "zh-CN" if targetLocale == "zh-cn" else targetLocale
    targetLanguage = "zh" if targetLocale == "zh-cn" else targetLocale
    destination = f"{latest}{targetLocale}/{REPORTING_ROUTE}#{fragment}"
    page.goto(f"{latest}{locale}/{REPORTING_ROUTE}#{fragment}")
    # A deep link starts the browser's tab order at the anchored content.
    page.locator(".md-select button").focus()
    alternate = page.locator(f'.md-select__link[hreflang="{language}"]')
    FocusReferenceControl(page, alternate)
    expect(alternate).to_have_css("background-color", PALETTES[scheme]["highlight"])
    page.keyboard.press("Enter")
    expect(page).to_have_url(destination)
    expect(page.locator("html")).to_have_attribute("lang", targetLanguage)
    expect(page.locator('.md-select__link[aria-current="page"]')).to_have_attribute(
        "hreflang", language,
    )
    CheckViewport(page, width)
    target = page.locator(f'.md-content h2:target[id="{fragment}"]')
    expect(target).to_contain_text(heading[1])
    expect(target).to_be_in_viewport()
    notice = page.locator(".md-content .admonition.note").filter(
        has=page.get_by_text("English fallback", exact=True),
    )

    if targetLocale != "en" and targetLocale not in localized:
        expect(notice).to_be_visible()
        characters = r"[\u0400-\u04ff]" if targetLocale == "ru" else r"[\u4e00-\u9fff]"
        expect(notice).to_contain_text(re.compile(characters))

    else:
        expect(notice).to_have_count(0)


def CheckMobileDrawer(page: Page, highlight: str) -> None:
    """Open the narrow drawer and verify the nested navigation title's visible background."""

    from playwright.sync_api import expect

    page.locator('header label[for="__drawer"]').click()
    nested = page.locator(".md-nav--primary .md-nav__item--nested").first
    nested.locator(":scope > label.md-nav__link").click()
    title = nested.locator(":scope > nav > label.md-nav__title")
    expect(title).to_be_in_viewport()
    expect(title).to_have_css("background-color", highlight)


def CheckChineseGlyphs(page: Page, prefix: str) -> None:
    """Prove that the visible Chinese notice uses a real system font for its Han glyphs."""

    from playwright.sync_api import expect

    selector = ".md-content .admonition.note > p:not(.admonition-title)"
    notice = page.locator(selector).first
    expect(notice).to_be_in_viewport()
    characters = len(re.findall(r"[\u4e00-\u9fff]", notice.inner_text()))
    assert characters, "The visible fallback notice must contain Chinese text"
    client = page.context.new_cdp_session(page)

    try:
        client.send("DOM.enable")
        client.send("CSS.enable")
        document = client.send("DOM.getDocument")["root"]["nodeId"]
        match = client.send("DOM.querySelector", {"nodeId": document, "selector": selector})
        node = match["nodeId"]
        fonts = client.send("CSS.getPlatformFontsForNode", {"nodeId": node})["fonts"]

    finally:
        client.detach()

    (OUTPUT / f"{prefix}-fonts.json").write_text(json.dumps({
        "chineseCharacters": characters, "platformFonts": fonts,
    }, indent=2) + "\n", encoding="utf-8")
    glyphs = sum(font["glyphCount"] for font in fonts if (
        font["familyName"] == CHINESE_FONT and not font["isCustomFont"]
    ))
    assert glyphs >= characters, f"The visible notice's Han glyphs must use {CHINESE_FONT}"


def WriteBrowserDiagnostics(page: Page, prefix: str, phase: str) -> None:
    """Retain bounded UI state and same-origin search requests when an interaction fails."""

    state = page.evaluate(r"""() => {
        const query = document.querySelector('[data-md-component="search-query"]');
        const list = document.querySelector('.md-search-result__list');
        const resources = performance.getEntriesByType('resource').flatMap(entry => {
            const url = new URL(entry.name);
            return url.origin === location.origin &&
                /\/workers\/search\.|\/search\/search_index\.json$|\/lunr\/min\//.test(url.pathname)
                ? [{path: url.pathname.slice(0, 256), status: entry.responseStatus}] : [];
        });
        const active = document.activeElement;
        return {
            path: (location.pathname + location.hash).slice(0, 256),
            searchOpen: document.querySelector('[data-md-toggle="search"]')?.checked,
            drawerOpen: document.querySelector('[data-md-toggle="drawer"]')?.checked,
            query: query?.value.slice(0, 96), queryFocused: active === query,
            resultListHidden: list?.hidden,
            resultStatus: document.querySelector('.md-search-result__meta')
                ?.textContent.trim().slice(0, 256),
            results: [...(list?.querySelectorAll('a[href]') ?? [])].slice(0, 8).map(link => ({
                path: new URL(link.href).pathname.slice(0, 256),
                visible: link.getClientRects().length > 0, focused: link === active,
            })),
            resources: resources.slice(-8),
            activeElement: active?.outerHTML.slice(0, 256),
            viewport: [innerWidth, innerHeight, document.documentElement.scrollWidth],
        };
    }""")
    (OUTPUT / f"{prefix}-failure.json").write_text(json.dumps({
        "phase": phase, "browserState": state,
    }, indent=2) + "\n", encoding="utf-8")


@pytest.mark.timeout(50)
@pytest.mark.parametrize("locale", ("en", "ru", "zh-cn"))
@pytest.mark.parametrize("scheme", ("slate", "default"), ids=("dark", "light"))
@pytest.mark.parametrize(("width", "height"), ((1440, 900), (360, 800)), ids=("desktop", "mobile"))
def test_ApiReferenceBrowserEvidence(
    referenceChrome: Browser, referenceOrigin: str, locale: str, scheme: str,
    width: int, height: int, reportSources: tuple[str, dict[str, str]],
) -> None:
    """Verify keyboard controls, responsive layout, search and symbol links in both themes."""

    from playwright.sync_api import Error as BrowserError
    from playwright.sync_api import expect

    def RouteLocal(route: Route) -> None:
        """Abort any request outside the one generated-file loopback origin before egress."""

        if route.request.url.startswith(f"{referenceOrigin}/"):
            route.continue_()

        else:
            route.abort()

    latest = f"{referenceOrigin}/{PREVIEW_MOUNT}/"
    home = f"{latest}{locale}/"
    prefix = f"{locale}-{scheme}-{width}"
    highlight = PALETTES[scheme]["highlight"]

    with referenceChrome.new_context(
        viewport={"width": width, "height": height}, device_scale_factor=1, service_workers="block",
    ) as context:
        context.set_default_timeout(5000)
        context.set_default_navigation_timeout(10000)
        context.route("**/*", RouteLocal)
        page = context.new_page()
        phase = "landing page"

        try:
            page.goto(home)
            SelectPalette(page, scheme)
            page.screenshot(path=OUTPUT / f"{prefix}-landing.png", animations="disabled")
            CheckViewport(page, width)

            phase = "symbol page"
            destination = f"{home}{WORKSPACE_ROUTE}"
            deepLink = f"{destination}#{SYMBOL}"
            page.goto(deepLink)
            SelectPalette(page, scheme)
            page.screenshot(path=OUTPUT / f"{prefix}-workspace-open.png", animations="disabled")
            CheckViewport(page, width)
            expect(page).to_have_url(deepLink)
            expect(page.locator(f'[id="{SYMBOL}"]')).to_be_in_viewport()

            phase = "language menu keyboard focus"
            page.locator(".md-select button").press("Tab")
            language = page.locator('.md-select__link[hreflang="en"]')
            expect(language).to_be_focused()
            expect(language).to_have_css("background-color", highlight)
            expect(language).to_have_attribute("href", (
                f"{latest}en/{WORKSPACE_ROUTE}#{SYMBOL}"
            ))

            phase = "skip link keyboard navigation"
            page.goto(home)
            expect(page.locator("body")).to_have_attribute("data-md-color-scheme", scheme)

            if locale == "zh-cn":
                phase = "Chinese system font coverage"
                CheckChineseGlyphs(page, prefix)
                phase = "skip link keyboard navigation"

            CheckKeyboardSkipLink(page)

            phase = "keyboard search and result navigation"
            # Material closes search after hash navigation. Start on a fresh document.
            page.goto(home)
            page.reload()
            CheckKeyboardSearch(page, highlight, destination)

            if width == 360:
                phase = "mobile drawer"
                page.goto(home)
                CheckMobileDrawer(page, highlight)
                phase = "mobile saved-model and reporting keyboard navigation"
                CheckSavedModelSections(page, home, scheme, width)

            phase = "report language switch keyboard navigation"
            CheckReportLanguageSwitch(page, latest, locale, scheme, width, reportSources)

        except (AssertionError, BrowserError) as error:
            try:
                WriteBrowserDiagnostics(page, prefix, phase)

            except (OSError, BrowserError) as diagnosticError:
                message = str(diagnosticError)[:240]
                error.add_note(f"Could not retain browser diagnostics: {message}")

            raise
