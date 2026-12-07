"""Verify keyboard navigation and original exports in a relocated standalone report."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

import pytest
from playwright.sync_api import expect, sync_playwright

from fuzzy1337.model import CanonicalModelJson
from fuzzy1337.path_rendering import GraphSvg, RenderPathHtml
from tests.unit.test_path_comparison import Presentation


@pytest.mark.parametrize("scripts", [False, True])
def test_RelocatedReport(scripts, tmp_path):
    """Use the installed renderer and exercise native links after moving its sole output."""

    document, model, _ = Presentation(20)
    assert document["analysis"]["search"]["paths"] == []
    source = tmp_path / "source"
    source.mkdir()
    original = source / "report.html"
    original.write_text(RenderPathHtml(document, model), encoding="utf-8")
    destination = tmp_path / "recipient"
    destination.mkdir()
    moved = original.rename(destination / "moved.html")
    source.rmdir()
    observed = {"outgoing": [], "page_errors": []}
    uri = moved.as_uri()
    with sync_playwright() as browser_library:
        browser = browser_library.chromium.launch(args=["--disable-background-networking"])
        with browser.new_context(java_script_enabled=scripts, offline=True,
                                 accept_downloads=True, viewport={"width": 320, "height": 720}) as context:
            context.route(re.compile(r"https?://"), lambda route: (
                observed["outgoing"].append(route.request.url), route.abort()))
            page = context.new_page()
            page.on("pageerror", lambda exc: observed["page_errors"].append(str(exc)))
            page.goto(uri)
            repeated = page.locator("details.node-explanations")
            expect(repeated).to_have_count(1)
            expect(repeated.locator("details[id]")).to_have_count(18)
            summary = repeated.locator(":scope > summary")
            card = repeated.locator("details[id]").nth(7)
            anchor = "#" + card.get_attribute("id")
            svg_link = page.locator(f'#path-graph a.node[href="{anchor}"]')
            index = page.locator("#selected-objects")
            summary.press("Space")
            expect(card).to_be_hidden()
            svg_link.press("Enter")
            expect(card).to_be_focused()
            expect(card.locator("code").first).to_be_visible()
            # Repeat the same fragment from a collapsed section, without changing the URL first.
            summary.press("Space")
            expect(card).to_be_hidden()
            svg_link.press("Enter")
            expect(card).to_be_focused()
            expect(card.locator("code").first).to_be_visible()
            summary.press("Enter")
            index.locator("summary").first.press("Enter")
            index.locator(f'a[href="{anchor}"]').press("Enter")
            expect(card).to_be_focused()
            expect(card.locator("code").first).to_be_visible()
            if scripts:
                graph = page.locator("#path-graph")
                scale = graph.get_attribute("viewBox")
                page.locator("#zoom-in").click()
                assert graph.get_attribute("viewBox") != scale
                page.locator("#reset-view").click()
                assert graph.get_attribute("viewBox") == scale
            for role, filename, raw in (
                ("Download exact JSON", "path-analysis.json", CanonicalModelJson(document) + b"\n"),
                ("Download static SVG", "path-analysis.svg", GraphSvg(document, model)[0].encode()),
            ):
                with page.expect_download() as downloaded:
                    page.get_by_role("link", name=role).press("Enter")
                assert downloaded.value.suggested_filename == filename
                saved = tmp_path / filename
                downloaded.value.save_as(saved)
                assert saved.read_bytes() == raw
                observed[filename] = hashlib.sha256(raw).hexdigest()
            page.goto("about:blank")
            page.goto(uri + anchor)
            expect(card.locator("code").first).to_be_visible()
            assert observed["outgoing"] == [] and observed["page_errors"] == []
            observed.update({"scripts_enabled": scripts, "objects": 20, "grouped": 18,
                             "viewport_css_width": 320, "computed_paths": 0, "browser": browser.version})
        browser.close()
    Path(__file__).with_name(f"relocated-{str(scripts).lower()}.json").write_text(
        json.dumps(observed, indent=2) + "\n", encoding="utf-8")
