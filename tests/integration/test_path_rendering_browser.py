# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Opt-in genuine Chromium acceptance of the installed offline graph and fixed control script."""

from __future__ import annotations

import json
import os
import re
from importlib import metadata
from pathlib import Path

import pytest

from fuzzy1337.model import CanonicalModelJson, LocalModelStore, Relation, RelationKind
from fuzzy1337.path_rendering import SCRIPT, Anchor, GraphSvg, RenderPathHtml
from tests.e2e.test_path_rendering_cli import Console
from tests.path_command_helpers import SmallArguments, SmallGraph, Value
from tests.unit.test_path_comparison import Presentation


def ScriptCoverage(functions, size):
    """Measure executed V8 block-range characters with inner ranges overriding their parents.

    Args:
        functions: Genuine precise coverage function/block ranges for the exact fixed ASCII script.
        size: Exact script length in UTF-16 units, equal to ASCII characters for this fixed script.

    Returns:
        Executed fraction of declared script range characters; never a Python coverage proxy.
    """

    counts = [0] * size
    ranges = [item for function in functions for item in function["ranges"]]

    for item in sorted(ranges, key=lambda item: item["endOffset"] - item["startOffset"],
                       reverse=True):
        for index in range(item["startOffset"], min(size, item["endOffset"])):
            counts[index] = item["count"]

    return sum(value > 0 for value in counts) / size


def AssertGraphMarkerInViewport(graph, marker):
    """Require the focused object's outline or transition's state label to be in view."""

    viewport = graph.bounding_box()
    bounds = marker.bounding_box()
    assert viewport is not None and bounds is not None, "A focused graph item has no geometry"
    assert (viewport["x"] < bounds["x"]
            and bounds["x"] + bounds["width"] < viewport["x"] + viewport["width"]
            and viewport["y"] < bounds["y"]
            and bounds["y"] + bounds["height"] < viewport["y"] + viewport["height"]), (
        "A keyboard-focused node or transition is clipped outside the graph viewport"
    )


def test_RequiredActualChromiumKeepsKeyboardFocusedGraphItemsVisible(tmp_path):
    """Keep actual installed graph links visible as focus moves after panning and zooming."""

    if os.environ.get("FUZZY1337_RUN_PLAYWRIGHT_ACCEPTANCE") != "1":
        pytest.skip("Optional actual graph Chromium acceptance is disabled; not acceptance")

    assert metadata.version("playwright") == "1.65.2", "Required browser differs from explicit pin"
    from playwright.sync_api import expect, sync_playwright

    result = Console([*SmallArguments(SmallGraph(tmp_path)), "--html"])
    assert result.returncode == 0, "Installed graph producer failed"
    artifact = tmp_path / "focused-path.html"
    artifact.write_text(result.stdout, encoding="utf-8")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=["--disable-background-networking"])
        page = browser.new_page(viewport={"width": 320, "height": 720})
        page.route(re.compile(r"https?://"), lambda route: route.abort())
        page.goto(artifact.as_uri(), wait_until="load")
        graph = page.locator("#path-graph")
        resetView = page.get_by_role("button", name="Reset view")
        initial = graph.get_attribute("viewBox")
        resetView.focus()
        page.keyboard.press("Tab")
        expect(graph).to_be_focused()
        page.keyboard.press("Tab")
        edge = graph.locator("a.edge").first
        expect(edge).to_be_focused()
        expect(graph).to_have_attribute("viewBox", initial)
        page.keyboard.press("Shift+Tab")
        expect(graph).to_be_focused()

        for _ in range(14):
            page.keyboard.press("ArrowRight")

        horizontal = tuple(map(float, graph.get_attribute("viewBox").split()))
        page.keyboard.press("Tab")
        expect(edge).to_be_focused()
        AssertGraphMarkerInViewport(graph, edge.locator("text"))
        revealed = tuple(map(float, graph.get_attribute("viewBox").split()))
        assert revealed[0] != horizontal[0] and revealed[1:] == horizontal[1:], (
            "Revealing the edge should adjust only its clipped axis"
        )
        page.get_by_role("button", name="Zoom in").click()
        resetView.focus()
        page.keyboard.press("Tab")
        expect(graph).to_be_focused()

        for _ in range(14):
            page.keyboard.press("ArrowDown")

        vertical = tuple(map(float, graph.get_attribute("viewBox").split()))
        download = page.get_by_role("link", name="Download exact JSON")
        download.focus()
        page.keyboard.press("Shift+Tab")
        node = graph.locator("a.node").last
        expect(node).to_be_focused()
        AssertGraphMarkerInViewport(graph, node.locator("rect"))
        revealed = graph.get_attribute("viewBox")
        box = tuple(map(float, revealed.split()))
        assert box[1] != vertical[1] and box[2:] == vertical[2:], (
            "Revealing a node after zooming should preserve the current zoom"
        )
        page.keyboard.press("Tab")
        expect(download).to_be_focused()
        page.keyboard.press("Shift+Tab")
        expect(node).to_be_focused()
        expect(graph).to_have_attribute("viewBox", revealed)
        page.keyboard.press("Enter")
        expect(page.locator(node.get_attribute("href"))).to_be_focused()
        browser.close()


@pytest.mark.parametrize("scripts_enabled", (False, True))
def test_RequiredActualChromiumFollowsSingleReportShortcuts(tmp_path, scripts_enabled):
    """Verify native keyboard focus, proof scrolling and exact downloads at 320 pixels."""

    if os.environ.get("FUZZY1337_RUN_PLAYWRIGHT_ACCEPTANCE") != "1":
        pytest.skip("Optional actual graph Chromium acceptance is disabled; not acceptance")

    assert metadata.version("playwright") == "1.65.2", "Required browser differs from explicit pin"
    from playwright.sync_api import expect, sync_playwright

    document, model, _ = Presentation(64)
    artifact = tmp_path / "single-path.html"
    artifact.write_text(RenderPathHtml(document, model), encoding="utf-8")
    uri = artifact.as_uri()
    external = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=["--disable-background-networking"])
        context = browser.new_context(java_script_enabled=scripts_enabled, accept_downloads=True,
                                      viewport={"width": 320, "height": 720})
        context.route(re.compile(r"https?://"), lambda route: (
            external.append(route.request.url), route.abort()))
        page = context.new_page()
        page.goto(uri, wait_until="load")
        assert page.evaluate(
            "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
        ), "The narrow report requires horizontal page scrolling"
        navigation = page.get_by_role("navigation", name="Path analysis sections")
        navigation.get_by_role("link", name="Browse selected objects by kind").press("Enter")
        page.wait_for_url(uri + "#selected-objects")
        index = page.get_by_role("navigation", name="Selected objects by kind")
        expect(index).to_be_focused()
        group = index.locator("summary").first
        page.keyboard.press("Tab")
        expect(group).to_be_focused()
        page.keyboard.press("Enter")
        page.keyboard.press("Tab")
        objectLink = index.get_by_role("link").first
        expect(objectLink).to_be_focused()
        anchor = objectLink.get_attribute("href")
        assert anchor is not None, "A grouped object is missing its original explanation link"
        original = page.locator(anchor)
        summary = original.locator("..").locator(":scope > summary")
        summary.press("Enter")
        expect(original).to_be_hidden()
        objectLink.press("Enter")
        page.wait_for_url(uri + anchor)
        expect(original).to_be_focused()
        expect(original.locator("code")).to_be_visible()
        expect(original.locator("code")).to_have_text(objectLink.inner_text())
        page.keyboard.press("Shift+Tab")
        expect(summary).to_be_focused()
        navigation.get_by_role("link", name="Path evidence").press("Enter")
        page.wait_for_url(uri + "#path-proof-summary")
        expect(page.locator("#path-proof-summary")).to_be_focused()
        page.keyboard.press("Tab")
        proof = page.get_by_role(
            "region", name="Paths, independent cuts, coverage and original reasons",
        )
        expect(proof).to_be_focused()
        assert json.loads(proof.inner_text()) == document["analysis"], "Proof values changed"
        limit = proof.evaluate("element => element.scrollHeight - element.clientHeight")
        assert limit > 0, "The retained proof fixture does not require scrolling"
        page.keyboard.press("End")
        expect(proof).to_have_js_property("scrollTop", limit)
        navigation.get_by_role("link", name="Downloads").press("Enter")
        page.wait_for_url(uri + "#path-downloads")
        expect(page.get_by_role("heading", name="Downloads")).to_be_focused()

        for label, name, raw in (
            ("Download exact JSON", "path-analysis.json", CanonicalModelJson(document) + b"\n"),
            ("Download static SVG", "path-analysis.svg", GraphSvg(document, model)[0].encode()),
        ):
            link = page.get_by_role("link", name=label)
            page.keyboard.press("Tab")
            expect(link).to_be_focused()

            with page.expect_download() as downloaded:
                page.keyboard.press("Enter")

            selected = downloaded.value
            path = tmp_path / name
            selected.save_as(path)
            assert selected.suggested_filename == name and path.read_bytes() == raw, (
                "Native download changed original bytes or filename"
            )

        repeated = page.locator("details.node-explanations")
        expect(repeated).to_have_count(1)
        groupSummary = repeated.locator("summary").first
        expect(groupSummary).to_have_text("asset explanations (62)")
        companion = repeated.locator("div[role=group]").first
        toggle = companion.locator("..").locator(":scope > summary")
        target = "#" + (companion.get_attribute("id") or "")
        expect(companion).to_be_visible()
        toggle.press("Enter")
        expect(companion).to_be_hidden()
        groupSummary.press("Enter")
        svgLink = page.locator(f'#path-graph a.node[href="{target}"]')
        svgLink.press("Enter")
        page.wait_for_url(uri + target)
        expect(companion).to_be_focused()
        expect(companion).to_be_visible()
        toggle.press("Enter")
        expect(companion).to_be_hidden()
        groupSummary.press("Enter")
        navigation.get_by_role("link", name="Browse selected objects by kind").press("Enter")
        page.wait_for_url(uri + "#selected-objects")
        index.locator(f'a[href="{target}"]').press("Enter")
        page.wait_for_url(uri + target)
        expect(companion).to_be_focused()
        expect(companion).to_be_visible()

        edge = page.locator("#path-graph a.edge").first
        fragment = edge.get_attribute("href")
        explanation = page.locator(fragment)
        explanation.locator("..").locator(":scope > summary").press("Enter")
        expect(explanation).to_be_hidden()
        edge.press("Enter")
        expect(explanation).to_be_focused()
        expect(explanation.locator("code").first).to_be_visible()

        endpoint = explanation.locator("dd a").first
        destination = page.locator(endpoint.get_attribute("href"))
        destination.locator("..").locator(":scope > summary").press("Enter")
        expect(destination).to_be_hidden()
        endpoint.press("Enter")
        expect(destination).to_be_focused()
        expect(destination.locator("code").first).to_be_visible()

        assert not external, "Offline report attempted an external request"
        context.close()
        browser.close()


def test_RequiredActualChromiumUsesOfflineArtifactControlsDownloadsAndCsp(tmp_path):
    """Require actual installed-artifact interaction and >80% fixed-script block coverage."""

    if os.environ.get("FUZZY1337_RUN_PLAYWRIGHT_ACCEPTANCE") != "1":
        pytest.skip("Optional actual graph Chromium acceptance is disabled; not acceptance")

    assert metadata.version("playwright") == "1.65.2", "Required browser differs from explicit pin"
    from playwright.sync_api import expect, sync_playwright

    root, model, objects, relations = SmallGraph(tmp_path)
    additional = {source + "-" + target: Relation(RelationKind.RELATED_TO,
        objects[source].Reference(), objects[target].Reference(),
        provenance=relations["source-pivot"].provenance)
        for source, target in (("source", "isolated"), ("isolated", "left"))}
    updated, _ = model.Apply(relations=tuple(additional.values()))
    model = LocalModelStore(root).Save(updated, expected_revision=model.revision)
    relations.update(additional)
    hostile = '</script><script>window.renderedXss=true</script>&"'
    arguments = Value(SmallArguments((root, model, objects, relations)), "--context", hostile)
    result = Console([*arguments, "--html"])
    ordinary = Console([*arguments, "--json"])
    assert result.returncode == ordinary.returncode == 0, "Installed graph producer failed"
    artifact = tmp_path / "path.html"
    artifact.write_text(result.stdout, encoding="utf-8")
    errors = []
    external = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=["--disable-background-networking"])
        browserContext = browser.new_context(accept_downloads=True)
        browserContext.route(re.compile(r"https?://"), lambda route: (
            external.append(route.request.url), route.abort()))
        page = browserContext.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        cdp = browserContext.new_cdp_session(page)
        cdp.send("Debugger.enable")
        cdp.send("Profiler.enable")
        cdp.send("Profiler.startPreciseCoverage", {"callCount": True, "detailed": True})
        page.goto(artifact.as_uri(), wait_until="load")
        graph = page.locator("#path-graph")
        initial = graph.get_attribute("viewBox")
        group = page.get_by_role("group", name="Graph groups")
        groupName = "asset (2) · source component · column 3"
        pivotGroupName = "asset (2) · source component · column 2"
        toggleGroup = group.get_by_role("button", name="Hide " + groupName)
        expect(toggleGroup).to_be_visible()
        hiddenAnchors = {"#" + Anchor(item.Reference()) for item in (
            objects["left"], objects["right"], relations["pivot-left"], relations["pivot-right"],
            relations["left-target"], relations["right-target"], relations["isolated-left"],
        )}
        toggleGroup.press("Space")
        showGroup = group.get_by_role("button", name="Show " + groupName)
        expect(showGroup).to_be_focused()
        expect(showGroup).to_have_attribute("aria-expanded", "false")
        expect(graph.locator("a:visible")).to_have_count(6)
        hiddenLinks = graph.locator("a.group-hidden")
        readAnchors = "links => links.map(link => link.getAttribute('href'))"
        assert set(hiddenLinks.evaluate_all(readAnchors)) == hiddenAnchors, (
            "The visibility control affected the wrong members or transitions"
        )
        expect(graph).to_have_attribute("viewBox", initial)
        expect(page.locator("#" + Anchor(objects["left"].Reference()))).to_be_visible()
        group.get_by_role("button", name="Hide " + pivotGroupName).click()
        pivotAnchors = {"#" + Anchor(item.Reference()) for item in (
            objects["pivot"], objects["isolated"], relations["source-pivot"],
            relations["source-isolated"], relations["pivot-left"], relations["pivot-right"],
            relations["isolated-left"],
        )}
        assert set(hiddenLinks.evaluate_all(readAnchors)) == hiddenAnchors | pivotAnchors, (
            "Collapsing a second group must retain both groups' hidden incident transitions"
        )
        showGroup.click()
        expect(toggleGroup).to_have_attribute("aria-expanded", "true")
        assert set(hiddenLinks.evaluate_all(readAnchors)) == pivotAnchors, (
            "Shared transitions stay hidden until both endpoint groups are expanded"
        )
        group.get_by_role("button", name="Show " + pivotGroupName).click()
        expect(hiddenLinks).to_have_count(0)
        page.locator("#zoom-in").click()
        assert graph.get_attribute("viewBox") != initial, "Actual zoom-in control did not execute"
        resetView = page.locator("#reset-view")
        resetView.focus()
        page.keyboard.press("Tab")
        expect(graph).to_be_focused()
        expect(graph).to_have_accessible_description(re.compile("arrow keys to pan"))
        beforeKeyPan = tuple(float(value) for value in graph.get_attribute("viewBox").split())
        width, height = beforeKeyPan[2:]
        for key, xOffset, yOffset in (
            ("ArrowRight", width / 10, 0), ("ArrowDown", width / 10, height / 10),
            ("ArrowLeft", 0, height / 10), ("ArrowUp", 0, 0),
        ):
            page.keyboard.press(key)
            current = tuple(float(value) for value in graph.get_attribute("viewBox").split())
            assert current == pytest.approx((beforeKeyPan[0] + xOffset,
                beforeKeyPan[1] + yOffset, width, height)), (
                "Panning must move the viewport by a tenth of its current width or height"
            )

        afterKeyPan = graph.get_attribute("viewBox")
        for key in ("Alt+ArrowUp", "Control+ArrowUp", "Meta+ArrowUp", "Shift+ArrowUp", "End"):
            page.keyboard.press(key)
            expect(graph).to_have_attribute("viewBox", afterKeyPan)

        page.keyboard.press("Tab")
        edge = graph.locator("a.edge").first
        expect(edge).to_be_focused()
        page.keyboard.press("ArrowLeft")
        expect(graph).to_have_attribute("viewBox", afterKeyPan)
        expect(edge).to_be_focused()
        page.locator("#zoom-out").click()
        page.locator("#reset-view").click()
        assert graph.get_attribute("viewBox") == initial, "Actual reset did not restore exact view"
        graph.hover()
        page.mouse.wheel(0, -120)
        page.wait_for_function("initial => document.getElementById('path-graph').getAttribute("
                               "'viewBox') !== initial", arg=initial)
        zoomed = graph.get_attribute("viewBox")
        assert float(zoomed.split()[2]) < float(initial.split()[2]), (
            "Actual wheel-in event did not decrease the visible graph width"
        )
        page.mouse.wheel(0, 120)
        page.wait_for_function("previous => document.getElementById('path-graph').getAttribute("
                               "'viewBox') !== previous", arg=zoomed)
        assert float(graph.get_attribute("viewBox").split()[2]) > float(zoomed.split()[2]), (
            "Actual wheel-out event did not increase the visible graph width"
        )
        page.locator("#reset-view").click()
        graph.dispatch_event("pointermove", {"clientX": 0, "clientY": 0})
        bounds = graph.bounding_box()
        assert bounds is not None, "Original graph has no visible browser geometry"
        beforePan = tuple(float(value) for value in graph.get_attribute("viewBox").split())
        page.mouse.move(bounds["x"] + 8, bounds["y"] + 8)
        page.mouse.down()
        page.mouse.move(bounds["x"] + 48, bounds["y"] + 28)
        page.mouse.up()
        afterPan = tuple(float(value) for value in graph.get_attribute("viewBox").split())
        assert afterPan[:2] != beforePan[:2] and afterPan[2:] == beforePan[2:], (
            "Actual drag must move the graph origin without changing the visible width/height"
        )
        graph.dispatch_event("pointercancel", {"pointerId": 1})
        page.locator("#reset-view").click()
        anchor = "#" + Anchor(relations["left-target"].Reference())
        edge = graph.locator(f'a.edge[href="{anchor}"]')
        detail = page.locator(anchor)
        detail.locator("..").locator(":scope > summary").press("Enter")
        edge.locator("text").click()
        assert detail.is_visible(), "Actual edge click lost inspection"
        detail.locator("..").locator(":scope > summary").press("Enter")
        edge.focus()
        edge.press("Enter")
        assert detail.is_visible(), "Keyboard inspection failed"
        assert "UNKNOWN" in detail.locator("..").locator("summary").inner_text(), (
            "Original unassessed state was hidden"
        )
        assert page.evaluate("window.renderedXss") is None, "Source text executed as browser code"
        page.evaluate('''() => {
            const injected = document.createElement("script");
            injected.textContent = "window.unpinnedScriptExecuted = true";
            document.body.appendChild(injected);
        }''')
        assert page.evaluate("window.unpinnedScriptExecuted") is None, (
            "Artifact CSP permitted executable code outside its exact fixed script hash"
        )

        with page.expect_download() as selected:
            page.get_by_text("Download exact JSON", exact=True).click()

        downloaded = tmp_path / "downloaded.json"
        selected.value.save_as(downloaded)
        assert downloaded.read_bytes() == ordinary.stdout.encode(), "JSON download changed bytes"

        with page.expect_download() as selected:
            page.get_by_text("Download static SVG", exact=True).click()

        selected.value.save_as(tmp_path / "downloaded.svg")
        assert (tmp_path / "downloaded.svg").read_text().startswith("<svg"), (
            "Actual static graph download is not a standalone SVG"
        )
        coverage = cdp.send("Profiler.takePreciseCoverage")["result"]
        scripts = []

        for entry in coverage:
            if entry["url"] != artifact.as_uri():
                continue

            source = cdp.send("Debugger.getScriptSource", {"scriptId": entry["scriptId"]})

            if source["scriptSource"] == SCRIPT:
                scripts.append(entry)

        assert len(scripts) == 1, "Actual V8 coverage did not bind the exact fixed source script"
        fraction = ScriptCoverage(scripts[0]["functions"], len(SCRIPT))
        assert fraction > 0.8, "Actual graph control block coverage is not strictly above 80%"
        output = Path("functional-evidence")
        output.mkdir(exist_ok=True)
        (output / "path-renderer-coverage.json").write_text(json.dumps({
            "profile": 1, "executed_block_character_fraction": fraction,
            "script": scripts[0]}, sort_keys=True), encoding="utf-8")
        (output / "path-renderer.html").write_text(result.stdout, encoding="utf-8")
        page.locator("#path-graph").screenshot(path=str(output / "path-renderer.png"))
        assert not errors and not external, "Offline graph had errors or attempted network access"
        noScript = browser.new_context(java_script_enabled=False)
        static = noScript.new_page()
        static.goto(artifact.as_uri(), wait_until="load")
        assert static.locator("#path-graph a.edge").count() == 7 and (
            "UNKNOWN" in static.locator("details").first.inner_text()
        ), "No-script graph or original explanations disappeared"
        assert static.locator("#path-graph").get_attribute("tabindex") is None, (
            "The static graph must not acquire an inactive keyboard control surface"
        )
        expect(static.locator("#path-kind-controls")).to_be_hidden()
        expect(static.locator("#path-graph a.node")).to_have_count(6)
        noScript.close()
        browserContext.close()
        browser.close()
