# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Tests for pages source behavior."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGES = (ROOT / "index.md", ROOT / "ru/index.md", ROOT / "zh-cn/index.md")
CSS = ROOT / "static/style.css"
CONFIG = ROOT / "_config.yml"
SITEMAP = ROOT / "sitemap.xml"

SITE_SOURCE_FILES = {
    "_config.yml",
    "_layouts/default.html",
    "_layouts/guide.html",
    "guide/en/agents/index.md",
    "guide/en/ci/index.md",
    "guide/en/guided-assessment/index.md",
    "guide/en/index.md",
    "guide/en/quickstart/index.md",
    "guide/en/reports/index.md",
    "guide/en/vision/index.md",
    "guide/en/workspaces/index.md",
    "guide/ru/agents/index.md",
    "guide/ru/ci/index.md",
    "guide/ru/index.md",
    "guide/ru/quickstart/index.md",
    "guide/zh-cn/agents/index.md",
    "guide/zh-cn/ci/index.md",
    "guide/zh-cn/index.md",
    "guide/zh-cn/quickstart/index.md",
    "index.md",
    "llms.txt",
    "ru/index.md",
    "sitemap.xml",
    "static/images/1337-logo.png",
    "static/light.css",
    "static/main.js",
    "static/style.css",
    "zh-cn/index.md",
}
SITE_SOURCE_ROOTS = {Path(path).parts[0] for path in SITE_SOURCE_FILES}
EXPECTED_EXCLUDED_ROOTS = {
    ".dockerignore",
    ".gitattributes",
    ".github",
    ".gitignore",
    "AGENTS.md",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "DEVELOPMENT_PROTOCOL.md",
    "Dockerfile",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "compose.yaml",
    "contracts",
    "docs",
    "labs",
    "prompts",
    "pyproject.toml",
    "src",
    "tests",
    "tools",
    "_build",
    "uv.lock",
}

BLOCK_HTML_INDENT = re.compile(r"^ {4,}</?[A-Za-z]")
CLASS_ATTRIBUTE = re.compile(r'class="([^"]+)"')
CONFIG_EXCLUDE_ITEM = re.compile(r"^\s{2}-\s+(.+?)\s*$")
PAIRED_TAGS = (
    "section",
    "div",
    "header",
    "nav",
    "footer",
    "blockquote",
    "p",
    "span",
    "a",
    "h1",
    "h2",
    "h3",
    "ul",
    "li",
    "pre",
    "code",
    "strong",
)


def Read(path: Path) -> str:
    """Provide deterministic test support for read."""

    return path.read_text(encoding="utf-8")


def PageClasses(content: str) -> set[str]:
    """Provide deterministic test support for page classes."""

    classes: set[str] = set()
    for value in CLASS_ATTRIBUTE.findall(content):
        classes.update(value.split())
    return classes


def TrackedFiles() -> set[str]:
    """Provide deterministic test support for tracked files."""

    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return {path for path in result.stdout.split("\0") if path}


def ConfiguredPageExcludes() -> set[str]:
    """Provide deterministic test support for configured page excludes."""

    excludes: set[str] = set()
    inExcludeBlock = False

    for line in Read(CONFIG).splitlines():
        if line == "exclude:":
            inExcludeBlock = True
            continue

        if not inExcludeBlock:
            continue

        match = CONFIG_EXCLUDE_ITEM.match(line)
        if match:
            excludes.add(match.group(1).strip("'\"").rstrip("/"))
            continue

        if line and not line.startswith(" "):
            break

    return excludes


def test_PagesDoNotIndentRawHtmlAsMarkdownCode() -> None:
    """Verify pages do not indent raw html as markdown code."""

    violations: list[str] = []

    for page in PAGES:
        for lineNumber, line in enumerate(Read(page).splitlines(), start=1):
            if BLOCK_HTML_INDENT.match(line):
                violations.append(f"{page.relative_to(ROOT)}:{lineNumber}: {line.strip()}")

    assert not violations, (
        "Raw HTML indented by four or more spaces is rendered as Markdown code:\n"
        + "\n".join(violations)
    )


def test_PagesHaveBalancedHtmlTags() -> None:
    """Verify pages have balanced html tags."""

    for page in PAGES:
        content = Read(page)

        for tag in PAIRED_TAGS:
            opening = len(re.findall(rf"<{tag}(?:[ >])", content))
            closing = content.count(f"</{tag}>")
            assert opening == closing, (
                f"{page.relative_to(ROOT)} has unbalanced <{tag}> tags: "
                f"{opening} opening, {closing} closing"
            )


def test_SiteCssCoversAllPageClasses() -> None:
    """Verify site css covers all page classes."""

    css = Read(CSS)
    classes = set()

    for page in PAGES:
        classes.update(PageClasses(Read(page)))

    missing = sorted(name for name in classes if f".{name}" not in css)
    assert not missing, f"Page classes without CSS selectors: {', '.join(missing)}"


def test_SimplifiedChinesePageHasNativeFontFallbacks() -> None:
    """Verify simplified chinese page has native font fallbacks."""

    css = Read(CSS)

    assert 'html[lang="zh-CN"] body' in css, (
        "simplified chinese page has native font fallbacks invariant failed."
    )
    assert '"PingFang SC"' in css, (
        "simplified chinese page has native font fallbacks invariant failed."
    )
    assert '"Microsoft YaHei"' in css, (
        "simplified chinese page has native font fallbacks invariant failed."
    )
    assert '"Noto Sans SC"' in css, (
        "simplified chinese page has native font fallbacks invariant failed."
    )


def test_LanguageRoutesArePresentOnAllPages() -> None:
    """Verify language routes are present on all pages."""

    routes = (
        "{{ '/' | relative_url }}",
        "{{ '/ru/' | relative_url }}",
        "{{ '/zh-cn/' | relative_url }}",
    )

    for page in PAGES:
        content = Read(page)
        assert all(route in content for route in routes), (
            "language routes are present on all pages invariant failed."
        )
        assert 'class="lang-button active"' in content, (
            "language routes are present on all pages invariant failed."
        )


@pytest.mark.parametrize("page", PAGES, ids=("en", "ru", "zh-cn"))
def test_ReleaseDemoLinksReachTheWalkthrough(page: Path) -> None:
    """Keep the localized landing pages linked to rendered documentation and the comparison."""

    content = Read(page)
    guide = "docs/SAVED_WEB_SCAN_DEMO.md"
    url = "{{ '/guide/en/saved-web/' | relative_url }}"
    locale = "en" if page.parent == ROOT else page.parent.name
    for route in (f"/guide/{locale}/quickstart/", f"/guide/{locale}/", f"/api/latest/{locale}/"):
        assert "{{ '" + route + "' | relative_url }}" in content, route
    comparison = "show-how-ci-can-compare-two-observations"
    section = content.split('<h2 id="saved-web-demo">')[1].split("</section>")[0]
    model = content.split('<h2 id="ai-agents">')[1].split("</section>")[0]
    assert 'href="#saved-web-demo"' in model, "The shared model lost its demo entry point"
    assert content.count('id="saved-web-demo"') == 1, "The demo needs one destination"
    assert f'href="{url}"' in section and f'href="{url}#{comparison}"' in section, (
        "The release demo must link to the run instructions and the comparison example"
    )
    headings = re.findall(r"^## (.+)$", Read(ROOT / guide), re.MULTILINE)
    assert comparison in {title.lower().replace(" ", "-") for title in headings}, (
        "The comparison link no longer resolves to a guide heading"
    )


def test_ProductThemePreference() -> None:
    """Exercise the shared theme script against OS preferences and persisted user choices."""

    node = shutil.which("node")

    if node is None:
        pytest.skip("Node.js is unavailable for the product theme interaction check")

    subprocess.run([node, "tests/unit/product_theme.cjs"], cwd=ROOT, check=True)


def test_PagesPublishBoundaryMatchesCanonicalExcludes() -> None:
    """Verify pages publish boundary matches canonical excludes."""

    excludedRoots = ConfiguredPageExcludes()

    assert excludedRoots == EXPECTED_EXCLUDED_ROOTS, (
        "pages publish boundary matches canonical excludes invariant failed."
    )
    assert not SITE_SOURCE_ROOTS & excludedRoots, (
        "pages publish boundary matches canonical excludes invariant failed."
    )


def test_PagesPublishBoundaryRejectsUnclassifiedTrackedFiles() -> None:
    """Verify pages publish boundary rejects unclassified tracked files."""

    if shutil.which("git") is None:
        pytest.skip("git is not installed in the container quality image")

    tracked = TrackedFiles()
    trackedRoots = {Path(path).parts[0] for path in tracked}
    nonSiteRoots = trackedRoots - SITE_SOURCE_ROOTS

    missingExcludes = sorted(nonSiteRoots - EXPECTED_EXCLUDED_ROOTS)
    assert not missingExcludes, (
        "Tracked repository roots would be published by GitHub Pages unless "
        f"explicitly excluded: {', '.join(missingExcludes)}"
    )

    unapprovedSiteFiles = sorted(
        path
        for path in tracked
        if Path(path).parts[0] in SITE_SOURCE_ROOTS and path not in SITE_SOURCE_FILES
    )
    assert not unapprovedSiteFiles, (
        "Files inside public Pages roots require explicit approval in "
        f"SITE_SOURCE_FILES: {', '.join(unapprovedSiteFiles)}"
    )


def test_SitemapIncludesProductRootsAndPublicHandbookPages() -> None:
    """Verify the sitemap includes all product roots and rendered guide pages."""

    sitemap = Read(SITEMAP)
    routes = (
        "{{ '/' | absolute_url }}",
        "{{ '/ru/' | absolute_url }}",
        "{{ '/zh-cn/' | absolute_url }}",
    )

    assert sitemap.count("<url>") == len(routes) + 1, (
        "Missing a product or handbook sitemap entry."
    )
    assert all(f"<loc>{route}</loc>" in sitemap for route in routes), (
        "Missing a product or handbook sitemap entry."
    )

    assert "chapter.layout == 'guide'" in sitemap and (
        "{{ chapter.url | absolute_url }}" in sitemap
    ), "The sitemap must enumerate every built operator chapter at its absolute URL"

    for language in ("en", "ru", "zh-CN", "x-default"):
        assert f'hreflang="{language}"' in sitemap, (
            "Missing a product or handbook sitemap entry."
        )
