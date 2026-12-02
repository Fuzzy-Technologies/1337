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
    "_includes/archive-api-url.html",
    "_layouts/default.html",
    "_layouts/guide.html",
    "_layouts/versions.html",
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
    "guide/ru/findings/index.md",
    "guide/ru/guided-assessment/index.md",
    "guide/ru/index.md",
    "guide/ru/intelligence/index.md",
    "guide/ru/quickstart/index.md",
    "guide/ru/reports/index.md",
    "guide/ru/saved-responses/index.md",
    "guide/ru/saved-web/index.md",
    "guide/ru/standards/index.md",
    "guide/ru/vision/index.md",
    "guide/ru/workspaces/index.md",
    "guide/zh-cn/agents/index.md",
    "guide/zh-cn/ci/index.md",
    "guide/zh-cn/findings/index.md",
    "guide/zh-cn/guided-assessment/index.md",
    "guide/zh-cn/index.md",
    "guide/zh-cn/intelligence/index.md",
    "guide/zh-cn/quickstart/index.md",
    "guide/zh-cn/reports/index.md",
    "guide/zh-cn/saved-responses/index.md",
    "guide/zh-cn/saved-web/index.md",
    "guide/zh-cn/standards/index.md",
    "guide/zh-cn/vision/index.md",
    "guide/zh-cn/workspaces/index.md",
    "index.md",
    "llms.txt",
    "ru/index.md",
    "sitemap.xml",
    "static/images/1337-logo.png",
    "static/light.css",
    "static/main.js",
    "static/style.css",
    "versions/en/index.md",
    "versions/ru/index.md",
    "versions/zh-cn/index.md",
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


@pytest.mark.parametrize(("page", "locale"), (
    (PAGES[0], "en"),
    (PAGES[1], "ru"),
    (PAGES[2], "zh-cn"),
), ids=("en", "ru", "zh-cn"))
def test_ProductLandingLinksToCurrentDocumentation(page: Path, locale: str) -> None:
    """Keep the first demo and documentation links available in the landing page's locale."""

    content = Read(page)
    hero = content.split('<div class="links hero-actions">', 1)[1].split("</div>", 1)[0]
    gettingStarted = content.split('<h2 id="get-started">', 1)[1].split("</section>", 1)[0]
    quickstart = f"{{{{ '/guide/{locale}/quickstart/' | relative_url }}}}"
    assert f'class="primary-action" href="{quickstart}"' in hero, (
        f"The {locale} hero must open the current quickstart directly"
    )
    assert f'class="primary-action" href="{quickstart}"' in gettingStarted, (
        f"The {locale} quickstart must remain the primary documentation link"
    )

    for topic in ("", "quickstart/", "agents/", "ci/"):
        source = f"guide/{locale}/{topic}index.md"
        assert (ROOT / source).is_file(), f"Missing source for the {locale} guide at {source}"
        destination = f"{{{{ '/guide/{locale}/{topic}' | relative_url }}}}"
        assert f'href="{destination}"' in gettingStarted, (
            f"The {locale} landing must link to the current guide page {source}"
        )

    api = f"{{{{ '/api/latest/{locale}/' | relative_url }}}}"
    versions = f"{{{{ '/versions/{locale}/' | relative_url }}}}"
    archive = Read(ROOT / f"versions/{locale}/index.md")
    apiLabel = re.search(rf"^\[(.+)\]\({re.escape(api)}\)$", archive, re.MULTILINE)
    assert apiLabel is not None and f'href="{api}">{apiLabel[1]}</a>' in gettingStarted, (
        f"The {locale} API link must use the localized label and fallback disclosure from Versions"
    )
    assert f'href="{versions}"' in gettingStarted, (
        f"The {locale} landing must link to the locale versions archive"
    )
    assert f"https://fuzzy-technologies.com/manuals/1337/0.3.0/{locale}/" in gettingStarted, (
        f"The {locale} landing must retain access to the 0.3.0 operator handbook"
    )


@pytest.mark.parametrize("page", PAGES, ids=("en", "ru", "zh-cn"))
def test_DevelopmentDemoLinksReachTheWalkthrough(page: Path) -> None:
    """Keep the shared-model example and its developer guide reachable in every locale."""

    content = Read(page)
    guide = "docs/SAVED_WEB_SCAN_DEMO.md"
    url = f"https://github.com/Fuzzy-Technologies/1337/blob/develop/{guide}"
    comparison = "show-how-ci-can-compare-two-observations"
    section = content.split('<h2 id="development">')[1].split("</section>")[0]
    model = content.split('<h2 id="ai-agents">')[1].split("</section>")[0]
    assert 'href="#saved-web-demo"' in model, "The shared model lost its demo entry point"
    assert content.count('id="saved-web-demo"') == 1 and 'id="saved-web-demo"' in section, (
        "The demo must have one destination inside the development-build section"
    )
    assert f'href="{url}"' in section and f'href="{url}#{comparison}"' in section, (
        "The development demo must link to the run instructions and the comparison example"
    )
    headings = re.findall(r"^## (.+)$", Read(ROOT / guide), re.MULTILINE)
    assert comparison in {title.lower().replace(" ", "-") for title in headings}, (
        "The GitHub comparison link no longer resolves to a guide heading"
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


def test_SitemapContainsOnlyPublicLocalizedRoutes() -> None:
    """Verify sitemap contains only public localized routes."""

    sitemap = Read(SITEMAP)
    routes = (
        "{{ '/' | absolute_url }}",
        "{{ '/ru/' | absolute_url }}",
        "{{ '/zh-cn/' | absolute_url }}",
    )

    guideTemplate = "{% assign published_pages = site.pages | sort: 'url' %}"
    landing, guides = sitemap.split(guideTemplate, 1)
    assert landing.count("<url>") == len(routes), (
        "The sitemap must have one landing entry per locale"
    )
    assert all(f"<loc>{route}</loc>" in landing for route in routes), (
        "A localized product landing is missing from the sitemap"
    )
    assert "{% for chapter in published_pages %}" in guides, (
        "Guide sitemap entries must enumerate the published pages"
    )
    assert "{% if chapter.layout == 'guide' %}" in guides, (
        "Only published guide pages belong in the chapter loop"
    )
    assert "<loc>{{ chapter.url | absolute_url }}</loc>" in guides, (
        "Guide sitemap entries must expose the absolute chapter URL"
    )

    for language in ("en", "ru", "zh-CN", "x-default"):
        assert f'hreflang="{language}"' in sitemap, (
            "sitemap contains only public localized routes invariant failed."
        )


@pytest.mark.parametrize("language", ("en", "ru", "zh-CN"))
def test_VersionsArchivePreservesLocaleAndVersion(language: str) -> None:
    """Keep the versions menu and release destinations correct for each locale."""

    locale = language.lower()
    route = f"/versions/{locale}/"
    content = Read(ROOT / f"versions/{locale}/index.md")
    layout = Read(ROOT / "_layouts/default.html")
    switcher = Read(ROOT / "_layouts/versions.html")
    repository = "https://github.com/Fuzzy-Technologies/1337"
    site = "https://fuzzy-technologies.com"

    assert f"\nlang: {language}\n" in content and f"\npermalink: {route}\n" in content, (
        f"The archive at {route} must declare its {language} language and permalink"
    )
    assert f"assign versions_path = '{route}'" in layout, (
        f"The product navigation must include the versions route {route}"
    )
    assert f"href=\"{{{{ '{route}' | relative_url }}}}\" hreflang=\"{language}\"" in switcher, (
        f"The archive's {language} language switch must open {route}"
    )
    assert f"hreflang=\"{language}\" href=\"{{{{ '{route}' | absolute_url }}}}\"" in layout, (
        f"The archive's {language} alternate URL must use {route}"
    )
    assert f"'/api/latest/{locale}/' | relative_url" in content, (
        f"The archive at {route} must link to the latest {language} API reference"
    )

    current, previous = content.split("\n## 0.3.0\n")
    assert "\n## 0.4.0\n" in current, f"The archive at {route} must list 0.4.0 before 0.3.0"
    retained = ROOT / ".github/documentation-custody/0.4.0/pages" / f"guide/{locale}/index.html"
    guideHeading = re.search(r"<h1(?: [^>]*)?>([^<]+)</h1>", Read(retained))
    assert guideHeading is not None, f"The retained {language} operator guide needs a title"
    guideDestination = f"{{{{ '/guide/0.4.0/{locale}/' | relative_url }}}}"
    assert f"[{guideHeading[1]}]({guideDestination})" in current, (
        f"The 0.4.0 entry at {route} must link to the rendered {language} operator guide"
    )
    assert f"{site}/manuals/1337/0.3.0/{locale}/" in previous, (
        f"The 0.3.0 entry at {route} must link to the published {language} handbook"
    )

    for version, section in (("0.4.0", current), ("0.3.0", previous)):
        assert '{% include archive-api-url.html version="' + version + '" %}' in section, (
            f"The {version} entry at {route} must use the shared archived API destination"
        )
        releaseAsset = f"{repository}/releases/download/v{version}/1337-{version}-api-docs"
        assert f"{releaseAsset}.tar.gz" in section, (
            f"The {version} entry at {route} must link to the original API archive"
        )
        assert f"{releaseAsset}.manifest.json" in section, (
            f"The {version} entry at {route} must link to the release checksum manifest"
        )
