# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify private build state cannot enter the staged public product site."""

import ast
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

import pytest

from tools import prepare_product_site
from tools.compose_documentation import HtmlReferences, LinkTarget
from tools.prepare_product_site import (
    GUIDE_CUSTODY,
    HANDBOOK_CHAPTERS,
    PRODUCT_SOURCES,
    TRAINING_DESTINATION,
    TRAINING_FIXTURE,
    ArchivedGuideLinks,
    Main,
    PrepareProductSite,
)

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = "guide/0.4.0"
PUBLIC_ARCHIVE = f"/1337/{ARCHIVE}/"
ORIGIN = "https://fuzzy-technologies.com"
URL_ATTRIBUTES = re.compile(rb'(<meta property="og:url" content=|(?: href| src)=)"[^"]*"')
CODE_SAMPLE = re.compile(rb"<(?P<tag>pre|code)\b[^>]*>.*?</(?P=tag)>", re.DOTALL)


def ProductSource(root: Path) -> Path:
    """Create distinguishable product files and copy the reviewed guide input.

    Args:
        root: Disposable repository path for the controlled product and guide inputs.

    Returns:
        Populated path ready for use as the staging source.
    """

    for name in PRODUCT_SOURCES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")

    training = root / TRAINING_FIXTURE
    training.parent.mkdir(parents=True)
    training.write_text('{"training":"fixture"}\n', encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nversion = "0.4.0"\n', encoding="utf-8")

    for name in HANDBOOK_CHAPTERS:
        (root / "docs" / name).write_text(f"# Chapter {name}\n", encoding="utf-8")

    shutil.copytree(ROOT / GUIDE_CUSTODY, root / GUIDE_CUSTODY)
    return root


def test_OnlyReviewedSourcesAreCopied(tmp_path: Path) -> None:
    """Prove runtime, wheel, evidence, and unreviewed files remain outside output.

    Args:
        tmp_path: Isolated directory for the mixed source fixture and its staged output.
    """

    root = ProductSource(tmp_path / "root")

    unreviewed = (
        "dist/package.whl", "src/private.py", "coverage/report.json", "new-page.md",
        "guide/en/unreviewed/index.md",
        f"{GUIDE_CUSTODY}/pages/guide/en/unreviewed.html",
    )

    for name in unreviewed:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("private", encoding="utf-8")

    output = root / "_build/product-source"
    PrepareProductSite(root, output)
    actual = {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}
    receipt = json.loads((root / GUIDE_CUSTODY / "receipt.json").read_bytes())
    reviewedArchive = {f"{ARCHIVE}/{name.removeprefix('guide/')}" for name in receipt["files"]}
    handbook = {f"guide/en/{slug}/index.md" for slug in HANDBOOK_CHAPTERS.values()}
    assert actual == set(PRODUCT_SOURCES) | reviewedArchive | handbook | {TRAINING_DESTINATION}, (
        "Unreviewed source escaped the product allowlist and media receipt"
    )

    for name in PRODUCT_SOURCES:
        assert (output / name).read_bytes() == (root / name).read_bytes(), (
            f"Product source bytes changed while staging {name}"
        )


def test_PreviewFillsReleasedGuideLinksWithoutReplacingReviewedPages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep old fragment targets and current guide files available in preview."""

    root = ProductSource(tmp_path / "root")
    current = ("guide/en/index.html", "guide/ru/index.md")

    for name in current:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"Current {name}", encoding="utf-8")

    product = tuple(name for name in PRODUCT_SOURCES if not name.startswith("guide/"))
    monkeypatch.setattr(prepare_product_site, "PRODUCT_SOURCES", (*product, *current))
    monkeypatch.setattr(prepare_product_site, "HANDBOOK_CHAPTERS", {})
    output = tmp_path / "product"
    PrepareProductSite(root, output, guideCompatibility=True)
    receipt = json.loads((root / GUIDE_CUSTODY / "receipt.json").read_bytes())
    publishedPages = {name for name in receipt["files"] if name.endswith("/index.html")}
    assert len(publishedPages) == 21, "Compatibility must cover all 21 published guide pages"
    stagedPages = {path.relative_to(output).as_posix()
                   for path in (output / "guide").rglob("index.html")
                   if not path.is_relative_to(output / ARCHIVE)}
    currentMarkdown = Path(current[1]).with_suffix(".html").as_posix()
    assert (output / current[0]).read_bytes() == (root / current[0]).read_bytes(), (
        "A reviewed current HTML page must keep its original bytes"
    )
    assert (output / current[1]).read_bytes() == (root / current[1]).read_bytes(), (
        "A reviewed current Markdown page must keep its original bytes"
    )
    assert not (output / "guide/ru/index.html").exists(), (
        "A compatibility page must leave the current Markdown route for Jekyll"
    )
    currentPages = {name for name in publishedPages
                    if name.startswith(("guide/en/", "guide/ru/"))}
    assert stagedPages == currentPages - {currentMarkdown}, (
        "Compatibility must fill the missing released English and Russian guide pages"
    )

    for name in currentPages - {current[0], currentMarkdown}:
        original = (root / GUIDE_CUSTODY / "pages" / name).read_bytes()
        alias = (output / name).read_bytes()
        assert URL_ATTRIBUTES.sub(rb'\1""', alias) == URL_ATTRIBUTES.sub(rb'\1""', original), (
            f"The compatibility page must preserve headings, fragments and content in {name}"
        )
        frozen = PUBLIC_ARCHIVE + name.removeprefix("guide/").removesuffix("index.html")
        assert f'<link rel="canonical" href="{ORIGIN}{frozen}"'.encode() in alias, (
            f"The compatibility page must identify the frozen guide for {name}"
        )


@pytest.mark.parametrize("compatibility", (False, True))
def test_CurrentGuideHasAllLocalizedRoutesBesideTheArchive(
    tmp_path: Path, compatibility: bool,
) -> None:
    """Stage reviewed current guide sources and the archive without route collisions."""

    output = tmp_path / "product"
    PrepareProductSite(ROOT, output, guideCompatibility=compatibility)
    topics = {
        "/", "/agents/", "/ci/", "/findings/", "/guided-assessment/", "/intelligence/",
        "/quickstart/", "/reports/", "/saved-responses/", "/saved-web/", "/standards/",
        "/vision/", "/workspaces/",
    }

    for locale in ("en", "ru"):
        localeRoot = output / "guide" / locale
        productRoot = output if locale == "en" else output / locale
        productPage = (productRoot / "index.md").read_text(encoding="utf-8")
        route = f"{{{{ '/guide/{locale}/saved-web/' | relative_url }}}}"
        comparison = "show-how-ci-can-compare-two-observations"
        assert f'href="{route}"' in productPage and f'href="{route}#{comparison}"' in productPage, (
            f"The product demo and comparison must reach the current {locale} guide"
        )
        assert not list(localeRoot.rglob("index.html")), "Current routes must come from Jekyll"
        assert {"/" + page.relative_to(localeRoot).as_posix().removesuffix("index.md")
                for page in localeRoot.rglob("index.md")} == topics, (
            f"The current guide must stage exactly the declared topics for {locale}"
        )

        for topic in topics:
            page = localeRoot / topic.strip("/") / "index.md"
            source = page.read_text(encoding="utf-8").split("---", 2)[1]
            assert f"lang: {locale}\n" in source, page
            assert f'translations: "{topic}"\n' in source, page

    assert (output / TRAINING_DESTINATION).read_bytes() == (ROOT / TRAINING_FIXTURE).read_bytes(), (
        "The training download must match the canonical fixture bytes"
    )
    assert (output / ARCHIVE / "ru/quickstart/index.html").is_file(), (
        "The archived Russian quickstart disappeared during staging"
    )
    assert (output / ARCHIVE / "zh-cn/quickstart/index.html").is_file(), (
        "The archived Chinese quickstart disappeared during staging"
    )
    assert not (output / "guide/zh-cn").exists(), (
        "Staging must leave retired current guide URLs available for English redirects"
    )


def test_HandbookGenerationResolvesReviewableSourcesAndPreservesExamples(tmp_path: Path) -> None:
    """Check links in generated English chapters through the real staging entry point."""

    root = ProductSource(tmp_path / "root")
    sample = "[Example](../contracts/examples/finding.json)"
    (root / "docs/FINDINGS.md").write_text(
        "# Published topic\n\n"
        "[Handbook](INTELLIGENCE_CLI.md#receipts) [Design](adr/0016.md)\n\n"
        "[Schema](../contracts/finding.schema.json) "
        "[Finding](../contracts/examples/finding.json) "
        "[Local data](training-cve.json)\n\n"
        f"```markdown\n{sample}\n```\n",
        encoding="utf-8",
    )
    output = tmp_path / "product"
    PrepareProductSite(root, output)
    chapter = (output / "guide/en/findings/index.md").read_text(encoding="utf-8")
    assert '[Handbook](../intelligence/#receipts)' in chapter, (
        "The chapter link must retain the target handbook fragment"
    )
    revision = "https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0"
    assert f"[Design]({revision}/docs/adr/0016.md)" in chapter, (
        "Design references must point to the selected source revision"
    )
    assert f"[Schema]({revision}/contracts/finding.schema.json)" in chapter, (
        "The finding schema must resolve to its repository path"
    )
    assert f"[Finding]({revision}/contracts/examples/finding.json)" in chapter, (
        "The finding example must resolve to the selected JSON contract"
    )
    assert "[Local data](training-cve.json)" in chapter, (
        "The local sample must remain relative to its guide page"
    )
    assert sample in chapter, (
        "The example inside the code fence must remain literal"
    )


@pytest.mark.parametrize(("versions", "apiOrigin"), (
    ((), ORIGIN),
    (("0.3.0",), ORIGIN),
    (("0.3.0", "0.4.0"), ""),
), ids=("upstream", "only-older-edition-local", "retained-edition-local"))
def test_ArchivedGuidePreservesReviewedContentAndResolvesHistoricalLinks(
    tmp_path: Path, versions: tuple[str, ...], apiOrigin: str,
) -> None:
    """Check all staged HTML and assets against the original receipt and archive routes.

    Args:
        tmp_path: Disposable output root for the real reviewed guide fixture.
        versions: Released API editions selected for the assembled site.
        apiOrigin: Expected origin prefix for links into the released 0.4.0 API.
    """
    output = tmp_path / "product"
    PrepareProductSite(ROOT, output, localApiVersions=versions)
    custody = ROOT / GUIDE_CUSTODY
    receipt = json.loads((custody / "receipt.json").read_bytes())
    stableApi = {f"/1337/api/0.4.0/{locale}/" for locale in ("en", "ru", "zh-cn")}
    currentHomes = {"en": "/1337/", "ru": "/1337/ru/", "zh-cn": "/1337/zh-cn/"}
    host = urlsplit(ORIGIN).netloc

    for name, entry in receipt["files"].items():
        original = (custody / "pages" / name).read_bytes()
        relative = name.removeprefix("guide/")
        destination = output / ARCHIVE / relative
        archived = destination.read_bytes()
        assert hashlib.sha256(original).hexdigest() == entry["sha256"], name

        if not name.endswith(".html"):
            assert archived == original, f"Archived asset bytes changed: {name}"
            continue

        assert URL_ATTRIBUTES.sub(rb'\1""', archived) == URL_ATTRIBUTES.sub(rb'\1""', original), (
            f"Content outside URL attributes changed: {name}"
        )
        assert [match[0] for match in CODE_SAMPLE.finditer(archived)] == [
            match[0] for match in CODE_SAMPLE.finditer(original)
        ], f"Code samples changed: {name}"
        pagePath = PUBLIC_ARCHIVE + relative.removesuffix("index.html")
        pageUrl = ORIGIN + pagePath
        page = archived.decode("utf-8")
        assert f'<link rel="canonical" href="{pageUrl}"' in page, name
        assert f'<meta property="og:url" content="{pageUrl}"' in page, name
        locale = relative.split("/")[0]
        assert f'<a href="{currentHomes[locale]}">1337 Security Workbench</a>' in page, name
        references = HtmlReferences()
        references.feed(page)
        apiLinks = set()

        for href in references.references:
            target = urlsplit(urljoin(pageUrl, href))

            if target.netloc != host:
                continue

            if target.path.startswith("/1337/api/"):
                assert href == apiOrigin + target.path, (
                    f"{name} must open {apiOrigin + target.path}, got {href}"
                )
                apiLinks.add(target.path)

            if target.path.startswith(("/1337/guide/", "/1337/static/")):
                assert target.path.startswith(PUBLIC_ARCHIVE), f"{name} escaped to {href}"
                internal = urlunsplit(("", "", target.path, target.query, target.fragment))
                assert LinkTarget(output, destination, internal, "/1337") is not None, href

        assert apiLinks == stableApi, f"{name} must link to the three released API destinations"
        navigation = page.split('class="documentation-links">', 1)[1].split("</nav>", 1)[0]

        for route in sorted(stableApi):
            assert navigation.count(f'href="{apiOrigin}{route}"') == 1, (
                f"The navigation in {name} must link to {route} exactly once"
            )

        originalReferences = HtmlReferences()
        originalReferences.feed(original.decode("utf-8"))
        originalUrl = ORIGIN + entry["published_path"]

        for href in originalReferences.references:
            target = urlsplit(urljoin(originalUrl, href))

            if target.netloc != host or not target.path.startswith((
                "/1337/guide/", "/1337/static/", "/1337/api/",
            )):
                assert href in references.references, f"Historical outgoing URL changed: {href}"


@pytest.mark.parametrize("topic", ("", "quickstart/", "agents/", "ci/"))
def test_ArchiveLanguageSwitchesFollowTheSamePage(tmp_path: Path, topic: str) -> None:
    """Follow all listed languages for every topic originally translated in the release.

    Args:
        tmp_path: Disposable staging fixture root.
        topic: Chapter directory shared by all three locales, or empty for the guide home.
    """
    output = tmp_path / "product"
    PrepareProductSite(ROOT, output)
    languages = ("en", "ru", "zh-CN")

    for current in languages:
        page = (output / ARCHIVE / current.lower() / topic / "index.html").read_text(
            encoding="utf-8",
        )

        for language in languages:
            route = f"{PUBLIC_ARCHIVE}{language.lower()}/{topic}"
            assert f'lang="{language}" hreflang="{language}" href="{route}"' in page, route
            assert f'hreflang="{language}" href="{ORIGIN}{route}"' in page, route

    for locale in ("ru", "zh-cn"):
        assert not (output / ARCHIVE / locale / "reports").exists(), (
            f"The release had no {locale} report guide"
        )


@pytest.mark.parametrize("locale", ("ru", "zh-cn"))
def test_UntranslatedArchiveTopicsKeepEnglishLabelsAndLinks(tmp_path: Path, locale: str) -> None:
    """Keep the original English fallback labels and an archived deep link.

    Args:
        tmp_path: Disposable staging fixture root.
        locale: Original non-English locale with links to English-only chapters.
    """
    output = tmp_path / "product"
    PrepareProductSite(ROOT, output)
    quickstart = output / ARCHIVE / locale / "quickstart/index.html"
    content = quickstart.read_text(encoding="utf-8")
    reference = "../../en/reports/"
    retained = ROOT / GUIDE_CUSTODY / "pages" / f"guide/{locale}/quickstart/index.html"
    originalLink = re.search(
        rf'<a href="{re.escape(reference)}">[^<]+</a>', retained.read_text(encoding="utf-8"),
    )
    assert originalLink is not None, f"The retained {locale} guide must have the English fallback"
    assert originalLink[0] in content, (
        "The fallback must preserve the original label identifying the chapter as English"
    )
    assert LinkTarget(output, quickstart, reference, "/1337") == (
        output / ARCHIVE / "en/reports/index.html", "",
    ), "The fallback must route to the archived English chapter"
    ciPage = output / ARCHIVE / locale / "ci/index.html"
    anchor = "show-how-ci-can-compare-two-observations"
    deepReference = f"../../en/saved-web/#{anchor}"
    assert f'href="{deepReference}"' in ciPage.read_text(encoding="utf-8"), deepReference
    assert LinkTarget(output, ciPage, deepReference, "/1337") == (
        output / ARCHIVE / "en/saved-web/index.html", anchor,
    ), "The fallback fragment must resolve inside the archived English guide"


def test_ArchiveRewriteIgnoresExamplesAndPreservesAttributeSyntax() -> None:
    """Change real URL attributes without rewriting literal examples or quoted neighbors."""
    example = (
        '<code>&lt;a href="/1337/guide/en/"&gt;Example&lt;/a&gt;</code>\n'
        '<!-- <a href="/1337/guide/en/">Example</a> -->\n'
        '<script>const text = \'<a href="/1337/guide/en/">Example</a>\';</script>\n'
    )
    link = (
        '<a title=\'Example href="/1337/guide/en/"\' '
        'href=/1337/guide/en/?a=1&amp;b=2#topic>Guide</a>'
    )
    revisedLink = link.replace("href=/1337/guide/en/", f"href={PUBLIC_ARCHIVE}en/")
    parser = ArchivedGuideLinks(
        example + link, f"{ORIGIN}/1337/guide/en/", f"{ORIGIN}{PUBLIC_ARCHIVE}en/",
        {"/1337/guide/en/": f"{PUBLIC_ARCHIVE}en/"},
    )
    assert parser.Render() == example + revisedLink, (
        "Only the live URL attribute may be rewritten, preserving query and fragment"
    )


@pytest.mark.parametrize(("relative", "append"), [
    ("receipt.json", False),
    ("pages/static/main.js", False),
    ("pages/guide/en/index.html", True),
])
def test_ArchiveSourceTamperingPreventsStaging(
    tmp_path: Path, relative: str, append: bool,
) -> None:
    """Reject changed receipt or retained content before any artifact is created.

    Args:
        tmp_path: Isolated root for the source fixture and attempted output.
        relative: Path to the receipt or payload to change, relative to guide custody.
        append: Whether to change the file length instead of flipping one existing byte.
    """
    root = ProductSource(tmp_path / "root")
    file = root / GUIDE_CUSTODY / relative
    raw = file.read_bytes()
    file.write_bytes(raw + b"\n" if append else bytes((raw[0] ^ 1,)) + raw[1:])
    output = tmp_path / "product"

    with pytest.raises(ValueError, match="differs from the original Pages receipt"):
        PrepareProductSite(root, output)

    assert not output.exists(), "Tampered custody must not be staged"


def test_MissingSourceDoesNotCreatePartialOutput(tmp_path: Path) -> None:
    """Reject incomplete input before creating a public staging directory."""

    root = ProductSource(tmp_path / "root")
    (root / "sitemap.xml").unlink()
    output = tmp_path / "output"

    with pytest.raises(ValueError, match="Missing reviewed"):
        PrepareProductSite(root, output)

    assert not output.exists(), "Incomplete input left public staging state"


def test_ExistingOutputIsPreserved(tmp_path: Path) -> None:
    """Reject reusing an old artifact instead of covering a failed fresh build."""

    root = ProductSource(tmp_path / "root")
    output = tmp_path / "output"
    output.mkdir()
    marker = output / "prior"
    marker.write_text("retain", encoding="utf-8")

    with pytest.raises(FileExistsError):
        PrepareProductSite(root, output)

    assert marker.read_text() == "retain", "Existing artifact was overwritten"


@pytest.mark.parametrize("relative", ("index.md", f"{GUIDE_CUSTODY}/pages/static/main.js"))
def test_SourceSymlinkIsRejected(tmp_path: Path, relative: str) -> None:
    """Reject a symbolic link substituted for a regular reviewed input.

    Args:
        tmp_path: Isolated root for the symlink fixture and attempted output.
        relative: Product or custody file to replace with a link to a different file.
    """

    root = ProductSource(tmp_path / "root")
    source = root / relative
    source.unlink()

    try:
        source.symlink_to(root / "llms.txt")

    except OSError:
        pytest.skip("The platform does not permit test symlinks")

    with pytest.raises(ValueError, match="symbolic"):
        PrepareProductSite(root, tmp_path / "output")


def test_AllowlistMatchesReviewedSiteBoundary() -> None:
    """Keep the executable staging allowlist tied to the existing site contract."""

    source = Path(__file__).with_name("test_pages_source.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    expected = next(
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "SITE_SOURCE_FILES"
                for target in node.targets)
    )
    assert set(PRODUCT_SOURCES) == expected, "Public source allowlists diverged"


@pytest.mark.parametrize("versions", ((), ("0.3.0",), ("0.4.0",), ("0.4.0", "0.3.0")))
def test_StagingCliProducesOnlyFreshReviewedOutput(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, versions: tuple[str, ...],
) -> None:
    """Stage selected API editions as private Jekyll data through the real CLI."""

    root = ProductSource(tmp_path / "root")
    output = tmp_path / "output"
    arguments = ["stage", "--root", str(root), "--output", str(output)]

    for version in versions:
        arguments.extend(("--local-api-version", version))

    monkeypatch.setattr(sys, "argv", arguments)
    assert Main() == 0, "A valid product staging invocation failed"
    assert (output / "index.md").read_text() == "index.md", "CLI failed to stage reviewed source"
    localData = output / "_data/local_api_versions.json"

    if versions:
        assert json.loads(localData.read_text(encoding="utf-8")) == sorted(versions), (
            "The archive-link template must receive precisely the selected editions"
        )

    else:
        assert not localData.exists(), "A standalone build must use the published API URLs"


def test_StagingRejectsUnknownLocalApiVersion(tmp_path: Path) -> None:
    """Reject unknown API editions before creating a product staging directory."""

    root = ProductSource(tmp_path / "root")
    output = tmp_path / "product"

    with pytest.raises(ValueError, match="Unsupported local API version"):
        PrepareProductSite(root, output, localApiVersions=("0.5.0",))

    assert not output.exists(), "An invalid edition must not leave partial product sources"


def test_CopyFailureRollsBackFreshOutput(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed copy must not leave an apparently publishable partial product source."""

    root = ProductSource(tmp_path / "root")
    output = tmp_path / "output"

    def FailCopy(*args: object, **kwargs: object) -> None:
        """Simulate failure at the file-system copy boundary."""

        raise OSError("controlled copy failure")

    monkeypatch.setattr(shutil, "copyfile", FailCopy)

    with pytest.raises(OSError, match="controlled copy failure"):
        PrepareProductSite(root, output)

    assert not output.exists(), "Failed staging retained partial public output"


def test_OutputCannotCoverSourceTree(tmp_path: Path) -> None:
    """Existing source roots cannot become disposable output directories."""

    root = ProductSource(tmp_path / "root")

    with pytest.raises(FileExistsError):
        PrepareProductSite(root, root)


@pytest.mark.parametrize("linked_part", ("source-root", "output-parent"))
def test_LinkedBoundariesAreRejected(tmp_path: Path, linked_part: str) -> None:
    """Reject symbolic repository and destination parents before any file is copied."""

    root = ProductSource(tmp_path / "root")
    linked = tmp_path / "linked"

    try:
        linked.symlink_to(root, target_is_directory=True)

    except OSError:
        pytest.skip("The platform does not permit directory symlinks")

    with pytest.raises(ValueError, match="symbolic"):
        if linked_part == "source-root":
            PrepareProductSite(linked, tmp_path / "output")

        else:
            PrepareProductSite(root, linked / "new-output")
