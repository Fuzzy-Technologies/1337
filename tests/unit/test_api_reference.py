# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify static API inventory and generated-output fail-closed boundaries."""

import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import tomlkit

from tools import locale_documentation as LOCALE

ROOT = Path(__file__).resolve().parents[2]
REFERENCE_STYLESHEET = "assets/stylesheets/1337.css"
SPEC = importlib.util.spec_from_file_location(
    "api_reference", ROOT / "tools/build_api_reference.py"
)
assert SPEC is not None and SPEC.loader is not None, "API reference builder must be loadable"
API = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = API
SPEC.loader.exec_module(API)


def test_SavedModelReferenceExampleReadsExistingModel(tmp_path: Path) -> None:
    """Run the authored Python example against an empty saved model without writes."""

    from fuzzy1337.model import LocalModelStore
    from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

    page = ROOT / "docs/site/content/en/api/fuzzy1337.reporting.md"
    example = re.search(r"^```python\n(.*?)^```$", page.read_text(encoding="utf-8"), re.M | re.S)
    assert example is not None, "The reporting API reference must include its Python example"
    root = tmp_path.resolve() / "portal-review" / "workspace"
    root.parent.mkdir()
    LocalWorkspaceStore(root).Create(WorkspaceConfiguration("Synthetic report"), "report-demo")
    LocalModelStore(root).Create()
    savedModel = (root / "state/model/model.json").read_bytes()
    digest = hashlib.sha256(savedModel.removesuffix(b"\n")).hexdigest()
    originalPaths = sorted(root.rglob("*"))
    originalFiles = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in originalPaths if path.is_file()
    }

    result = subprocess.run(
        [sys.executable, "-I", "-c", example.group(1)], cwd=tmp_path.resolve(),
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "Model revision: 0", f"Snapshot SHA-256: {digest}", "Saved findings: 0",
        "Scan completeness: not-assessed",
    ], "The example must identify the saved revision without claiming coverage"
    assert sorted(root.rglob("*")) == originalPaths, "The example must not create workspace paths"
    assert {
        path: (path.read_bytes(), path.stat().st_mtime_ns) for path in originalFiles
    } == originalFiles, "The example must not write workspace files"


@pytest.mark.parametrize("requirement", [
    line.strip()
    for line in (ROOT / "docs/requirements-api.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#")
])
def test_DocumentationDirectRequirementMatchesHashedLock(requirement: str) -> None:
    """Prevent documentation upgrades from silently using an outdated renderer lock."""

    lockedRequirements = {
        line.split(" ", 1)[0]
        for line in (ROOT / "docs/requirements-api.lock").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith(("#", " "))
    }
    assert requirement in lockedRequirements, (
        f"{requirement} is absent from the documentation lock; regenerate the hashed lock "
        "before validating or publishing upgraded documentation tooling"
    )



def test_ReferenceBrandingRetainsApprovedArtworkAndThemeControls() -> None:
    """Bind header/favicon to unchanged product art and preserve theme controls."""

    import yaml

    config = yaml.safe_load((ROOT / "docs/site/mkdocs.yml").read_text(encoding="utf-8"))
    theme = config["theme"]
    asset = "assets/images/1337-logo.png"
    assert theme["logo"] == theme["favicon"] == asset, (
        'The documentation header and favicon must both select the approved project artwork'
    )
    canonical = (ROOT / "static/images/1337-logo.png").read_bytes()
    assert (ROOT / "docs/site/content/en" / asset).read_bytes() == canonical, (
        'Published branding bytes must exactly match the repository-approved image'
    )
    assert canonical[:8] == b"\x89PNG\r\n\x1a\n", (
        'The selected branding asset must be a real PNG rather than a renamed incompatible file'
    )
    width, height = struct.unpack(">II", canonical[16:24])
    assert width > height > 0, "Use the existing natural landscape aspect ratio without cropping"
    assert theme["palette"][0]["scheme"] == "slate", "Dark appearance must remain the default"
    assert {palette["scheme"] for palette in theme["palette"]} == {"slate", "default"}, (
        'Both existing dark and light documentation palettes must remain available'
    )
    assert all("toggle" in palette for palette in theme["palette"]), (
        'Each documentation palette must retain its interactive theme toggle'
    )
    assert {item["lang"] for item in config["extra"]["alternate"]} == {"en", "ru", "zh-CN"}, (
        'Documentation language navigation must retain English, Russian and Chinese routes'
    )


def RelativeLuminance(rgb: str) -> float:
    """Return the WCAG relative luminance of a six-digit sRGB color."""

    channels = [int(rgb[index:index + 2], 16) / 255 for index in (0, 2, 4)]
    linear = [
        value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
        for value in channels
    ]

    return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))


@pytest.mark.parametrize("scheme", ("slate", "default"))
def test_ReferenceControlsKeepReadableText(scheme: str) -> None:
    """Require normal-text contrast on the search status and navigation controls."""

    css = (ROOT / "docs/site/content/en" / REFERENCE_STYLESHEET).read_text(encoding="utf-8")
    schemeRules = css.split(f'[data-md-color-scheme="{scheme}"] {{', 1)[1].split("}", 1)[0]
    colors = dict(re.findall(r"(--reference-[\w-]+):\s*#([\da-f]{6});", schemeRules))
    inherited = dict(re.findall(r"(--md-[\w-]+):\s*var\((--reference-[\w-]+)\);", css))
    backgrounds = {
        selector.strip(): color
        for selectors, color in re.findall(
            r"^(\.[^{}]+)\{\s*background-color:\s*var\((--reference-[\w-]+)\);\s*\}",
            css, flags=re.MULTILINE,
        )
        for selector in selectors.split(",")
    }
    controls = {
        ".md-search-result__meta": "--md-default-fg-color--light",
        ".md-nav--primary .md-nav[data-md-level] > .md-nav__title": "--md-default-fg-color--light",
        ".md-select__link:focus": "--md-accent-fg-color",
    }

    for selector, foreground in controls.items():
        background = backgrounds.get(selector, inherited["--md-default-fg-color--lightest"])
        darker, lighter = sorted((
            RelativeLuminance(colors[inherited[foreground]]),
            RelativeLuminance(colors[background]),
        ))
        ratio = (lighter + 0.05) / (darker + 0.05)
        assert ratio >= 4.5, f"{selector} text contrast in {scheme} is {ratio:.2f}:1"


def SmallProject(parent: Path) -> tuple[Path, Path]:
    """Create a minimal static source and matching installed-wheel layout fixture."""

    root = parent / "project"
    installed = parent / "installed"
    source = root / "src/docfixture/__init__.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        '\"\"\"Static fixture that rejects runtime imports.\"\"\"\n\n'
        'raise RuntimeError("Security runtime must never execute")\n\n'
        'def Execute(value: int) -> int:\n'
        '    \"\"\"Return the documented input value.\"\"\"\n\n'
        '    return value\n'
    )
    (installed / "docfixture").mkdir(parents=True)
    shutil.copyfile(source, installed / "docfixture/__init__.py")
    (installed / "1337-1.0.dist-info").mkdir()
    docs = root / "docs"
    (docs / "i18n").mkdir(parents=True)
    content = docs / "site/content/en"
    (content / "assets/mathjax").mkdir(parents=True)
    (content / "assets/images").mkdir()
    shutil.copyfile(ROOT / "static/images/1337-logo.png",
                    content / "assets/images/1337-logo.png")
    stylesheet = content / REFERENCE_STYLESHEET
    stylesheet.parent.mkdir()
    shutil.copyfile(ROOT / "docs/site/content/en" / REFERENCE_STYLESHEET, stylesheet)
    navigation = (ROOT / "docs/site/content/en/index.md").read_text(encoding="utf-8").split(
        '\n<a id="language-and-edition"></a>\n\n', 1,
    )[1]
    (content / "index.md").write_text(
        "# Static fixture\n\n$value$\n\n"
        "[Illustrative product route](/1337/) and "
        "[Illustrative versions route](/1337/versions/en/) and "
        "[Illustrative quickstart](https://fuzzy-technologies.com/1337/guide/en/quickstart/).\n\n"
        "## Open your first offline report { #try-the-release }\n\n"
        "See the [operator quickstart]"
        "(https://fuzzy-technologies.com/1337/guide/en/quickstart/).\n\n"
        "See the [saved web demo guide](/1337/guide/en/saved-web/).\n\n"
        f"```\n{navigation}```\n\n{navigation}",
        encoding="utf-8",
    )
    (content / "api.md").write_text("# Fixture contract\n\n::: docfixture\n")
    (content / "assets/mathjax/tex-mml-svg.js").write_text("/* Formula renderer fixture. */\n")
    (docs / "i18n/project.toml").write_text(
        'packageNames = ["docfixture"]\ncontentRoot = "docs/site/content"\n'
        'unitManifest = "docs/i18n/units.toml"\nbuildRoot = "_build/docs"\n'
        'apiCoverageManifest = "docs/site/api-coverage.toml"\n'
        'publicationPath = "/1337"\nlocales = ["en", "ru", "zh-cn"]\n'
    )
    (docs / "site/api-coverage.toml").write_text(
        '[[surfaces]]\nmodule = "docfixture"\nsource = "src/docfixture/__init__.py"\n'
        'mode = "authored"\npage = "api.md"\n'
    )
    (docs / "i18n/units.toml").write_text(
        '[[units]]\nid = "symbol:docfixture.Execute"\nkind = "symbol"\n'
        'sourcePath = "src/docfixture/__init__.py"\n'
        '[units.translations.ru]\nstate = "missing"\n'
        '[units.translations.zh-cn]\nstate = "missing"\n'
    )
    shutil.copyfile(ROOT / "docs/site/content/en/assets/locale-links.js",
                    content / "assets/locale-links.js")
    shutil.copytree(ROOT / "docs/site/overrides", docs / "site/overrides")
    shutil.copyfile(ROOT / "docs/site/mkdocs.yml", docs / "site/mkdocs.yml")

    return root, installed


def ReviewFixturePages(
    root: Path, pages: dict[str, bytes], *,
    symbols: dict[tuple[str, str], bytes] | None = None,
) -> None:
    """Record synthetic translation reviews using the canonical fixture inventory."""

    project = root / "docs/i18n/project.toml"
    project.write_text(project.read_text(encoding="utf-8") + (
        'schemaVersion = 1\nprojectId = "fixture"\nprojectName = "Fixture"\nsourceLocale = "en"\n'
        'requireReviewedPageTranslationHashes = true\n'
        '[branding]\norganization = "Fixture"\nassetRoot = "docs/site/content/en/assets"\n'
        '[glossaries]\nru = "docs/i18n/ru.toml"\nzh-cn = "docs/i18n/zh-cn.toml"\n'
    ), encoding="utf-8")
    targetLocales = ("ru", "zh-cn")

    for locale in targetLocales:
        (root / f"docs/i18n/{locale}.toml").write_text(
            f'schemaVersion = 1\nlocale = "{locale}"\nterms = []\n', encoding="utf-8",
        )

    pageRoot = root / "docs/site/content/ru"
    pageRoot.mkdir()
    records = []

    for unit in LOCALE.DiscoverCanonicalUnits(root, API.ReadManifest(root)):
        sourceHash = LOCALE.CanonicalHash(unit)
        translations = {locale: {"state": "missing"} for locale in targetLocales}
        page = Path(unit.source_path).name

        if unit.kind == "page" and page in pages:
            translated = pageRoot / page
            content = pages[page]
            translated.write_bytes(content)
            translations["ru"] = {
                "state": "approved", "path": translated.relative_to(root).as_posix(),
                "reviews": [{
                    "role": role, "reviewer": "fixture-reviewer",
                    "reviewedAt": "2026-01-02T03:04:05Z", "reviewedSourceHash": sourceHash,
                    "reviewedTranslationHash": f"sha256:{hashlib.sha256(content).hexdigest()}",
                } for role in ("editorial", "technical")],
            }

        for (locale, identifier), content in (symbols or {}).items():
            if unit.identifier != identifier:
                continue

            name = identifier.removeprefix("symbol:")
            translated = root / f"docs/i18n/symbols/{locale}/{name}.txt"
            translated.parent.mkdir(parents=True, exist_ok=True)
            translated.write_bytes(content)
            translations[locale] = {
                "state": "approved", "path": translated.relative_to(root).as_posix(),
                "reviews": [{
                    "role": role, "reviewer": "fixture-reviewer",
                    "reviewedAt": "2026-01-02T03:04:05Z", "reviewedSourceHash": sourceHash,
                    "reviewedTranslationHash": f"sha256:{hashlib.sha256(content).hexdigest()}",
                } for role in ("editorial", "technical")],
            }

        records.append({
            "id": unit.identifier, "kind": unit.kind, "sourcePath": unit.source_path,
            "sourceHash": sourceHash, "reviewClass": "technical", "translations": translations,
        })

    (root / "docs/i18n/units.toml").write_text(
        tomlkit.dumps({"schemaVersion": 1, "units": records}), encoding="utf-8",
    )


@pytest.mark.parametrize("mutation,diagnostic", (
    ('mode = "authored"', "static authored/exports mode"),
    ('module = "docfixture"', "declared package"),
    ('page = "api.md"', "document the declared module"),
))
def test_InvalidInventoryContractsAreRejected(
    tmp_path: Path, mutation: str, diagnostic: str
) -> None:
    """Reject unsupported discovery, foreign ownership, and absent authored pages."""

    root, _ = SmallProject(tmp_path)
    manifest = root / "docs/site/api-coverage.toml"
    replacement = {
        'mode = "authored"': 'mode = "inspection"',
        'module = "docfixture"': 'module = "foreignpackage"',
        'page = "api.md"': 'page = "missing.md"',
    }[mutation]
    manifest.write_text(manifest.read_text().replace(mutation, replacement))

    with pytest.raises(ValueError, match=diagnostic):
        API.ValidateInventory(root, API.ReadManifest(root))


@pytest.mark.parametrize("relative", (
    "", "../outside", "/outside", "docs\\unsafe.toml", "C:/outside", "C:outside",
    "//server/outside",
))
def test_LocalInputsRejectAbsoluteTraversalAndForeignSeparators(
    tmp_path: Path, relative: str
) -> None:
    """Reject path syntax that can escape or change meaning across operating systems."""

    with pytest.raises(ValueError, match="project-relative"):
        API.LocalInput(tmp_path, relative)


def test_LocalInputsRejectSymlinkComponents(tmp_path: Path) -> None:
    """Reject indirect paths even when the symlink points back inside the checkout."""

    if sys.platform == "win32":
        pytest.skip("Creating symbolic links requires elevated Windows permission")

    root = tmp_path / "project"
    root.mkdir()
    (root / "contained").mkdir()
    (root / "internal-link").symlink_to(root / "contained", target_is_directory=True)

    with pytest.raises(ValueError, match="cannot follow symlinks"):
        API.LocalInput(root, "internal-link/page.md")

    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "external-link").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ValueError, match="escapes the project"):
        API.LocalInput(root, "external-link/page.md")


def test_ManifestRejectsUnsafeFieldsAndGlossaryPaths(tmp_path: Path) -> None:
    """Reject both standard manifest paths and localized glossary paths outside the checkout."""

    root, _ = SmallProject(tmp_path)
    manifest = root / "docs/i18n/project.toml"
    original = manifest.read_text()
    manifest.write_text(original.replace('buildRoot = "_build/docs"', 'buildRoot = "../outside"'))

    with pytest.raises(ValueError, match="project-relative"):
        API.ReadManifest(root)

    manifest.write_text(original + '\n[glossaries]\nru = "../outside.toml"\n')

    with pytest.raises(ValueError, match="project-relative"):
        API.ReadManifest(root)


@pytest.mark.parametrize("declaration", (
    'latestApiSearchTerms = []', '[latestApiSearchTerms.en]', '[latestApiSearchTerms.uk]',
    '[latestApiSearchTerms]\nru = []',
))
def test_OperatorSearchRequiresDeclaredTargetLocaleTables(tmp_path: Path, declaration: str) -> None:
    """Reject nonlocalized, undeclared and malformed operator term tables."""

    root, _ = SmallProject(tmp_path)
    with (root / "docs/i18n/project.toml").open("a", encoding="utf-8") as manifest:
        manifest.write(f"\n{declaration}\n")

    with pytest.raises(ValueError, match="must use declared target locales"):
        API.ReadManifest(root)


def test_InventoryRejectsUnsafeAuthoredPagePath(tmp_path: Path) -> None:
    """Do not follow page paths that escape the canonical content root."""

    root, _ = SmallProject(tmp_path)
    manifest = root / "docs/site/api-coverage.toml"
    manifest.write_text(manifest.read_text().replace('page = "api.md"', 'page = "../api.md"'))

    with pytest.raises(ValueError, match="project-relative"):
        API.ValidateInventory(root, API.ReadManifest(root))


def test_MissingCanonicalUnitManifestFailsClosed(tmp_path: Path) -> None:
    """Require canonical locale inventory before discovering or publishing API symbols."""

    root, _ = SmallProject(tmp_path)
    (root / "docs/i18n/units.toml").unlink()

    with pytest.raises(FileNotFoundError):
        API.ValidateInventory(root, API.ReadManifest(root))


def test_InventoryRejectsDuplicateAndUnexplainedExclusions(tmp_path: Path) -> None:
    """Prevent duplicate source ownership and exclusions that hide undocumented modules."""

    root, _ = SmallProject(tmp_path)
    manifest = root / "docs/site/api-coverage.toml"
    original = manifest.read_text()
    manifest.write_text(original + "\n" + original)

    with pytest.raises(ValueError, match="every source module exactly once"):
        API.ValidateInventory(root, API.ReadManifest(root))

    manifest.write_text(
        '[[moduleExclusions]]\nsource = "src/docfixture/__init__.py"\nreason = ""\n'
    )

    with pytest.raises(ValueError, match="explicit reason"):
        API.ValidateInventory(root, API.ReadManifest(root))

    manifest.write_text(manifest.read_text().replace(
        'reason = ""', 'reason = "Executable wrapper"'
    ))

    assert API.ValidateInventory(root, API.ReadManifest(root)) == [], (
        "An explained exclusion must remain an explicit reviewed manifest decision"
    )


def test_OutputRequiresSearchAndModuleAnchors(tmp_path: Path) -> None:
    """Require the search artifact and declared module page before accepting a reference."""

    with pytest.raises(ValueError, match="missing the search index"):
        API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")

    (tmp_path / "search").mkdir()
    (tmp_path / "search/search_index.json").write_text("{}")
    module = {"module": "docfixture", "page": "api.md", "symbols": []}

    with pytest.raises(ValueError, match="module anchor is missing"):
        API.CheckOutput(tmp_path, [module], "/1337/api/latest/en/")


def test_MissingCanonicalSearchEntryFailsBeforeRewritingIndex(tmp_path: Path) -> None:
    """Reject an index that omits an inventoried public section."""

    index = tmp_path / "search/search_index.json"
    index.parent.mkdir()
    original = b'{"docs":[{"location":"api/#docfixture"}]}'
    index.write_bytes(original)
    module = {"module": "docfixture", "page": "api.md", "symbols": ["docfixture.Execute"]}

    with pytest.raises(ValueError, match=r"search is missing.*docfixture\.Execute"):
        API.AddSearchMetadata(tmp_path, [module])

    assert index.read_bytes() == original, "A failed update must retain the original index bytes"


@pytest.mark.parametrize(("target", "phrases", "diagnostic"), (
    ("docfixture.Hidden", ["fixture evidence"], "unknown identifiers"),
    ("docfixture.Execute", [], "requires phrases"),
    ("docfixture.Execute", [" "], "requires phrases"),
    ("docfixture.Execute", "fixture evidence", "requires phrases"),
))
def test_OperatorSearchRejectsInvalidMetadata(
    tmp_path: Path, target: str, phrases: Any, diagnostic: str,
) -> None:
    """Reject nonpublic destinations and malformed phrases before writing the index."""

    index = tmp_path / "search/search_index.json"
    index.parent.mkdir()
    original = json.dumps({"docs": [
        {"location": f"api/#{anchor}"}
        for anchor in ("docfixture", "docfixture.Execute", "docfixture.Hidden")
    ]}).encode()
    index.write_bytes(original)
    module = {"module": "docfixture", "page": "api.md", "symbols": ["docfixture.Execute"]}

    with pytest.raises(ValueError, match=diagnostic):
        API.AddSearchMetadata(tmp_path, [module], {target: phrases})

    assert index.read_bytes() == original, "Rejecting operator terms must preserve the index bytes"


def test_OutputRequiresSourceAndFormulaResources(tmp_path: Path) -> None:
    """Reject rendering configurations that suppress source contracts or formula resources."""

    (tmp_path / "search").mkdir()
    (tmp_path / "search/search_index.json").write_text("{}")
    (tmp_path / "api").mkdir()
    apiPage = tmp_path / "api/index.html"
    apiPage.write_text('<h1 id="docfixture">Fixture</h1>')
    (tmp_path / "index.html").write_text('<p class="arithmatex">Formula</p>')
    module = {"module": "docfixture", "page": "api.md", "symbols": []}

    with pytest.raises(ValueError, match="statically analyzed source blocks"):
        API.CheckOutput(tmp_path, [module], "/1337/api/latest/en/")

    apiPage.write_text(apiPage.read_text() + '<details class="mkdocstrings-source"></details>')

    with pytest.raises(ValueError, match="locally hosted SVG renderer"):
        API.CheckOutput(tmp_path, [module], "/1337/api/latest/en/")

    assets = tmp_path / "assets/mathjax"
    assets.mkdir(parents=True)
    (assets / "tex-mml-svg.js").write_text("/* Local resource fixture. */")

    assert API.CheckOutput(tmp_path, [module], "/1337/api/latest/en/")["pages"] == 2, (
        "All mandatory output resources must permit the generated reference"
    )


def test_OutputResolvesDirectoryAbsoluteAndExternalLinks(tmp_path: Path) -> None:
    """Resolve local cross-page links while ignoring external and product-site routes."""

    (tmp_path / "search").mkdir()
    (tmp_path / "search/search_index.json").write_text("{}")
    (tmp_path / "linked").mkdir()
    (tmp_path / "linked/index.html").write_text('<h1 id="target">Linked page</h1>')
    (tmp_path / "index.html").write_text(
        '<a href="linked/#target">Relative</a>'
        '<a href="/1337/api/latest/en/linked/#target">Absolute</a>'
        '<a href="https://example.invalid/">External</a>'
        '<a href="/1337/">Product site</a><img src="">'
    )

    assert API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")["pages"] == 2, (
        "Relative and absolute reference links must resolve against the same output tree"
    )


def test_OutputChecksSiblingLocaleDestinationsWithinLatestEdition(tmp_path: Path) -> None:
    """Resolve a language link within the staged edition and validate its fragment."""

    edition = tmp_path / "latest"
    english = edition / "en"
    baseUrl = "/1337/api/latest/en/"
    (english / "search").mkdir(parents=True)
    (english / "search/search_index.json").write_text("{}")
    reporting = english / "api/reporting"
    reporting.mkdir(parents=True)
    page = reporting / "index.html"
    sibling = edition / "ru/api/reporting"
    sibling.mkdir(parents=True)
    (sibling / "index.html").write_text('<h1 id="snapshot">Report snapshot</h1>')
    (tmp_path / "outside.html").write_text("Outside the edition")
    languageLink = '<a class="md-select__link" hreflang="ru" href="{}">Russian</a>'
    route = "../../../ru/api/reporting/#snapshot"
    page.write_text(languageLink.format(route))

    assert API.CheckOutput(english, [], baseUrl, editionRoot=edition)["pages"] == 1, (
        "A sibling language page must be checked without adding it to this locale's inventory"
    )

    with pytest.raises(ValueError, match="Broken generated local link"):
        API.CheckOutput(english, [], baseUrl)

    page.write_text(f'<a href="{route}">Ordinary link</a>')

    with pytest.raises(ValueError, match="Broken generated local link"):
        API.CheckOutput(english, [], baseUrl, editionRoot=edition)

    page.write_text(languageLink.format("../../../ru/api/reporting/#absent"))

    with pytest.raises(ValueError, match="Broken generated anchor"):
        API.CheckOutput(english, [], baseUrl, editionRoot=edition)

    for route in ("../../../zh-cn/api/reporting/", "../../../../outside.html"):
        page.write_text(languageLink.format(route))

        with pytest.raises(ValueError, match="Broken generated local link"):
            API.CheckOutput(english, [], baseUrl, editionRoot=edition)


def test_SharedDirectoryLookupStillChecksEveryAnchorAndOriginalPath(tmp_path: Path) -> None:
    """Validate original path segments and each anchor when links share a destination."""

    (tmp_path / "search").mkdir()
    (tmp_path / "search/search_index.json").write_text("{}")
    (tmp_path / "linked").mkdir()
    (tmp_path / "linked/index.html").write_text('<h1 id="exists">Page</h1>')
    (tmp_path / "regular-file").write_text("Not a directory")
    page = tmp_path / "index.html"
    valid = (
        '<h1 id="root">Root</h1><a href="#root">Current page</a>'
        '<a href="linked/#exists">Valid</a>'
    )
    page.write_text(
        valid + '<a href="linked/../linked/#exists">Valid parent link</a>'
        '<a href="linked/..#root">Valid terminal parent link</a>'
        '<a href="/1337/api/latest/en/linked/../linked/index.html#exists">Valid absolute link</a>'
    )

    assert API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")["pages"] == 2, (
        "An existing directory must allow parent-relative links to its destination"
    )

    for route in ("linked/#absent", "linked/../linked/#absent"):
        page.write_text(valid + f'<a href="{route}">Missing anchor</a>')

        with pytest.raises(ValueError, match="Broken generated anchor"):
            API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")

    for route in (
        "missing/../linked/#exists",
        "regular-file/../linked/#exists",
        "missing/../linked/index.html#exists",
        "regular-file/../linked/index.html#exists",
        "missing/..#root",
        "regular-file/..#root",
    ):
        page.write_text(valid + f'<a href="{route}">Invalid directory</a>')

        with pytest.raises(ValueError, match="Broken generated local link"):
            API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")


@pytest.mark.parametrize("body, diagnostic", (
    ("<p>New structure</p>", "has no link list"),
    ('<h2>Other section</h2><ul><li><a href="/1337/">Product</a></li>'
     '<li><a href="/1337/versions/en/">Versions</a></li></ul>', "has no link list"),
    ('<ul><li><a href="/1337/">Product</a></li></ul>', "must link once to /1337/versions/en/"),
    ('<ul><li><a href="/1337/">Product</a></li><li><a href="/1337/">Duplicate</a></li></ul>',
     "must link once to /1337/"),
))
def test_IncompleteOverviewNavigationFailsBeforeEditing(
    tmp_path: Path, body: str, diagnostic: str,
) -> None:
    """Reject missing or ambiguous product navigation before writing any edits.

    Args:
        tmp_path: Isolated directory for the original generated page.
        body: Generated markup containing the incomplete navigation section.
        diagnostic: Expected explanation for the rejected structure.
    """

    page = tmp_path / "index.html"
    original = f'<h2 id="product-site-and-language-routes">Navigation</h2>\n{body}'
    page.write_text(original, encoding="utf-8")

    with pytest.raises(ValueError, match=diagnostic):
        API.LocalizeOverviewProductLinks(page, "/1337", "ru")

    assert page.read_text(encoding="utf-8") == original, (
        "An invalid list must retain its complete original HTML"
    )


def test_OverviewWithoutProductNavigationKeepsAuthoredLinks(tmp_path: Path) -> None:
    """Allow an API reference to omit the optional product navigation section.

    Args:
        tmp_path: Isolated directory for the generated page containing illustrative links.
    """

    page = tmp_path / "index.html"
    original = (
        b'<p><a href="/1337/">Product</a></p>\n'
        b'<pre><code>&lt;h2 id="product-site-and-language-routes"&gt;</code></pre>'
    )
    page.write_bytes(original)
    API.LocalizeOverviewProductLinks(page, "/1337", "ru")

    assert page.read_bytes() == original, "Illustrative routes alone must leave the page intact"


def test_StaticRenderNeverImportsAndKeepsFallbackExplicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Render actual Griffe reference pages from a small matching wheel-layout fixture."""

    import yaml

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    pytest.importorskip("mkdocstrings_handlers.python")
    root, installed = SmallProject(tmp_path)
    modulePage = root / "docs/site/content/en/api.md"
    with modulePage.open("a", encoding="utf-8") as page:
        page.write("\n## Other information { #docfixture.Hidden }\n\nAuthored fixture section.\n")

    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))
    API.Render(root, installed)
    evidence = json.loads((root / "_build/docs/api-build.json").read_text())

    assert evidence["runtimeImported"] is False, "Import-raising fixture must remain unexecuted"
    assert set(evidence["locales"]) == {"en", "ru", "zh-cn"}, "All locale routes must be generated"
    extra = yaml.safe_load((root / "docs/site/mkdocs.yml").read_text(encoding="utf-8"))["extra"]
    fallbackMessages = extra["fallback_notice"]

    for locale in ("en", "ru", "zh-cn"):
        output = root / f"_build/api-reference/{locale}"
        rendered = (output / "index.html").read_text(encoding="utf-8")
        AssertOverviewLinks(rendered, locale)
        labels = extra["reference_labels"][locale]
        assert all(labels[key] in rendered for key in ("overview", "modules")), (
            "The reference navigation must render in its locale"
        )

        if locale != "en":
            assert labels["title"] in rendered and labels["description"] in rendered, (
                "The reference metadata must render in its locale"
            )
            accessibleNames = [f'aria-label="{label}"' for label in labels["themes"].values()]
            assert all(name in rendered for name in accessibleNames), (
                "The theme switch must expose both accessible names in its locale"
            )
        assert '<a href="/1337/">Illustrative product route</a>' in rendered, (
            "The example product link must preserve its authored destination"
        )
        assert '<a href="/1337/versions/en/">Illustrative versions route</a>' in rendered, (
            "The example versions link must preserve its authored destination"
        )
        assert "- [Product overview](/1337/)" in rendered, (
            "The fenced example must preserve the literal product route"
        )
        assert "- [Documentation versions](/1337/versions/en/)" in rendered, (
            "The fenced example must preserve the literal versions route"
        )
        assert rendered.count("assets/images/1337-logo.png") >= 2, (
            "Every locale must render both the branded header and favicon"
        )
        assert (output / "assets/images/1337-logo.png").read_bytes() == (
            ROOT / "static/images/1337-logo.png"
        ).read_bytes(), "Every locale must contain the unchanged approved artwork"
        assert f'href="{REFERENCE_STYLESHEET}"' in rendered, (
            "The API landing must load its own reference stylesheet"
        )
        assert 'class="md-search-result__meta"' in rendered, (
            "The rendered search status must match the stylesheet's contrast rule"
        )
        assert re.search(r'<nav class="md-nav" data-md-level="1"[^>]*>\s*'
                         r'<label class="md-nav__title"', rendered), (
            "The nested mobile navigation title must match the stylesheet's contrast rule"
        )
        assert 'class="md-select__link"' in rendered, (
            "The rendered language menu links must match the stylesheet's focus rule"
        )
        assert 'href="https://fuzzy-technologies.com/">Fuzzy Technologies</a>' in rendered, (
            "The API footer must link the Fuzzy Technologies brand to the company site"
        )
        module = (output / "api/index.html").read_text(encoding="utf-8")
        assert f'href="../{REFERENCE_STYLESHEET}"' in module, (
            "Nested API pages must load the same locale-relative stylesheet"
        )
        assert (output / REFERENCE_STYLESHEET).read_bytes() == (
            ROOT / "docs/site/content/en" / REFERENCE_STYLESHEET
        ).read_bytes(), "Each rendered locale must contain the approved stylesheet"

    for locale in ("ru", "zh-cn"):
        rendered = (root / f"_build/api-reference/{locale}/api/index.html").read_text(
            encoding="utf-8")
        assert "English fallback" in rendered, "Missing translations must expose fallback visibly"
        assert fallbackMessages[locale] in rendered, "Readers must receive a localized explanation"
        assert "docfixture.Execute" in rendered, "Static renderer must expose public symbol anchors"

    AssertRenderedSearch(root / "_build/api-reference", fallbackMessages)


def AssertOverviewLinks(rendered: str, locale: str) -> None:
    """Check each rendered overview link against the expected destination locale.

    Args:
        rendered: Generated overview HTML containing the fallback fixture's links.
        locale: Expected destination locale for the product and guide links.
    """

    englishQuickstart = "https://fuzzy-technologies.com/1337/guide/en/quickstart/"
    quickstart = englishQuickstart if locale == "en" else f"/1337/guide/{locale}/quickstart/"
    assert f'<a href="{quickstart}">operator quickstart</a>' in rendered, (
        "The first report example must open the expected quickstart"
    )
    assert f'<a href="{englishQuickstart}">Illustrative quickstart</a>' in rendered, (
        "The illustrative quickstart must preserve its original destination"
    )
    assert f'<a href="/1337/guide/{locale}/saved-web/">saved web demo guide</a>' in rendered, (
        "The saved web demo must resolve to the expected guide locale"
    )
    productPath = "/1337/" if locale == "en" else f"/1337/{locale}/"
    assert re.findall(r'<a href="([^"]+)">Product overview</a>', rendered) == [productPath], (
        "The overview product link must resolve to the expected locale"
    )
    assert re.findall(r'<a href="([^"]+)">Documentation versions</a>', rendered) == [
        f"/1337/versions/{locale}/",
    ], "The overview versions link must resolve to the expected locale"


def AssertRenderedSearch(output: Path, fallbackMessages: dict[str, str]) -> None:
    """Query the exact generated Material worker and index in each fixture locale.

    Args:
        output: Rendered locale roots from the strict installed-source fixture.
        fallbackMessages: Visible text in the Russian and Chinese fixture pages.
    """

    node = shutil.which("node")
    assert node is not None, "Node.js is required to exercise the generated Material search worker"
    nativeQueries = {
        "en": "Static fixture",
        "ru": fallbackMessages["ru"].split()[0],
        "zh-cn": fallbackMessages["zh-cn"].partition("\u3002")[0],
    }
    canonical = "docfixture.Execute"
    symbolLocation = f"api/#{canonical}"
    internal = "docfixture.Hidden"
    absent = "absentsearchfixture"

    for locale, nativeQuery in nativeQueries.items():
        site = output / locale
        results = json.loads(subprocess.check_output([
            node, str(ROOT / "tests/unit/api_reference_search.mjs"), str(site),
            "docfixture", canonical, "Execute", nativeQuery, internal, absent,
        ], cwd=ROOT, timeout=30))
        assert results[canonical] == [[symbolLocation, "api/"]], (
            f"{locale} full symbol query must link to its section"
        )
        assert any("api/#docfixture" in group and "api/" in group
                   for group in results["docfixture"]), (
            f"{locale} module query must link to the module"
        )
        assert symbolLocation in results["Execute"][0], f"{locale} short name must find its symbol"
        assert any("" in group for group in results[nativeQuery]), (
            f"{locale} localized prose must remain searchable"
        )
        assert results[internal] == results[absent] == [], (
            f"{locale} unrelated queries must stay unmatched"
        )

        index = json.loads((site / "search/search_index.json").read_bytes())
        entries = {entry["location"]: entry for entry in index["docs"]}
        identifiers = {
            location: entry["identifier"] for location, entry in entries.items()
            if "identifier" in entry
        }
        assert identifiers == {"api/#docfixture": "docfixture", symbolLocation: canonical}, (
            f"{locale} search aliases must bind only the checked module and symbol sections"
        )
        assert f"api/#{internal}" in entries, (
            "Exercise an existing authored anchor outside the inventory"
        )
        assert canonical not in entries[symbolLocation]["title"], "Keep the original visible title"


@pytest.mark.parametrize("condition", ("inside", "missing", "uninstalled"))
def test_RenderRejectsNonInstalledCheckoutSources(tmp_path: Path, condition: str) -> None:
    """Refuse source discovery from inside the checkout or uninstalled directories."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    root, installed = SmallProject(tmp_path)

    if condition == "inside":
        installed = root / "src"

    elif condition == "missing":
        installed = tmp_path / "absent"

    else:
        (installed / "1337-1.0.dist-info").rmdir()

    with pytest.raises(ValueError, match="clean installed 1337 wheel"):
        API.Render(root, installed)


@pytest.mark.parametrize("option,value", (
    ("allow_inspection", "true"),
    ("force_inspection", "true"),
    ("allow_inspection", "missing"),
    ("force_inspection", "missing"),
))
def test_RenderRequiresExplicitStaticInspectionContract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, option: str, value: str
) -> None:
    """Reject inspection-enabled and omitted options before invoking the static renderer."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    root, installed = SmallProject(tmp_path)
    config = root / "docs/site/mkdocs.yml"
    declaration = f"            {option}: false\n"
    replacement = f"            {option}: true\n" if value == "true" else ""
    config.write_text(
        config.read_text(encoding="utf-8").replace(declaration, replacement), encoding="utf-8")
    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))

    with pytest.raises(ValueError, match="explicitly disable both inspection options"):
        API.Render(root, installed)


def InitializeTrackedFixture(root: Path) -> None:
    """Commit controlled fixture inputs to bind reproducible rendering to Git time."""

    if shutil.which("git") is None:
        pytest.skip("Git is required to verify tracked-source immutability")

    subprocess.run(["git", "init", "--quiet", str(root)], check=True)
    subprocess.run(["git", "add", "src", "docs"], cwd=root, check=True)
    subprocess.run([
        "git", "-c", "user.name=Documentation Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "--quiet", "-m", "Controlled documentation inputs",
    ], cwd=root, check=True)


def test_TrackedSourceHashesDetectMutationAndSymlinks(tmp_path: Path) -> None:
    """Bind tracked inputs to bytes and refuse indirect paths outside the checkout."""

    root, _ = SmallProject(tmp_path)
    InitializeTrackedFixture(root)
    initial = API.TrackedSourceHashes(root)
    source = root / "src/docfixture/__init__.py"
    source.write_text(source.read_text() + "\n# Changed fixture contract.\n")

    assert API.TrackedSourceHashes(root) != initial, (
        "Tracked input edits must change source snapshots"
    )

    if sys.platform == "win32":
        return

    source.unlink()
    source.symlink_to(tmp_path / "outside.py")

    with pytest.raises(ValueError, match="stay within the checkout"):
        API.TrackedSourceHashes(root)


@pytest.mark.parametrize("arguments", (
    ["render"],
    ["build", "--root", "/nonexistent/documentation-fixture"],
))
def test_CommandLineErrorsReturnFailure(
    arguments: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Expose missing installation and absent checkout failures through the actual CLI parser."""

    monkeypatch.setattr(sys, "argv", ["build_api_reference.py", *arguments])

    assert API.Main() == 1, "CLI failures must return a nonzero status"
    assert capsys.readouterr().err.strip(), "CLI failures must retain actionable stderr diagnostics"


def test_ExternalDeadlineFailureReturnsNonzeroCliStatus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Preserve an external-tool deadline failure rather than report successful documentation."""

    def DeadlineExceeded(arguments: list[str], **options: object) -> str:
        """Represent a Git snapshot operation exceeding its explicit external-process budget."""

        assert options["timeout"] == 30, "Git provenance reads require a bounded deadline"

        raise subprocess.TimeoutExpired(arguments, 30)

    monkeypatch.setattr(API.subprocess, "check_output", DeadlineExceeded)
    monkeypatch.setattr(sys, "argv", ["build_api_reference.py", "build", "--root", str(tmp_path)])

    assert API.Main() == 1, "A timed-out external tool must produce a nonzero CLI status"
    assert "timed out" in capsys.readouterr().err, "Timeout diagnostics must remain actionable"


def test_RenderCommandLineUsesInstalledFixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Execute the successful renderer CLI against real static documentation tooling."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    root, installed = SmallProject(tmp_path)
    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))
    monkeypatch.setattr(sys, "argv", [
        "build_api_reference.py", "render", "--root", str(root),
        "--installed-packages", str(installed),
    ])

    assert API.Main() == 0, "The strict installed-source renderer CLI must succeed"
    AssertIsolatedReviewedTranslationRender(tmp_path / "reviewed")


def test_RenderRejectsAlreadyImportedRuntime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject a contaminated renderer process even when static output itself is valid."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    root, installed = SmallProject(tmp_path)
    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))
    monkeypatch.setitem(sys.modules, "docfixture", importlib.util.module_from_spec(
        importlib.util.spec_from_loader("docfixture", loader=None)
    ))

    with pytest.raises(RuntimeError, match="was imported during documentation rendering"):
        API.Render(root, installed)


def AssertIsolatedReviewedTranslationRender(parent: Path) -> None:
    """Exercise reviewed authored prose, visible fallback, and unchanged compiled signatures.

    Args:
        parent: Separate directory for the reviewed fixtures and isolated subprocess.
    """

    root, installed = SmallProject(parent)
    title = "\u0421\u043f\u0440\u0430\u0432\u043a\u0430 API"
    description = "\u041e\u043f\u0438\u0441\u0430\u043d\u0438\u0435 API"
    source = root / "docs/site/content/en/index.md"
    sourceBytes = source.read_bytes()
    reviewedOverview = sourceBytes.decode().replace("# Static fixture", f"# {title}")
    ReviewFixturePages(root, {
        "index.md": reviewedOverview.replace("\n", "\r\n").encode(),
        "api.md": f"# {description}\n\n::: docfixture\n".encode(),
    })
    candidateTitle = "\u5019\u9009\u53c2\u8003\u6587\u6863"
    candidate = root / "docs/site/content/zh-cn/index.md"
    candidate.parent.mkdir()
    candidate.write_text(f"# {candidateTitle}\n", encoding="utf-8")
    ledger = root / "docs/i18n/units.toml"
    records = tomlkit.parse(ledger.read_text(encoding="utf-8"))
    overview = next(unit for unit in records["units"] if unit["id"] == "page:index")
    overview["translations"]["zh-cn"] = {
        "state": "review", "path": candidate.relative_to(root).as_posix(),
    }
    ledger.write_text(tomlkit.dumps(records), encoding="utf-8")
    ledgerBytes = ledger.read_bytes()
    execution = subprocess.run([
        sys.executable, "-I", str(ROOT / "tools/build_api_reference.py"), "render",
        "--root", str(root), "--installed-packages", str(installed),
    ], cwd=parent, capture_output=True, encoding="utf-8", check=False, timeout=60)
    assert execution.returncode == 0, (
        f"The isolated wheel-layout renderer failed: {execution.stderr}"
    )
    output = root / "_build/api-reference"
    russianOverview = (output / "ru/index.html").read_text(encoding="utf-8")
    chineseOverview = (output / "zh-cn/index.html").read_text(encoding="utf-8")
    russianApi = (output / "ru/api/index.html").read_text(encoding="utf-8")
    englishApi = (output / "en/api/index.html").read_text(encoding="utf-8")
    search = json.loads((output / "ru/search/search_index.json").read_bytes())
    signatures = re.compile(
        r'id="docfixture\.Execute" class="doc doc-heading">\s*(<code \S+.*?</code>)', re.DOTALL,
    )
    canonicalSignatures = signatures.findall(englishApi)
    review = LOCALE.ValidateLocales(root)

    assert source.read_bytes() == sourceBytes and ledger.read_bytes() == ledgerBytes, (
        "Rendering must preserve the canonical source and its review ledger bytes"
    )
    assert not review.diagnostics and review.states["page:index"] == {
        "ru": "approved", "zh-cn": "review",
    }, "Rendering must leave the canonically hashed source and locale review states valid"
    AssertOverviewLinks(russianOverview, "en")
    AssertOverviewLinks(chineseOverview, "zh-cn")
    assert title in russianOverview and "English fallback" not in russianOverview, (
        "Reviewed authored-only prose must render without a page-wide fallback"
    )
    assert "Static fixture" in chineseOverview and "English fallback" in chineseOverview, (
        "An authored candidate in review must retain the canonical English fallback"
    )
    assert candidateTitle not in chineseOverview, "The renderer must keep candidate prose in review"
    assert "This translation is missing" not in chineseOverview, (
        "The fallback must describe review availability when a candidate exists"
    )
    assert description in russianApi, "The module page must render its reviewed authored prose"
    assert "English fallback for generated API descriptions" in russianApi, (
        "Reviewed module prose must keep the English generated section visibly labeled"
    )
    assert 'id="docfixture.Execute"' in russianApi, (
        "The localized module page must preserve the canonical symbol anchor"
    )
    assert "Return the documented input value." in russianApi, (
        "The localized module page must preserve the canonical generated English prose"
    )
    assert canonicalSignatures and signatures.findall(russianApi) == canonicalSignatures, (
        "Localized authored pages must render the same canonical Python signatures"
    )
    assert any(document["title"] == description for document in search["docs"]), (
        "The generated locale search index must contain the reviewed module heading"
    )

    selectPages = API.ReadApprovedTranslations

    def SelectThenEditSource(
        checkout: Path, manifest: dict,
    ) -> API.ApprovedReference:
        """Change the English page after the real renderer selects reviewed overlays."""

        pages = selectPages(checkout, manifest)
        (checkout / "docs/site/content/en/index.md").write_bytes(
            b"# English changed after selection\n\n$value$\n"
        )

        return pages

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(API, "ReadApprovedTranslations", SelectThenEditSource)

        with pytest.raises(ValueError, match="Canonical API source changed during rendering"):
            API.Render(root, installed)


def test_BuildFailsWithoutLockedEnvironmentTool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail closed rather than degrade to an unlocked global documentation interpreter."""

    root, _ = SmallProject(tmp_path)
    InitializeTrackedFixture(root)
    (root / "tools").mkdir()
    (root / "tools/locale_documentation.py").write_text(
        '\"\"\"Successful validator process fixture.\"\"\"\n'
    )
    monkeypatch.setenv("PATH", str(Path(shutil.which("git")).parent))

    if shutil.which("uv") is not None:
        pytest.skip("Git and uv share one system tool directory")

    with pytest.raises(RuntimeError, match="requires uv"):
        API.Build(root)


def FakeBuildExecutables(directory: Path) -> Path:
    """Provide process-level uv/interpreter fixtures for deterministic build failure scenarios."""

    directory.mkdir()
    interpreter = directory / "fixture_interpreter.py"
    interpreter.write_text(
        f"#!{sys.executable}\n" + '''"""Emulate build boundaries without network imports."""

import json
import os
import sys
from pathlib import Path

arguments = sys.argv[1:]
mode = os.environ.get("DOCUMENTATION_FIXTURE_MODE", "success")

if arguments[:2] == ["-m", "build"] or arguments[0] == "-I" and arguments[1] != "-c":
    assert os.environ.get("SOURCE_DATE_EPOCH", "").isdigit(), "Build dates must be fixed"

if arguments[:2] == ["-m", "build"]:
    wheels = Path(arguments[arguments.index("--outdir") + 1])
    wheels.mkdir(parents=True)

    if mode != "missing-wheel":
        (wheels / "fixture.whl").write_bytes(b"controlled wheel fixture")

    if mode == "multiple-wheels":
        (wheels / "extra.whl").write_bytes(b"ambiguous wheel fixture")

elif arguments[:2] == ["-I", "-c"]:
    print(Path(sys.executable).parent / "installed")

else:
    root = Path(arguments[arguments.index("--root") + 1])
    evidence = root / "_build/docs/api-build.json"
    changed = evidence.exists() and mode == "nondeterministic"
    (root / "_build/api-reference").mkdir(parents=True)
    evidence.write_text(json.dumps({"locales": {"en": {"files": {"page": str(changed)}}}}))

    if mode == "source-mutated":
        source = root / "src/docfixture/__init__.py"
        source.write_text(source.read_text() + "\\n# Unauthorized mutation.\\n")
''')
    executable = directory / "uv"
    executable.write_text(
        f"#!{sys.executable}\n" + '''"""Emulate uv provisioning and record process contracts."""

import json
import os
import shutil
import struct
import sys
from pathlib import Path

arguments = sys.argv[1:]
receipt = Path(os.environ["DOCUMENTATION_FIXTURE_RECEIPTS"])

with receipt.open("a") as stream:
    stream.write(json.dumps(arguments) + "\\n")

if arguments[0] == "venv":
    environment = Path(arguments[-1])
    (environment / "bin").mkdir(parents=True)
    shutil.copyfile(Path(__file__).parent / "fixture_interpreter.py", environment / "bin/python")
    (environment / "bin/python").chmod(0o755)

elif arguments[0] == "export":
    if os.environ.get("DOCUMENTATION_FIXTURE_MODE") == "runtime-export-failed":
        raise SystemExit(17)

    Path(arguments[arguments.index("--output-file") + 1]).write_text(
        "# Controlled hash-locked runtime requirements.\\n"
    )

elif "--require-hashes" in arguments and os.environ.get(
    "DOCUMENTATION_FIXTURE_MODE"
) == "runtime-install-failed":
    raise SystemExit(23)
''')
    executable.chmod(0o755)

    return executable


@pytest.mark.parametrize("mode,diagnostic", (
    ("success", ""),
    ("missing-wheel", "exactly one newly built wheel"),
    ("multiple-wheels", "exactly one newly built wheel"),
    ("nondeterministic", "different outputs"),
    ("source-mutated", "modified tracked source inputs"),
    ("runtime-export-failed", "exit status 17"),
    ("runtime-install-failed", "exit status 23"),
))
def test_ExternalBuildOrchestrationRejectsAmbiguousOrMutableResults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, diagnostic: str
) -> None:
    """Exercise actual subprocess boundaries and fresh-build/source-integrity guards."""

    if sys.platform == "win32":
        pytest.skip("Process fixture uses POSIX executable scripts")

    root, _ = SmallProject(tmp_path)
    InitializeTrackedFixture(root)
    (root / "tools").mkdir()
    (root / "tools/locale_documentation.py").write_text(
        '\"\"\"Validator process fixture for build orchestration.\"\"\"\n'
    )
    fakeUv = FakeBuildExecutables(tmp_path / "executables")
    receipts = tmp_path / "receipts.jsonl"
    monkeypatch.setenv("PATH", str(fakeUv.parent) + ":" + str(Path(shutil.which("git")).parent))
    monkeypatch.setenv("DOCUMENTATION_FIXTURE_MODE", mode)
    monkeypatch.setenv("DOCUMENTATION_FIXTURE_RECEIPTS", str(receipts))

    if diagnostic:
        with pytest.raises((ValueError, RuntimeError, subprocess.CalledProcessError),
                           match=diagnostic):
            API.Build(root)

    else:
        API.Build(root)
        evidence = json.loads((root / "_build/docs/api-build.json").read_text())

        assert evidence["reproducible"] and evidence["sourceUnchanged"], (
            "Two fresh deterministic renders must preserve all tracked source bytes"
        )
        assert evidence["sourceDateEpoch"] > 0, "Render dates must bind the input commit"
        assert len(evidence["wheelSha256"]) == 64, "Build evidence must bind the produced wheel"
        calls = [json.loads(line) for line in receipts.read_text().splitlines()]

        assert calls[0][calls[0].index("--python") + 1] == sys.executable, (
            "Documentation provisioning must retain the invoking supported Python interpreter"
        )
        assert calls[1][:5] == [
            "export", "--locked", "--no-default-groups", "--no-emit-project", "--format",
        ], "Only base runtime requirements may be exported without changing the product lock"
        runtimeRequirements = calls[1][calls[1].index("--output-file") + 1]
        requirements = [
            calls[2][index + 1] for index, value in enumerate(calls[2]) if value == "-r"
        ]
        assert "--require-hashes" in calls[2] and requirements == [
            str(root / "docs/requirements-api.lock"), runtimeRequirements,
        ], "Documentation and runtime dependencies must resolve together under their exact hashes"
        assert "--no-deps" in calls[3], (
            "Wheel installation must not resolve dependencies beyond the exported runtime lock"
        )

    calls = [json.loads(line) for line in receipts.read_text().splitlines()]
    assert not Path(calls[0][-1]).exists(), (
        "The outside-checkout environment must be cleaned up after success or failure"
    )

    if mode in {"runtime-export-failed", "runtime-install-failed"}:
        assert not (root / "_build/docs/api-build.json").exists(), (
            "A failed runtime provision cannot continue to rendering or create success evidence"
        )


def test_InventoryCoversEverySourceModule() -> None:
    """Require explicit classification of every first-party Python module."""

    surfaces = API.ValidateInventory(ROOT, API.ReadManifest(ROOT))

    sourcePaths = {path.relative_to(ROOT).as_posix() for path in (ROOT / "src").rglob("*.py")}
    assert {surface["source"] for surface in surfaces} == (
        sourcePaths - {"src/fuzzy1337/__main__.py"}
    ), "API inventory must cover all source modules and exclude only the CLI entry point"
    assert all(surface["mode"] == "authored" for surface in surfaces), (
        "Authored source owns canonical symbol documentation without duplicate package aliases"
    )


def test_NewModuleRequiresManifestDecision(tmp_path: Path) -> None:
    """Fail rather than silently omit a newly introduced API source module."""

    (tmp_path / "src/fuzzy1337").mkdir(parents=True)
    (tmp_path / "src/fuzzy1337/new.py").write_text('"""New interface."""\n')
    (tmp_path / "docs/site").mkdir(parents=True)
    (tmp_path / "docs/site/api-coverage.toml").write_text("schemaVersion = 1\n")

    with pytest.raises(ValueError, match="every source module exactly once"):
        API.ValidateInventory(tmp_path, {"apiCoverageManifest": "docs/site/api-coverage.toml"})


def test_TripwireRejectsRuntimeImports() -> None:
    """Deny security package and submodule imports under the Python finder protocol."""

    tripwire = API.ImportTripwire(["fuzzy1337"])

    for name in ("fuzzy1337", "fuzzy1337.executors.local"):
        with pytest.raises(RuntimeError, match="attempted to import security runtime"):
            tripwire.find_spec(name)

    assert tripwire.find_spec("json") is None, (
        "Non-runtime documentation dependencies remain usable"
    )


def test_MissingPublicSymbolFailsClosed() -> None:
    """Reject one omitted method even when its containing module anchor is present."""

    expected = ["fuzzy1337.Module", "fuzzy1337.Module.Execute"]
    API.ValidateSymbolAnchors(set(expected), expected)

    with pytest.raises(ValueError, match="Module.Execute"):
        API.ValidateSymbolAnchors({"fuzzy1337.Module"}, expected)


def test_StaleWheelFailsSourceParity(tmp_path: Path) -> None:
    """Reject a clean-installed wheel that predates a reviewed source edit."""

    source = tmp_path / "src/fuzzy1337"
    installed = tmp_path / "installed/fuzzy1337"
    source.mkdir(parents=True)
    installed.mkdir(parents=True)
    (source / "module.py").write_text('"""Current contract."""\n')
    (installed / "module.py").write_text('"""Previous contract."""\n')

    with pytest.raises(ValueError, match="differ from the reviewed checkout"):
        API.ValidateWheelSources(tmp_path, tmp_path / "installed", ["fuzzy1337"])


@pytest.mark.parametrize("state", ("retired", "unknown"))
def test_UnhandledSymbolTranslationStateFailsClosed(tmp_path: Path, state: str) -> None:
    """Reject invalid or retired states for active generated descriptions."""

    (tmp_path / "units.toml").write_text(
        '[[units]]\nid = "symbol:fixture.Execute"\nkind = "symbol"\n'
        f'[units.translations.ru]\nstate = "{state}"\n'
    )

    with pytest.raises(ValueError, match="Unsupported API translation state"):
        API.ReadApprovedTranslations(
            tmp_path, {"unitManifest": "units.toml", "locales": ["en", "ru"]},
        )


def test_ReviewedGeneratedDescriptionsRenderByLocaleAndCanonicalIdentity(tmp_path: Path) -> None:
    """Render approved module/function/method prose through the isolated MkDocs entry point."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    pytest.importorskip("mkdocstrings_handlers.python")
    root, installed = SmallProject(tmp_path)
    source = root / "src/docfixture/__init__.py"
    original = source.read_bytes() + (
        b"\n\nfrom docfixture.details import Describe as DescribeAlias\n\n"
        b'__all__ = ["CATEGORY", "DescribeAlias", "Entry", "Execute"]\n\n'
        b"CATEGORY = 1\n"
        b'"""Supplementary fixture prose outside the public ledger."""\n\n'
        b"class Entry:\n"
        b'    """Fixture entry with an English description."""\n\n'
        b"    def __init__(self) -> None:\n"
        b'        """Initialize the fixture entry."""\n\n'
        b"    def Title(self) -> str:\n"
        b'        """Return the English fixture title."""\n\n'
        b'        return "title"\n'
    )
    source.write_bytes(original)
    shutil.copyfile(source, installed / "docfixture/__init__.py")
    detailSource = source.with_name("details.py")
    detailSource.write_bytes(
        b'"""Additional fixture module."""\n\n'
        b"def Describe() -> str:\n"
        b'    """Provide an English description."""\n'
        b'    return "detail"\n'
    )
    shutil.copyfile(detailSource, installed / "docfixture/details.py")
    (root / "docs/site/content/en/detail.md").write_text("# Details\n\n::: docfixture.details\n")

    with (root / "docs/site/api-coverage.toml").open("a", encoding="utf-8") as coverage:
        coverage.write(
            '\n[[surfaces]]\nmodule = "docfixture.details"\n'
            'source = "src/docfixture/details.py"\n'
            'mode = "authored"\npage = "detail.md"\n'
            '\n[descriptionCoverage]\nsymbols = ["docfixture.Entry.__init__"]\n'
        )

    russianModule = (
        "\u041f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043d\u0430\u044f "
        "\u0441\u043f\u0440\u0430\u0432\u043a\u0430 "
        "\u043c\u043e\u0434\u0443\u043b\u044f."
    )
    russianFunction = (
        "\u0412\u0435\u0440\u043d\u0443\u0442\u044c "
        "\u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043d\u043e\u0435 "
        "\u0437\u043d\u0430\u0447\u0435\u043d\u0438\u0435."
    )
    russianArgument = (
        "\u0417\u043d\u0430\u0447\u0435\u043d\u0438\u0435 \u0434\u043b\u044f "
        "\u0432\u043e\u0437\u0432\u0440\u0430\u0442\u0430."
    )
    russianAlias = (
        "\u041f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043d\u043e\u0435 "
        "\u043e\u043f\u0438\u0441\u0430\u043d\u0438\u0435 "
        "\u043e\u043f\u0440\u0435\u0434\u0435\u043b\u0435\u043d\u0438\u044f."
    )
    russianConstructor = (
        "\u0421\u043e\u0437\u0434\u0430\u0442\u044c "
        "\u043e\u0431\u044a\u0435\u043a\u0442 "
        "\u043f\u0440\u0438\u043c\u0435\u0440\u0430."
    )
    chineseMethod = "返回已审核的标题。"
    staleMethod = (
        "\u0423\u0441\u0442\u0430\u0440\u0435\u0432\u0448\u0435\u0435 "
        "\u043e\u043f\u0438\u0441\u0430\u043d\u0438\u0435 "
        "\u043c\u0435\u0442\u043e\u0434\u0430."
    )
    functionDoc = f"{russianFunction}\r\n\r\nArgs:\r\n    value: {russianArgument}\r\n"
    ReviewFixturePages(root, {}, symbols={
        ("ru", "symbol:docfixture.__doc__"): russianModule.encode(),
        ("ru", "symbol:docfixture.Execute"): functionDoc.encode(),
        ("ru", "symbol:docfixture.details.Describe"): russianAlias.encode(),
        ("ru", "symbol:docfixture.Entry.__init__"): russianConstructor.encode(),
        ("ru", "symbol:docfixture.Entry.Title"): staleMethod.encode(),
        ("zh-cn", "symbol:docfixture.Entry.Title"): chineseMethod.encode(),
    })
    ledger = root / "docs/i18n/units.toml"
    records = tomlkit.parse(ledger.read_text(encoding="utf-8"))
    method = next(
        unit for unit in records["units"] if unit["id"] == "symbol:docfixture.Entry.Title"
    )
    method["translations"]["ru"]["state"] = "stale"
    ledger.write_text(tomlkit.dumps(records), encoding="utf-8")
    originalLedger = ledger.read_bytes()
    command = [
        sys.executable, "-I", str(ROOT / "tools/build_api_reference.py"), "render",
        "--root", str(root), "--installed-packages", str(installed),
    ]
    result = subprocess.run(
        command, cwd=tmp_path, capture_output=True, encoding="utf-8", check=False, timeout=60,
    )

    assert result.returncode == 0, f"The isolated description renderer failed: {result.stderr}"
    output = root / "_build/api-reference"
    russian = (output / "ru/api/index.html").read_text(encoding="utf-8")
    chinese = (output / "zh-cn/api/index.html").read_text(encoding="utf-8")
    english = (output / "en/api/index.html").read_text(encoding="utf-8")
    evidence = json.loads((root / "_build/docs/api-build.json").read_bytes())
    signature = re.compile(
        r'id="docfixture\.(?:Execute|Entry\.Title)" class="doc doc-heading">\s*'
        r'(<code \S+.*?</code>)',
        re.DOTALL,
    )

    assert russianModule in russian and russianFunction in russian and russianArgument in russian, (
        "The Russian page must display the reviewed module, function and argument descriptions"
    )
    assert russianAlias in russian and russianConstructor in russian, (
        "Reviewed descriptions must render for re-exports and constructors"
    )
    assert re.search(
        r'data-api-docstring-symbol="docfixture\.DescribeAlias" '
        r'data-api-docstring-unit="symbol:docfixture\.details\.Describe"\s+'
        r'data-api-docstring-status="approved"',
        russian,
    ), (
        "The re-export must render the approved description of its canonical definition"
    )
    assert "Provide an English description." in chinese and russianAlias not in chinese, (
        "The Chinese alias must retain its English fallback independently of the Russian review"
    )
    assert chineseMethod in chinese and chineseMethod not in russian, (
        "A Chinese method approval must render exclusively in the Chinese locale"
    )
    assert staleMethod not in russian and "Return the English fixture title." in russian, (
        "The stale Russian method must display its canonical English description"
    )
    assert "Fixture entry with an English description." in russian, (
        "The unapproved class description must remain visible in English"
    )
    assert russianModule not in chinese and russianFunction not in english, (
        "Reviews must stay within the locale and unit they cover"
    )
    assert signature.findall(russian) == signature.findall(chinese) == signature.findall(english), (
        "Localizing descriptions must preserve the rendered Python signatures"
    )
    assert len(signature.findall(english)) == 2, "Both canonical signatures must remain visible"
    assert 'data-api-docstring-unit="symbol:docfixture.__doc__"' in russian, (
        "Module prose must retain its own review unit in the generated HTML"
    )
    assert 'data-api-docstring-status="approved"' in russian, (
        "Reviewed descriptions must carry approved status in the generated HTML"
    )
    assert 'data-api-docstring-status="fallback" lang="en"' in russian, (
        "Unapproved descriptions must expose their English fallback status and language"
    )
    assert evidence["locales"]["ru"]["translatedSymbols"] == [
        "symbol:docfixture.Entry.__init__", "symbol:docfixture.Execute",
        "symbol:docfixture.__doc__", "symbol:docfixture.details.Describe",
    ], (
        "Russian build evidence must list each approved canonical description once"
    )
    assert evidence["locales"]["zh-cn"]["translatedSymbols"] == ["symbol:docfixture.Entry.Title"], (
        "Chinese build evidence must list only the approved method description"
    )
    assert 'data-api-docstring-status="untracked" lang="en"' in russian, (
        "Supplementary prose must expose its unmapped status and English language"
    )
    supplemental = re.compile(r'<p>Supplementary fixture prose outside the public ledger\.</p>')
    assert supplemental.search(russian), "Development must expose supplementary English prose"

    release = subprocess.run(
        [*command, "--release-locales"], cwd=tmp_path, capture_output=True,
        encoding="utf-8", check=False, timeout=60,
    )
    assert release.returncode == 0, f"Publication renderer failed: {release.stderr}"

    for locale in ("en", "ru", "zh-cn"):
        rendered = (output / locale / "api/index.html").read_text(encoding="utf-8")
        assert supplemental.search(rendered), "Unmapped descriptions must remain visible for review"
        assert 'id="docfixture.CATEGORY"' in rendered, (
            "The release renderer must preserve the documented attribute anchor"
        )
        assert 'class="mkdocstrings-source"' in rendered, (
            "The release renderer must preserve the canonical source panel"
        )
        assert signature.findall(rendered) == signature.findall(english), (
            "The release renderer must preserve canonical Python signatures in every locale"
        )

    releaseEvidence = json.loads((root / "_build/docs/api-build.json").read_bytes())
    assert releaseEvidence["releaseLocales"] is True, (
        "Build evidence must confirm that release locale rendering ran"
    )
    assert releaseEvidence["locales"]["ru"]["unmappedDescriptions"] == [
        "docfixture.CATEGORY",
    ], (
        "Release evidence must identify the unmapped attribute for review"
    )

    assert source.read_bytes() == original and ledger.read_bytes() == originalLedger, (
        "Rendering must preserve the canonical checkout source and exact review ledger bytes"
    )
    assert (installed / "docfixture/__init__.py").read_bytes() == original, (
        "Rendering must preserve the installed wheel source bytes"
    )


@pytest.mark.parametrize(("mutation", "diagnostic"), (
    ("source", "canonical source drift"),
    ("target", "translation hash does not match"),
    ("reviewer", "approved state lacks review roles"),
    ("digest", "reviewedTranslationHash is required"),
    ("path", "symbol translation must use"),
    ("directive", "symbol translation contains unsupported markup"),
    ("link", "symbol translation contains unsupported markup"),
    ("reference", "symbol translation contains unsupported markup"),
    ("attributes", "symbol translation contains unsupported markup"),
    ("html", "symbol translation contains unsupported markup"),
    ("english", "must contain localized docstring text"),
))
def test_SymbolReviewRejectsStaleAndUnsafeInput(
    tmp_path: Path, mutation: str, diagnostic: str,
) -> None:
    """Fail the locale gate on an invalid claimed approval before rendering."""

    root, _ = SmallProject(tmp_path)
    identifier = "symbol:docfixture.Execute"
    target = root / "docs/i18n/symbols/ru/docfixture.Execute.txt"
    contents = {
        "directive": b"Fixture\n\n> ::: docfixture",
        "link": b"Fixture [link](https://example.invalid)",
        "reference": b"Fixture\n\n- [fixture]: https://example.invalid",
        "attributes": b"Fixture { onclick=example }",
        "html": b"Fixture <span>",
        "english": b"Return the documented input value.\n",
    }
    ReviewFixturePages(root, {}, symbols={
        ("ru", identifier): contents.get(
            mutation,
            "\u041f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043d\u043e\u0435 "
            "\u043e\u043f\u0438\u0441\u0430\u043d\u0438\u0435.".encode(),
        ),
    })
    ledger = root / "docs/i18n/units.toml"
    records = tomlkit.parse(ledger.read_text(encoding="utf-8"))
    entry = next(unit for unit in records["units"] if unit["id"] == identifier)
    translation = entry["translations"]["ru"]

    if mutation == "source":
        source = root / "src/docfixture/__init__.py"
        source.write_bytes(
            source.read_bytes().replace(b"Execute(value: int)", b"Execute(value: str)")
        )

    elif mutation == "target":
        target.write_bytes(target.read_bytes() + b"\r\n")

    elif mutation == "reviewer":
        del translation["reviews"][1]

    elif mutation == "digest":
        del translation["reviews"][1]["reviewedTranslationHash"]

    elif mutation == "path":
        alternate = target.with_name("Wrong.txt")
        target.rename(alternate)
        translation["path"] = alternate.relative_to(root).as_posix()

    ledger.write_text(tomlkit.dumps(records), encoding="utf-8")

    with pytest.raises(ValueError, match=diagnostic):
        API.ReadApprovedTranslations(root, API.ReadManifest(root))


@pytest.mark.parametrize("state", ("missing", "draft", "review", "stale"))
def test_UnapprovedPagesKeepEnglishFallback(tmp_path: Path, state: str) -> None:
    """Keep every unapproved translation state out of the selected authored page overlays."""

    root, _ = SmallProject(tmp_path)
    ReviewFixturePages(root, {"index.md": b"# Candidate page\n"})
    ledger = root / "docs/i18n/units.toml"
    records = tomlkit.parse(ledger.read_text(encoding="utf-8"))
    page = next(unit for unit in records["units"] if unit["id"] == "page:index")
    translation = page["translations"]["ru"]
    translation["state"] = state

    if state == "missing":
        del translation["path"]
        del translation["reviews"]

    ledger.write_text(tomlkit.dumps(records), encoding="utf-8")
    selected = API.ReadApprovedTranslations(root, API.ReadManifest(root))
    assert selected.pages == {"ru": {}, "zh-cn": {}}, (
        "Unapproved locales must use the marked canonical fallback"
    )


@pytest.mark.parametrize(("mutation", "diagnostic"), (
    ("source", "canonical source drift"),
    ("reviewed-source", "obtain new accountable human reviews"),
    ("translation", "translation hash does not match"),
    ("line-endings", "translation hash does not match"),
    ("missing-content-hash", "reviewedTranslationHash is required"),
))
def test_ApprovedPagesRequireExactReviewedSourceAndTranslation(
    tmp_path: Path, mutation: str, diagnostic: str,
) -> None:
    """Reject stale English reviews and edits to the exact approved translation bytes."""

    root, _ = SmallProject(tmp_path)
    page = b"# Reviewed test prose\r\n\r\n$value$\r\n"
    ReviewFixturePages(root, {"index.md": page})

    if mutation == "source":
        (root / "docs/site/content/en/index.md").write_bytes(b"# Revised source\n")

    elif mutation == "translation":
        (root / "docs/site/content/ru/index.md").write_bytes(b"# Modified translation\n")

    elif mutation == "line-endings":
        (root / "docs/site/content/ru/index.md").write_bytes(page.replace(b"\r\n", b"\n"))

    else:
        ledger = root / "docs/i18n/units.toml"
        records = tomlkit.parse(ledger.read_text(encoding="utf-8"))
        unit = next(unit for unit in records["units"] if unit["id"] == "page:index")
        approval = unit["translations"]["ru"]["reviews"][0]

        if mutation == "reviewed-source":
            approval["reviewedSourceHash"] = "sha256:" + "0" * 64

        else:
            del approval["reviewedTranslationHash"]

        ledger.write_text(tomlkit.dumps(records), encoding="utf-8")

    with pytest.raises(ValueError, match=diagnostic):
        API.ReadApprovedTranslations(root, API.ReadManifest(root))


@pytest.mark.parametrize(("content", "diagnostic"), (
    (b"# Fixture contract\n\n::: docfixture\n", "must contain localized Markdown"),
    (b"\n# Fixture contract\n\n\n::: docfixture\n\n", "must contain localized Markdown"),
    (b"# Unchanged directive missing\n", "must preserve generated API blocks"),
    (b"# Different directive\n\n::: docfixture.Execute\n", "must preserve generated API blocks"),
    (b"# Added options\n\n::: docfixture\n\n    options:\n      show_signature: false\n",
     "must preserve generated API blocks"),
    (b"# Added options\n\n::: docfixture\n \n \toptions:\n      show_signature: false\n",
     "must preserve generated API blocks"),
    (b"# Added quoted directive\n\n> ::: docfixture.Execute\n\n::: docfixture\n",
     "must preserve generated API blocks"),
))
def test_ApprovalCannotDisguiseEnglishFallbackOrModifyGeneratedBlocks(
    tmp_path: Path, content: bytes, diagnostic: str,
) -> None:
    """Reject falsely localized pages and approvals that could alter the static API surface."""

    root, _ = SmallProject(tmp_path)
    ReviewFixturePages(root, {"api.md": content})

    with pytest.raises(ValueError, match=diagnostic):
        API.ReadApprovedTranslations(root, API.ReadManifest(root))


@pytest.mark.parametrize(("locale", "diagnostic"), (
    ("en", "Canonical API source changed during validation"),
    ("ru", "Reviewed API translation hash does not match"),
))
def test_EditDuringValidationInvalidatesTheSelectedReview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, locale: str, diagnostic: str,
) -> None:
    """Refuse a review when its canonical or translated bytes change mid-selection."""

    root, _ = SmallProject(tmp_path)
    ReviewFixturePages(root, {"index.md": b"# Previously reviewed synthetic text\n"})
    edited = root / f"docs/site/content/{locale}/index.md"
    originalRun = API.subprocess.run

    def ValidateThenEditSource(
        command: list[str], **settings: Any
    ) -> subprocess.CompletedProcess[str]:
        """Complete the real standalone validation before changing a reviewed page."""

        validation = originalRun(command, **settings)
        assert validation.returncode == 0, "The fixture review must pass before the source edit"
        edited.write_text("# Revised page source\n", encoding="utf-8")

        return validation

    monkeypatch.setattr(API.subprocess, "run", ValidateThenEditSource)

    with pytest.raises(ValueError, match=diagnostic):
        API.ReadApprovedTranslations(root, API.ReadManifest(root))


def test_OutputRejectsBrokenAnchorsAndEscapes(tmp_path: Path) -> None:
    """Reject missing anchors and directory traversal in generated local links."""

    (tmp_path / "search").mkdir()
    (tmp_path / "search/search_index.json").write_text("{}")
    page = tmp_path / "index.html"
    page.write_text('<h1 id="overview">Reference</h1><a href="#overview">Overview</a>')
    result = API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")

    assert result["pages"] == 1, "Output evidence must include generated HTML page count"
    page.write_text('<a href="#absent">Broken</a>')

    with pytest.raises(ValueError, match="Broken generated anchor"):
        API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")

    page.write_text('<a href="../outside.html">Escape</a>')

    with pytest.raises(ValueError, match="Broken generated local link"):
        API.CheckOutput(tmp_path, [], "/1337/api/latest/en/")


def test_PublicRendererOutputDropsOnlyGeneratedAuxiliaries(tmp_path: Path) -> None:
    """Preserve site bytes while excluding source maps and optional binary inventories."""

    names = (
        "index.html", "assets/theme.js", "assets/theme.js.map", "objects.inv",
        "sitemap.xml", "sitemap.xml.gz", "assets/mathjax/LICENSE",
    )

    for name in names:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"known generated bytes")

    API.PreparePublicOutput(tmp_path)
    remaining = {path.relative_to(tmp_path).as_posix() for path in tmp_path.rglob("*")
                 if path.is_file()}

    expected = {"index.html", "assets/theme.js", "sitemap.xml", "assets/mathjax/LICENSE"}

    assert remaining == expected, (
        "Only generated maps, compressed sitemap and optional intersphinx inventory are excluded"
    )
    assert all((tmp_path / name).read_bytes() == b"known generated bytes" for name in remaining), (
        "Publication preparation must preserve every retained file byte"
    )


@pytest.mark.parametrize("version", ["latest", "v0.3.0", "../0.3.0", "00.3.0", "0.3.0rc1"])
def test_ImmutableRouteRequiresCanonicalMatchingPackageVersion(
    tmp_path: Path, version: str,
) -> None:
    """Moving aliases, path syntax and noncanonical releases cannot select an immutable route."""

    root = tmp_path / "project"
    root.mkdir()
    (root / "pyproject.toml").write_text('[project]\nversion = "0.3.0"\n', encoding="utf-8")

    with pytest.raises(ValueError, match="canonical"):
        API.ReleaseVersion(root, version)

    assert API.ReleaseVersion(root, "0.3.0") == "0.3.0", (
        'The immutable documentation version selector must retain the requested numeric release'
    )

    with pytest.raises(ValueError, match="package version"):
        API.ReleaseVersion(root, "0.4.0")


def AssertTopicLanguageLinks(output: Path, edition: str) -> None:
    """Verify language metadata, selector destinations, and the fragment script.

    Args:
        output: Generated output directory for one locale and edition.
        edition: Expected latest or immutable API edition.
    """

    rendered = " ".join((output / "api/index.html").read_text(encoding="utf-8").split())
    overview = " ".join((output / "index.html").read_text(encoding="utf-8").split())
    errorPage = " ".join((output / "404.html").read_text(encoding="utf-8").split())
    selector = rendered.split('<ul class="md-select__list">', 1)[1].split("</ul>", 1)[0]
    assert selector.count('aria-current="page"') == 1, (
        "The selector must announce the current language exactly once"
    )

    for locale, language in (("en", "en"), ("ru", "ru"), ("zh-cn", "zh-CN")):
        localeRoot = f"https://fuzzy-technologies.github.io/1337/api/{edition}/{locale}/"
        assert f'<link rel="alternate" href="{localeRoot}" hreflang="{language}">' in rendered, (
            "Material discovers alternate sitemaps relative to the locale roots"
        )
        destination = f"../../{locale}/api/" if edition == "latest" else f"{localeRoot}api/"
        languageLink = (f'<a class="md-select__link" href="{destination}" '
                        f'lang="{language}" hreflang="{language}" target="_self"')
        assert languageLink in selector, (
            "The native language link must keep the topic and announce each link language"
        )
        overviewDestination = f"../{locale}/" if edition == "latest" else localeRoot
        assert f'<a class="md-select__link" href="{overviewDestination}"' in overview, (
            "The overview language link must resolve from the locale's home"
        )
        assert f'<a class="md-select__link" href="{localeRoot}"' in errorPage, (
            "The 404 selector must recover to the locale root from any missing route"
        )

        if locale == output.name:
            assert f'{languageLink} aria-current="page"' in selector, (
                "The selector must announce the locale of the current topic"
            )

    assert 'src="../assets/locale-links.js" defer' in rendered, (
        "A generated topic must load its own deferred symbol-anchor script"
    )


def test_ImmutableRenderPinsUrlsLanguagesSearchSitemapSourceAndArchive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Render all routes from static fixture sources and seal their original bytes reproducibly."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")
    root, installed = SmallProject(tmp_path)
    (root / "pyproject.toml").write_text('[project]\nversion = "0.3.0"\n', encoding="utf-8")
    operatorQueries = {
        "ru": ("\u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 "
               "\u0434\u043e\u043a\u0430\u0437\u0430\u0442\u0435\u043b\u044c\u0441\u0442\u0432"),
        "zh-cn": "\u9a8c\u8bc1\u5de5\u4f5c\u533a",
    }
    with (root / "docs/i18n/project.toml").open("a", encoding="utf-8") as manifest:
        manifest.write("\n" + tomlkit.dumps({"latestApiSearchTerms": {
            locale: {"docfixture.Execute": [query]} for locale, query in operatorQueries.items()
        }}))

    overview = root / "docs/site/content/en/index.md"
    overview.write_text(overview.read_text(encoding="utf-8") + (
        '\n[Source](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SBOM_IMPORT.md)\n'
        '[API](/1337/api/latest/en/)\n'
    ), encoding="utf-8")
    InitializeTrackedFixture(root)
    subprocess.run(["git", "add", "pyproject.toml"], cwd=root, check=True)
    subprocess.run([
        "git", "-c", "user.name=Documentation Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "--quiet", "-m", "Controlled package metadata",
    ], cwd=root, check=True)
    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))
    API.Render(root, installed, "0.3.0")
    versionRoot = root / "_build/api-versions/0.3.0"
    provenance = json.loads((versionRoot / "api-version-provenance.json").read_bytes())
    assert provenance["revision"] == subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True,
    ).strip(), (
        'Versioned API provenance must identify the exact original source commit'
    )
    assert provenance["tree"] == subprocess.check_output(
        ["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True,
    ).strip(), (
        'Versioned API provenance must identify the exact original source tree'
    )
    assert provenance["version"] == "0.3.0" and provenance["locales"] == ["en", "ru", "zh-cn"], (
        'Versioned provenance must bind release 0.3.0 and all three canonical API locales'
    )

    for locale in ("en", "ru", "zh-cn"):
        latestRoot = root / f"_build/api-reference/{locale}"
        latest = (latestRoot / "index.html").read_text(encoding="utf-8")
        immutable = (versionRoot / locale / "index.html").read_text(encoding="utf-8")
        AssertTopicLanguageLinks(latestRoot, "latest")
        AssertTopicLanguageLinks(versionRoot / locale, "0.3.0")
        AssertOverviewLinks(latest, locale)
        AssertOverviewLinks(immutable, "en")
        assert f"/1337/api/latest/{locale}/" in latest, (
            'The latest API rendering must retain its own locale-specific latest base route'
        )
        assert f"/1337/api/0.3.0/{locale}/" in immutable, (
            'The immutable API rendering must use the release-specific locale base route'
        )
        assert "/api/latest/" not in immutable, "Immutable navigation cannot drift to latest"
        assert "/blob/v0.3.0/docs/SBOM_IMPORT.md" in immutable, (
            'Immutable API source links must point to the release tag rather than a moving branch'
        )
        assert "/blob/develop/docs/SBOM_IMPORT.md" in latest, (
            'Latest API source links must continue to identify the development source branch'
        )
        assert f"/1337/api/0.3.0/{locale}/" in (
            versionRoot / locale / "sitemap.xml"
        ).read_text(encoding="utf-8"), (
            'Each immutable locale sitemap must contain its release-specific route'
        )
        search = json.loads((versionRoot / locale / "search/search_index.json").read_bytes())
        assert any(document.get("identifier") == "docfixture.Execute"
                   and document["location"] == "api/#docfixture.Execute"
                   for document in search["docs"]), (
            'Each immutable locale search index must expose the documented fixture symbol'
        )
        AssertOperatorSearchScope(latestRoot, versionRoot / locale, operatorQueries)
        assert (versionRoot / locale / "assets/images/1337-logo.png").is_file(), (
            'Each immutable locale must include the approved project logo asset'
        )

    first = tmp_path / "first.tar.gz"
    second = tmp_path / "second.tar.gz"
    manifest = API.SealVersionArchive(versionRoot, first)
    API.SealVersionArchive(versionRoot, second)
    assert first.read_bytes() == second.read_bytes(), "Archive filename cannot affect sealed bytes"
    assert (
        manifest["revision"] == provenance["revision"] and manifest["tree"] == provenance["tree"]
    ), (
        'The transfer manifest must retain the same source commit and tree as rendered provenance'
    )
    assert manifest["size_bytes"] == first.stat().st_size, (
        'The transfer manifest byte count must equal the actual sealed archive size'
    )
    overview.write_text(
        overview.read_text(encoding="utf-8") + "\nChanged source\n", encoding="utf-8")

    with pytest.raises(ValueError, match="committed reviewed"):
        API.VersionProvenance(root, "0.3.0", {})


def AssertOperatorSearchScope(
    latest: Path, archive: Path, queries: dict[str, str],
) -> None:
    """Exercise native phrases and canonical results in the exact generated workers."""

    node = shutil.which("node")
    assert node is not None, "Node.js is required to exercise the generated Material search worker"
    canonical = "docfixture.Execute"
    destination = f"api/#{canonical}"
    absent = "absentsearchfixture"

    for site in (latest, archive):
        native = queries.get(site.name) if site == latest else None
        index = json.loads((site / "search/search_index.json").read_bytes())
        metadata = {entry["location"]: entry["operatorTerms"] for entry in index["docs"]
                    if "operatorTerms" in entry}
        assert metadata == ({destination: native} if native else {}), (
            f"{site} must index the operator phrase only at the checked symbol"
        )
        assert ("operatorTerms" in index["config"]["fields"]) == bool(native), (
            f"{site} must enable operator terms only for the latest target locales"
        )
        results = json.loads(subprocess.check_output([
            node, str(ROOT / "tests/unit/api_reference_search.mjs"), str(site),
            canonical, absent, *queries.values(),
        ], cwd=ROOT, timeout=30))

        assert results[canonical] == [[destination, "api/"]], (
            f"{site} must keep the canonical symbol result"
        )
        assert results[absent] == [], f"{site} must leave unrelated queries unmatched"

        for query in queries.values():
            expected = [[destination, "api/"]] if query == native else []
            assert results[query] == expected, f"{site} returned the wrong match for {query}"
