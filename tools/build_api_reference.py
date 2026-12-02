# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Build and inspect multilingual API documentation without importing the runtime."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from functools import cache
from html.parser import HTMLParser
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PAGE_FALLBACK = '!!! note "English fallback"\n    {message}\n\n'
GENERATED_FALLBACK = (
    '!!! note "English fallback for generated API descriptions"\n'
    "    The generated descriptions below use the canonical English Python source.\n\n"
)
REFERENCE_BLOCK = re.compile(
    r"(?m)^[ \t]*(?:>[ \t]*)*(?:#{1,6} *)?::: ?[^\n]+"
    r"(?:\n(?: {4}| {0,3}\t)[^\n]*)*"
    r"(?:\n[ \t]*\n(?: {4}| {0,3}\t)(?:handler|options):[^\n]*"
    r"(?:\n(?: {4}| {0,3}\t)[^\n]*)*)?"
)


def LocalInput(root: Path, relative: str) -> Path:
    """Resolve a declared project path without reading outside or following links.

    Args:
        root: Explicit repository boundary selected for the documentation build.
        relative: Nonempty project-relative path from reviewed configuration.

    Returns:
        A contained path, which may not yet exist for disposable build output.

    Raises:
        ValueError: Path syntax escapes the boundary or any component is symbolic.
    """

    path = Path(relative)

    if (
        not relative or path.anchor or PureWindowsPath(relative).drive
        or ".." in path.parts or "\\" in relative
    ):
        raise ValueError(f"Documentation input must be project-relative: {relative}")

    candidate = root / path

    if not candidate.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Documentation path escapes the project: {relative}")

    if any(part.is_symlink() for part in (candidate, *candidate.parents)):
        raise ValueError(f"Documentation paths cannot follow symlinks: {relative}")

    return candidate


def ReadManifest(root: Path) -> dict:
    """Read the portable documentation project contract.

    Args:
        root: Checkout containing docs/i18n/project.toml.

    Returns:
        Parsed project settings used for static discovery and locale rendering.

    Raises:
        OSError: The manifest cannot be read.
        ValueError: The manifest is not valid TOML.
    """

    manifest = tomllib.loads(LocalInput(root, "docs/i18n/project.toml").read_text(encoding="utf-8"))

    for field in ("contentRoot", "unitManifest", "buildRoot", "apiCoverageManifest"):
        LocalInput(root, manifest[field])

    for glossary in manifest.get("glossaries", {}).values():
        LocalInput(root, glossary)

    searchTerms = manifest.get("latestApiSearchTerms", {})
    targetLocales = set(manifest["locales"]) - {"en"}

    if not isinstance(searchTerms, dict) or any(
        locale not in targetLocales or not isinstance(terms, dict)
        for locale, terms in searchTerms.items()
    ):
        raise ValueError("Latest API search terms must use declared target locales")

    return manifest


def ValidateInventory(root: Path, manifest: dict) -> list[dict]:
    """Reject unclassified modules, duplicate declarations, and invalid API pages.

    Args:
        root: Checkout containing source modules, authored pages, and locale units.
        manifest: Project package roots and inventory/content/unit manifest paths.

    Returns:
        Module-sorted surface records enriched with expected canonical symbol anchors.

    Raises:
        ValueError: Source coverage, exclusions, package ownership, or pages are invalid.
        OSError: A declared inventory or canonical page cannot be read.
        KeyError: Required inventory or unit metadata is absent.
    """

    inventory = tomllib.loads(
        LocalInput(root, manifest["apiCoverageManifest"]).read_text(encoding="utf-8")
    )
    surfaces = inventory.get("surfaces", [])
    exclusions = inventory.get("moduleExclusions", [])
    declared = [record["source"] for record in surfaces + exclusions]
    actual = {path.relative_to(root).as_posix() for path in (root / "src").rglob("*.py")}

    if len(declared) != len(set(declared)) or set(declared) != actual:
        raise ValueError("API inventory must classify every source module exactly once")

    for record in exclusions:
        if not record.get("reason", "").strip():
            raise ValueError("Excluded modules require an explicit reason")

    for record in surfaces:
        LocalInput(root, record["source"])
        if record["mode"] not in {"authored", "exports"}:
            raise ValueError("API surfaces require a static authored/exports mode")

        if record["module"].partition(".")[0] not in manifest["packageNames"]:
            raise ValueError("API modules must belong to a declared package")

        page = LocalInput(root, f"{manifest['contentRoot']}/en/{record['page']}")

        if not page.is_file() or f"::: {record['module']}" not in page.read_text():
            raise ValueError(f"API page must document the declared module: {page}")

    units = tomllib.loads((root / manifest["unitManifest"]).read_text(encoding="utf-8"))

    for record in surfaces:
        record["symbols"] = sorted(
            unit["id"].removeprefix("symbol:") for unit in units["units"]
            if unit["kind"] == "symbol" and unit["sourcePath"] == record["source"]
        )

    return sorted(surfaces, key=lambda surface: surface["module"])


class ImportTripwire:
    """Reject every attempted import of a security runtime package."""

    def __init__(self, packages: list[str]) -> None:
        """Store the declared runtime package names.

        Args:
            packages: Top-level runtime roots whose documentation imports are forbidden.
        """

        self.packages = packages

    def find_spec(
        self, fullname: str, path: object | None = None, target: object | None = None
    ) -> None:
        """Deny security runtime imports while allowing other finders to proceed.

        Args:
            fullname: Fully qualified module name requested by Python's import machinery.
            path: Parent-package search path supplied by importlib; unused by this guard.
            target: Existing module supplied for reload; unused by this guard.

        Raises:
            RuntimeError: The requested module belongs to a forbidden runtime package.
        """

        if fullname.partition(".")[0] in self.packages:
            raise RuntimeError(f"Documentation attempted to import security runtime: {fullname}")

        return None


class HtmlInventory(HTMLParser):
    """Collect generated HTML anchors and local resource links."""

    def __init__(self) -> None:
        """Create empty deterministic link and anchor collections."""

        super().__init__()
        self.anchors: set[str] = set()
        self.links: list[tuple[str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Collect HTML IDs and href/src references from parser callbacks.

        Args:
            tag: Parsed element name supplied by HTMLParser.
            attrs: Decoded attribute names and optional values supplied by HTMLParser.
        """

        attributes = dict(attrs)

        if attributes.get("id"):
            self.anchors.add(str(attributes["id"]))

        isLanguageLink = (
            tag == "a" and bool(attributes.get("hreflang"))
            and "md-select__link" in (attributes.get("class") or "").split()
        )

        for name in ("href", "src"):
            if attributes.get(name):
                self.links.append((str(attributes[name]), isLanguageLink and name == "href"))


def ValidateSymbolAnchors(anchors: set[str], symbols: list[str]) -> None:
    """Reject any omitted documented public function, class, or class method.

    Args:
        anchors: IDs collected from the generated module page.
        symbols: Canonical fully qualified symbol names expected on that page.

    Raises:
        ValueError: At least one documented public symbol anchor is absent.
    """

    missing = sorted(set(symbols) - anchors)

    if missing:
        raise ValueError(f"Generated public API symbol anchors are missing: {', '.join(missing)}")


def ReadApprovedPages(
    root: Path, manifest: dict
) -> tuple[dict[Path, bytes], dict[str, dict[Path, str]]]:
    """Select authenticated authored Markdown for canonical paths in target locales.

    Args:
        root: Checkout containing the canonical locale unit manifest.
        manifest: Unit-manifest path and ordered publication locales.

    Returns:
        Canonical input bytes and translated Markdown keyed by relative content paths.

    Raises:
        ValueError: A state, review, translated file or generated API block is invalid.
        OSError: A required manifest or Markdown input cannot be read.
        KeyError: Required locale or unit fields are absent.
    """

    unitManifest = LocalInput(root, manifest["unitManifest"])
    unitBytes = unitManifest.read_bytes()
    units = tomllib.loads(unitBytes.decode("utf-8"))
    selection: dict[str, dict[Path, str]] = {locale: {} for locale in manifest["locales"][1:]}
    approvals = []

    for unit in units["units"]:
        for locale in selection:
            translation = unit.get("translations", {}).get(locale, {})
            state = translation.get("state")

            if state in {"missing", "draft", "review", "stale"}:
                continue

            if state != "approved" or unit.get("kind") != "page":
                raise ValueError(
                    f"Unsupported API translation state {state!r}: {unit['id']} {locale}"
                )

            approvals.append((locale, unit, translation))

    if not approvals:
        return {}, selection

    sourcePaths = sorted({unit["sourcePath"] for _, unit, _ in approvals})
    canonicalSources = {
        source: LocalInput(root, source).read_bytes() for source in sourcePaths
    }

    # Render runs in isolated mode outside the checkout. Use the same standalone
    # validation command as Build for canonical source identity and required review roles.
    validation = subprocess.run(
        [sys.executable, "-I", str(Path(__file__).resolve().with_name("locale_documentation.py")),
         "validate", "--project-root", str(root.resolve())],
        capture_output=True, encoding="utf-8", check=False, timeout=30,
    )

    if validation.returncode:
        raise ValueError(f"API translation validation failed:\n{validation.stderr.strip()}")

    if unitManifest.read_bytes() != unitBytes:
        raise ValueError("API translation manifest changed during validation")

    for source, canonical in canonicalSources.items():
        if LocalInput(root, source).read_bytes() != canonical:
            raise ValueError(f"Canonical API source changed during validation: {source}")

    sourceRoot = LocalInput(root, f"{manifest['contentRoot']}/en")

    for locale, unit, translation in approvals:
        sourcePath = LocalInput(root, unit["sourcePath"])
        localizedBytes = LocalInput(root, translation["path"]).read_bytes()
        translationHash = f"sha256:{hashlib.sha256(localizedBytes).hexdigest()}"
        label = f"{unit['id']} {locale}"

        if any(review.get("reviewedTranslationHash") != translationHash
               for review in translation["reviews"]):
            raise ValueError(f"Reviewed API translation hash does not match the Markdown: {label}")

        localized = localizedBytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        canonical = canonicalSources[unit["sourcePath"]].decode("utf-8")
        canonical = canonical.replace("\r\n", "\n").replace("\r", "\n")

        if not localized.strip() or localized.split() == canonical.split():
            raise ValueError(f"Approved API translation must contain localized Markdown: {label}")

        canonicalBlocks = REFERENCE_BLOCK.findall(canonical)

        if REFERENCE_BLOCK.findall(localized) != canonicalBlocks:
            raise ValueError(
                f"Approved API translation must preserve generated API blocks: {label}"
            )

        if canonicalBlocks:
            localized = REFERENCE_BLOCK.sub(GENERATED_FALLBACK + r"\g<0>", localized)

        selection[locale][sourcePath.relative_to(sourceRoot)] = localized

    canonicalPages = {
        LocalInput(root, source).relative_to(sourceRoot): contents
        for source, contents in canonicalSources.items()
    }

    return canonicalPages, selection


def ValidateWheelSources(root: Path, installed_packages: Path, packages: list[str]) -> None:
    """Require installed Python source to match the reviewed checkout exactly.

    Args:
        root: Reviewed checkout with canonical source below src.
        installed_packages: Clean environment's installed package directory.
        packages: Declared top-level packages whose Python files must match.

    Raises:
        ValueError: Installed Python paths or source digests differ from the checkout.
        OSError: A compared source cannot be read.
    """

    for package in packages:
        expected = {
            path.relative_to(root / "src").as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (root / "src" / package).rglob("*.py")
        }
        actual = {
            path.relative_to(installed_packages).as_posix(): hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            for path in (installed_packages / package).rglob("*.py")
        }

        if expected != actual:
            raise ValueError("Installed wheel Python sources differ from the reviewed checkout")


def CheckOutput(
    site: Path, modules: list[dict], base_url: str, *, editionRoot: Path | None = None,
) -> dict:
    """Require search, static symbols, source blocks, and valid local anchors.

    Args:
        site: Generated output tree for one publication locale.
        modules: Surface records declaring module pages and public symbol anchors.
        base_url: Absolute locale API URL path used to resolve generated root links.
        editionRoot: Complete latest edition for links in the language selector.

    Returns:
        HTML page count and deterministic relative-file SHA-256 inventory.

    Raises:
        ValueError: Search, source, formula, symbol, link, or anchor evidence is missing.
        OSError: Generated output cannot be read.
    """

    @cache
    def ReadPage(path: Path) -> HtmlInventory:
        """Parse an HTML page once, including targets in sibling locales."""

        parsed = HtmlInventory()
        parsed.feed(path.read_text(encoding="utf-8"))

        return parsed

    pages = [path.resolve() for path in sorted(site.rglob("*.html"))]

    if not (site / "search/search_index.json").is_file():
        raise ValueError("API output is missing the search index")

    for module in modules:
        page = site / module["page"].removesuffix(".md") / "index.html"

        if not page.is_file() or module["module"] not in ReadPage(page.resolve()).anchors:
            raise ValueError(f"Generated API module anchor is missing: {module['module']}")

        ValidateSymbolAnchors(ReadPage(page.resolve()).anchors, module["symbols"])

    authoredPages = [
        site / module["page"].removesuffix(".md") / "index.html" for module in modules
    ]

    if authoredPages and not any(
        'class="mkdocstrings-source"' in page.read_text(encoding="utf-8") for page in authoredPages
    ):
        raise ValueError("API output must expose statically analyzed source blocks")

    if modules and (
        "arithmatex" not in (site / "index.html").read_text(encoding="utf-8")
        or not (site / "assets/mathjax/tex-mml-svg.js").is_file()
    ):
        raise ValueError("Formula markup and locally hosted SVG renderer must be present")

    # The rendered tree is private and complete. Sidebar links share parent directories
    # and destinations across pages, while an individual link can name its own fragment.
    resolvePath = cache(Path.resolve)
    isDirectory = cache(Path.is_dir)
    siteRoot = resolvePath(site)
    languageRoot = siteRoot if editionRoot is None else resolvePath(editionRoot)

    @cache
    def ParentSegmentsExist(path: Path) -> bool:
        """Check each directory that precedes a parent step before normalization.

        Args:
            path: Original directory path with its parent segments intact.

        Returns:
            Whether each parent step starts in an existing directory.
        """

        parts = path.parts

        return all(
            part != ".." or isDirectory(Path(*parts[:index]))
            for index, part in enumerate(parts)
        )

    for path in pages:
        for link, isLanguageLink in ReadPage(path).links:
            url = urlsplit(link)

            if url.scheme or url.netloc or not link:
                continue

            route = unquote(url.path)

            if route.startswith("/"):
                if not route.startswith(base_url):
                    continue

                target = site / route.removeprefix(base_url)

            else:
                target = path.parent / route if route else path

            parent = target.parent

            # A terminal parent step also needs to check the original directory.
            if not ParentSegmentsExist(parent) or (
                target.name == ".." and not isDirectory(parent)
            ):
                raise ValueError(f"Broken generated local link: {path.name}: {link}")

            candidate = resolvePath(parent) / target.name

            if isDirectory(target):
                candidate = candidate / "index.html"

            target = resolvePath(candidate)
            linkRoot = languageRoot if isLanguageLink else siteRoot

            if not target.is_relative_to(linkRoot) or not target.is_file():
                raise ValueError(f"Broken generated local link: {path.name}: {link}")

            if (
                url.fragment and target.suffix == ".html"
                and unquote(url.fragment) not in ReadPage(target).anchors
            ):
                raise ValueError(f"Broken generated anchor: {path.name}: {link}")

    return {
        "pages": len(pages),
        "files": {
            path.relative_to(site).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(site.rglob("*")) if path.is_file()
        },
    }


def AddSearchMetadata(
    site: Path, modules: list[dict], operatorTerms: dict[str, list[str]] | None = None,
) -> None:
    """Index canonical Python names and operator phrases on checked search entries.

    Args:
        site: Fresh locale output owned by the documentation renderer.
        modules: Surface records declaring module pages and public symbol anchors.
        operatorTerms: Native phrases indexed on their inventoried Python destination.

    Raises:
        ValueError: An inventoried destination is absent or operator terms are invalid.
        OSError: The generated search index cannot be read or written.
    """

    indexPath = site / "search/search_index.json"
    index = json.loads(indexPath.read_bytes())
    identifiers = {}
    unassignedTerms = dict(operatorTerms or {})

    for module in modules:
        route = f"{module['page'].removesuffix('.md')}/"

        for identifier in (module["module"], *module["symbols"]):
            identifiers[f"{route}#{identifier}"] = identifier

    for document in index["docs"]:
        identifier = identifiers.pop(unquote(document["location"]), None)

        if identifier is not None:
            document["identifier"] = identifier

            if identifier in unassignedTerms:
                phrases = unassignedTerms.pop(identifier)

                if not isinstance(phrases, list) or not phrases or not all(
                    isinstance(phrase, str) and phrase.strip() for phrase in phrases
                ):
                    raise ValueError(f"Latest API search requires phrases for {identifier}")

                document["operatorTerms"] = " ".join(phrases)

    if identifiers:
        missing = ", ".join(sorted(identifiers.values()))
        raise ValueError(f"Generated API search is missing canonical identifiers: {missing}")

    if unassignedTerms:
        unknown = ", ".join(sorted(unassignedTerms))
        raise ValueError(f"Latest API search terms target unknown identifiers: {unknown}")

    if operatorTerms:
        index["config"]["fields"]["operatorTerms"] = {"boost": 1}

    indexPath.write_text(
        json.dumps(index, separators=(",", ":"), allow_nan=False), encoding="utf-8"
    )


def LocalizeOverviewProductLinks(page: Path, publicationPath: str, locale: str) -> None:
    """Keep the rendered fallback overview's product navigation in the reader's locale.

    Args:
        page: Fresh latest overview HTML owned by the renderer.
        publicationPath: Absolute path prefix for composed Pages routes.
        locale: Reader locale used for product, quickstart and Versions destinations.

    Raises:
        OSError: The overview could not be read or written.
        ValueError: A rendered navigation section is missing its expected links.
    """

    html = page.read_bytes().decode("utf-8")
    heading = re.search(
        r'<(?P<tag>h[1-6])\b[^>]*\sid="product-site-and-language-routes"(?=[\s>])[^>]*>',
        html,
    )

    if heading is None:
        return

    closingTag = f"</{heading['tag']}>"
    closingOffset = html.find(closingTag, heading.end())

    if closingOffset == -1:
        raise ValueError(f"Latest API overview navigation has an unclosed heading: {page}")

    listOffset = closingOffset + len(closingTag)
    navigation = re.compile(r"\s*<ul>(.*?)</ul>", re.DOTALL).match(html, listOffset)

    if navigation is None:
        raise ValueError(f"Latest API overview navigation has no link list: {page}")

    # Work on the actual generated list so that Markdown examples and other anchors stay literal.
    links = navigation[1]
    routes = (
        (f"{publicationPath}/", f"{publicationPath}/{locale}/"),
        (f"{publicationPath}/versions/en/", f"{publicationPath}/versions/{locale}/"),
    )

    for source, target in routes:
        entry = f'<li><a href="{source}">'

        if links.count(entry) != 1:
            raise ValueError(f"Latest API overview navigation must link once to {source}: {page}")

        links = links.replace(entry, f'<li><a href="{target}">', 1)

    start, end = navigation.span(1)
    html = html[:start] + links + html[end:]
    quickstart = re.search(
        r'<h2\b[^>]*\sid="try-the-release"(?=[\s>])[^>]*>.*?</h2>\s*<p>(.*?)</p>',
        html, re.DOTALL,
    )

    if quickstart is not None:
        paragraph = quickstart[1]
        source = f'<a href="https://fuzzy-technologies.com{publicationPath}/guide/en/quickstart/">'
        target = f'<a href="{publicationPath}/guide/{locale}/quickstart/">'

        if paragraph.count(source) != 1:
            raise ValueError(f"Latest API overview must link once to the quickstart: {page}")

        start, end = quickstart.span(1)
        html = html[:start] + paragraph.replace(source, target, 1) + html[end:]

    page.write_bytes(html.encode("utf-8"))


def PreparePublicOutput(site: Path) -> None:
    """Remove generated renderer auxiliaries outside the reviewed public artifact contract.

    Args:
        site: Fresh locale output owned by the documentation renderer.

    Raises:
        OSError: A generated source map or optional inventory cannot be removed.
    """

    for path in site.rglob("*"):
        if path.is_file() and (
            path.suffix == ".map" or path.relative_to(site).as_posix()
            in {"objects.inv", "sitemap.xml.gz"}
        ):
            path.unlink()




def ReleaseVersion(root: Path, version: str) -> str:
    """Require an explicit immutable route matching the selected package metadata.

    Args:
        root: Reviewed checkout containing canonical package version metadata.
        version: Stable numeric X.Y.Z route, without a tag prefix or moving alias.

    Returns:
        Validated route spelling unchanged.

    Raises:
        ValueError: The route is ambiguous or differs from the package version.
    """

    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise ValueError("An immutable API route requires a canonical X.Y.Z release version")

    package = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))

    if package["project"]["version"] != version:
        raise ValueError("Immutable API route differs from the selected package version")

    return version



def VersionProvenance(root: Path, version: str, locales: dict) -> dict:
    """Bind independently rendered release routes to exact source and generated file bytes.

    Args:
        root: Reviewed Git checkout used for this generated artifact.
        version: Validated package version, without a moving alias.
        locales: Three checked renderer inventories for the immutable route.

    Returns:
        Schema-one deterministic source identity and complete locale file inventory.
    """

    dirty = subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=root,
                           check=False, timeout=30)
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "--", "src", "docs", "tools",
         "pyproject.toml", "README.md"], cwd=root, text=True, timeout=30,
    )

    if dirty.returncode != 0 or untracked:
        raise ValueError("Immutable API provenance requires committed reviewed source inputs")

    files = {f"{locale}/{name}": digest for locale, checked in locales.items()
             for name, digest in checked["files"].items()}
    identity = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=30,
    ).strip()
    tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True, timeout=30,
    ).strip()
    epoch = subprocess.check_output(
        ["git", "show", "-s", "--format=%ct", "HEAD"], cwd=root, text=True, timeout=30,
    ).strip()

    return {"schema_version": 1, "version": version, "revision": revision, "tree": tree,
            "base_path": "/1337", "locales": ["en", "ru", "zh-cn"],
            "source_date_epoch": int(epoch), "files": files,
            "artifact_sha256": hashlib.sha256(identity).hexdigest()}


def SealVersionArchive(version_root: Path, output: Path) -> dict:
    """Seal original rendered bytes in a reproducible regular-files-only gzip tar.

    Args:
        version_root: Generated version directory including api-version-provenance.json.
        output: Absent archive filename beneath an existing owned build directory.

    Returns:
        Separate release-transfer manifest binding checksum, source identity and provenance.

    Raises:
        ValueError: A selected generated path is symbolic or publication already exists.
        OSError: A generated file or exclusive archive destination cannot be accessed.
    """

    provenanceBytes = (version_root / "api-version-provenance.json").read_bytes()
    provenance = json.loads(provenanceBytes)
    version = provenance["version"]
    epoch = provenance["source_date_epoch"]

    with output.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                                                mtime=epoch) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for path in sorted(version_root.rglob("*")):
                if path.is_symlink():
                    raise ValueError("Immutable API archive cannot follow generated links")

                if not path.is_file():
                    continue

                relative = path.relative_to(version_root).as_posix()
                info = tarfile.TarInfo(f"{version}/{relative}")
                info.size = path.stat().st_size
                info.mtime = epoch
                info.mode = 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""

                with path.open("rb") as stream:
                    archive.addfile(info, stream)

    return {"schema_version": 1, "filename": output.name,
            "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
            "size_bytes": output.stat().st_size,
            **{key: provenance[key] for key in (
                "version", "revision", "tree", "base_path", "locales", "source_date_epoch",
            )}, "provenance_sha256": hashlib.sha256(provenanceBytes).hexdigest()}


def Render(root: Path, installed_packages: Path, release_version: str | None = None) -> None:
    """Render installed-wheel sources strictly under an active runtime-import guard.

    Args:
        root: Checkout with reviewed manifests, pages, theme assets, and configuration.
        installed_packages: Source directory from a clean installed 1337 wheel.
        release_version: Also render an independent immutable route matching package metadata.

    Raises:
        ValueError: Wheel provenance, inventory, locale states, or output validation fails.
        RuntimeError: Documentation attempts to import the security runtime.
        OSError: Build inputs or disposable output cannot be read or written.
    """

    import yaml
    from mkdocs.commands.build import build
    from mkdocs.config import load_config

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    manifest = ReadManifest(root)
    surfaces = ValidateInventory(root, manifest)
    canonicalPages, approvedPages = ReadApprovedPages(root, manifest)
    latestSearchTerms = manifest.get("latestApiSearchTerms", {})

    if (
        not installed_packages.is_dir()
        or installed_packages.is_relative_to(root)
        or not list(installed_packages.glob("1337-*.dist-info"))
    ):
        raise ValueError("Static reference sources must come from a clean installed 1337 wheel")

    ValidateWheelSources(root, installed_packages, manifest["packageNames"])

    sys.meta_path.insert(0, ImportTripwire(manifest["packageNames"]))
    output = root / "_build/api-reference"
    buildRoot = root / manifest["buildRoot"]
    buildRoot.mkdir(parents=True, exist_ok=True)
    evidence = {"schemaVersion": 1, "runtimeImported": False, "locales": {}}
    channels = ["latest"]

    if release_version is not None:
        channels.append(ReleaseVersion(root, release_version))
        evidence["versions"] = {release_version: {"locales": {}}}
        versionRoot = LocalInput(root, f"_build/api-versions/{release_version}")
        shutil.rmtree(versionRoot, ignore_errors=True)


    with tempfile.TemporaryDirectory(prefix="1337-reference-") as temporaryRoot:
        for channel in channels:
            editionRoot = Path(temporaryRoot) / channel

            for locale in manifest["locales"]:
                config = yaml.safe_load((root / "docs/site/mkdocs.yml").read_text(encoding="utf-8"))
                content = buildRoot / "content" / channel / locale
                shutil.rmtree(content, ignore_errors=True)
                shutil.copytree(root / manifest["contentRoot"] / "en", content)

                for page, canonical in canonicalPages.items():
                    copiedPage = content / page

                    if not copiedPage.is_file() or copiedPage.read_bytes() != canonical:
                        raise ValueError(f"Canonical API source changed during rendering: {page}")

                if locale != "en":
                    translations = approvedPages[locale]
                    fallback = PAGE_FALLBACK.format(
                        message=config["extra"]["fallback_notice"][locale]
                    )

                    for page in content.rglob("*.md"):
                        translated = translations.get(page.relative_to(content))

                        if translated is None:
                            translated = fallback + page.read_text(encoding="utf-8")

                        page.write_text(translated, encoding="utf-8")

                if channel != "latest":
                    for page in content.rglob("*.md"):
                        page.write_text(page.read_text(encoding="utf-8").replace(
                            "https://github.com/Fuzzy-Technologies/1337/blob/develop/",
                            f"https://github.com/Fuzzy-Technologies/1337/blob/v{channel}/",
                        ).replace(
                            "https://github.com/Fuzzy-Technologies/1337/tree/develop/",
                            f"https://github.com/Fuzzy-Technologies/1337/tree/v{channel}/",
                        ).replace(
                            f"{manifest['publicationPath']}/api/latest/",
                            f"{manifest['publicationPath']}/api/{channel}/",
                        ), encoding="utf-8")

                baseUrl = f"{manifest['publicationPath']}/api/{channel}/{locale}/"

                if "custom_dir" in config["theme"]:
                    override = config["theme"]["custom_dir"]
                    config["theme"]["custom_dir"] = str(LocalInput(root, f"docs/site/{override}"))

                config["docs_dir"] = str(content)
                rendered = editionRoot / locale
                config["site_dir"] = str(rendered)
                config["site_url"] = "https://fuzzy-technologies.github.io" + baseUrl
                config["theme"]["language"] = "zh" if locale == "zh-cn" else locale

                if locale == "zh-cn":
                    # Wildcard queries bypass stemming, so index identifiers as written.
                    # Keep Material's Chinese punctuation and segmentation behavior.
                    config["plugins"][0]["search"]["pipeline"] = []

                config["extra"]["alternate"] = [
                    {
                        **entry,
                        "link": "https://fuzzy-technologies.github.io"
                        + f"{manifest['publicationPath']}/api/{channel}/{target}/",
                        "relative_link": f"../{target}/" if channel == "latest" else None,
                    }
                    for entry, target in zip(config["extra"]["alternate"], manifest["locales"],
                                             strict=True)
                ]

                if channel != "latest":
                    config["edit_uri"] = f"blob/v{channel}/docs/site/content/en/"
                config["nav"] = [{"Overview": "index.md"}, {"Modules": [
                    {surface["module"]: surface["page"]} for surface in surfaces
                ]}]
                python = config["plugins"][1]["mkdocstrings"]["handlers"]["python"]

                if any(python["options"].get(option) is not False
                       for option in ("allow_inspection", "force_inspection")):
                    raise ValueError(
                        "Static API discovery must explicitly disable both inspection options"
                    )

                python["paths"] = [str(installed_packages)]
                configPath = buildRoot / f"mkdocs-{channel}-{locale}.yml"
                configPath.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
                build(load_config(config_file=str(configPath)), dirty=False)

                if (
                    channel == "latest" and locale != "en"
                    and Path("index.md") not in approvedPages[locale]
                ):
                    LocalizeOverviewProductLinks(
                        rendered / "index.html", manifest["publicationPath"], locale,
                    )

                PreparePublicOutput(rendered)
                operatorTerms = latestSearchTerms.get(locale) if channel == "latest" else None
                AddSearchMetadata(rendered, surfaces, operatorTerms)

            for locale in manifest["locales"]:
                rendered = editionRoot / locale
                baseUrl = f"{manifest['publicationPath']}/api/{channel}/{locale}/"
                checked = CheckOutput(
                    rendered, surfaces, baseUrl,
                    editionRoot=editionRoot if channel == "latest" else None,
                )
                destination = output / locale

                if channel == "latest":
                    evidence["locales"][locale] = checked

                else:
                    evidence["versions"][channel]["locales"][locale] = checked
                    destination = root / "_build/api-versions" / channel / locale

                shutil.rmtree(destination, ignore_errors=True)
                shutil.copytree(rendered, destination)
    if release_version is not None:
        provenance = VersionProvenance(root, release_version,
                                       evidence["versions"][release_version]["locales"])
        (versionRoot / "api-version-provenance.json").write_text(
            json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )

    if any(name.partition(".")[0] in manifest["packageNames"] for name in sys.modules):
        raise RuntimeError("Security runtime was imported during documentation rendering")

    (buildRoot / "api-build.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def TrackedSourceHashes(root: Path) -> dict[str, str]:
    """Snapshot tracked source bytes without including disposable build output.

    Args:
        root: Git repository containing reviewed documentation and source inputs.

    Returns:
        Repository-relative paths and SHA-256 digests in deterministic order.

    Raises:
        ValueError: A tracked input is symbolic or escapes the checkout.
        OSError: A tracked source cannot be read.
    """

    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=root, text=True, timeout=30)
    result: dict[str, str] = {}

    for name in sorted(filter(None, paths.split("\0"))):
        path = root / name

        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(root.resolve()):
            raise ValueError(f"Tracked source must stay within the checkout: {name}")

        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    return result


def Build(root: Path, release_version: str | None = None) -> None:
    """Build a clean wheel and prove reproducible documentation without source mutation.

    Args:
        root: Git checkout containing locked tools and reviewed documentation inputs.
        release_version: Optional exact package version for an additional immutable API route.

    Raises:
        RuntimeError: uv is unavailable or the wheel build is not uniquely identified.
        ValueError: Inventory, reproducibility, or tracked-source preservation fails.
        OSError: Build inputs or evidence cannot be read or written.
        subprocess.CalledProcessError: A provisioning, wheel, or rendering command fails.
    """

    if release_version is not None:
        ReleaseVersion(root, release_version)

    originalSources = TrackedSourceHashes(root)
    manifest = ReadManifest(root)
    ValidateInventory(root, manifest)
    sourceEpoch = subprocess.check_output(
        ["git", "show", "-s", "--format=%ct", "HEAD"], cwd=root, text=True, timeout=30,
    ).strip()
    renderEnvironment = dict(os.environ, SOURCE_DATE_EPOCH=sourceEpoch)
    versionArguments = [] if release_version is None else ["--release-version", release_version]
    # Each pass renders and verifies the complete output of all three locales.
    renderTimeout = 240 if release_version is None else 360
    subprocess.run([sys.executable, str(root / "tools/locale_documentation.py"), "validate"],
                   cwd=root, check=True, timeout=300)
    uv = shutil.which("uv")

    if uv is None:
        raise RuntimeError("The locked documentation build requires uv")

    buildRoot = root / manifest["buildRoot"]
    with tempfile.TemporaryDirectory(prefix="1337-docs-") as temporaryRoot:
        environment = Path(temporaryRoot) / "venv"
        subprocess.run([uv, "venv", "--clear", "--python", sys.executable, str(environment)],
                       cwd=root, check=True, timeout=300)
        python = environment / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        runtimeRequirements = Path(temporaryRoot) / "runtime-requirements.txt"
        subprocess.run([uv, "export", "--locked", "--no-default-groups", "--no-emit-project",
                        "--format", "requirements.txt", "--output-file", str(runtimeRequirements)],
                       cwd=root, check=True, timeout=300)
        subprocess.run([uv, "pip", "install", "--python", str(python), "--require-hashes",
                        "-r", str(root / "docs/requirements-api.lock"),
                        "-r", str(runtimeRequirements)],
                       cwd=root, check=True, timeout=300)
        wheels = buildRoot / "wheel"
        shutil.rmtree(wheels, ignore_errors=True)
        subprocess.run([str(python), "-m", "build", "--wheel", "--no-isolation", "--outdir",
                        str(wheels)], cwd=root, check=True, timeout=300, env=renderEnvironment)
        wheelPaths = list(wheels.glob("*.whl"))

        if len(wheelPaths) != 1:
            raise RuntimeError("Documentation build requires exactly one newly built wheel")

        subprocess.run([uv, "pip", "install", "--python", str(python), "--no-deps",
                        str(wheelPaths[0])], cwd=root, check=True, timeout=300)
        installed = subprocess.check_output(
            [str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
            cwd=Path(temporaryRoot), text=True, timeout=30,
        ).strip()
        subprocess.run([str(python), "-I", str(Path(__file__).resolve()), "render",
                        "--root", str(root), "--installed-packages", installed, *versionArguments],
                       cwd=Path(temporaryRoot), check=True, timeout=renderTimeout,
                       env=renderEnvironment)
        reportPath = buildRoot / "api-build.json"
        first = json.loads(reportPath.read_text(encoding="utf-8"))
        (buildRoot / "api-first-build.json").write_text(
            json.dumps(first, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        shutil.rmtree(root / "_build/api-reference")
        subprocess.run([str(python), "-I", str(Path(__file__).resolve()), "render",
                        "--root", str(root), "--installed-packages", installed, *versionArguments],
                       cwd=Path(temporaryRoot), check=True, timeout=renderTimeout,
                       env=renderEnvironment)
        second = json.loads(reportPath.read_text(encoding="utf-8"))

        if first != second:
            changed = [
                f"{locale}/{name}"
                for locale in sorted(first["locales"].keys() | second["locales"].keys())
                for name in sorted(
                    first["locales"].get(locale, {}).get("files", {}).keys()
                    | second["locales"].get(locale, {}).get("files", {}).keys()
                )
                if first["locales"].get(locale, {}).get("files", {}).get(name)
                != second["locales"].get(locale, {}).get("files", {}).get(name)
            ]
            raise ValueError(
                "Fresh strict documentation builds produced different outputs: "
                + ", ".join(changed)
            )

        if originalSources != TrackedSourceHashes(root):
            raise ValueError("Documentation generation modified tracked source inputs")

        second["sourceDateEpoch"] = int(sourceEpoch)
        second["reproducible"] = True
        second["sourceUnchanged"] = True
        second["wheelSha256"] = hashlib.sha256(wheelPaths[0].read_bytes()).hexdigest()
        reportPath.write_text(
            json.dumps(second, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if release_version is not None:
            archivePath = buildRoot / f"1337-{release_version}-api-docs.tar.gz"
            archivePath.unlink(missing_ok=True)
            transfer = SealVersionArchive(root / "_build/api-versions" / release_version,
                                          archivePath)
            (buildRoot / f"1337-{release_version}-api-docs.manifest.json").write_text(
                json.dumps(transfer, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )




def Main() -> int:
    """Run the build CLI and report validation or subprocess failures.

    Returns:
        Zero after successful build/render, or one after a reported operational failure.

    Raises:
        SystemExit: Help is requested or CLI arguments are invalid.
    """

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "render"), nargs="?", default="build")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--installed-packages", type=Path)
    parser.add_argument("--release-version")
    arguments = parser.parse_args()

    try:
        if arguments.command == "render":
            if arguments.installed_packages is None:
                raise ValueError("Render requires an installed wheel source path")

            Render(arguments.root.resolve(), arguments.installed_packages.resolve(),
                   arguments.release_version)

        else:
            Build(arguments.root.resolve(), arguments.release_version)

    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)

        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
