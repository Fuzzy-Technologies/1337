# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Stage reviewed Jekyll sources and the operator guide for the released version."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tomllib
from collections.abc import Sequence
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

PRODUCT_SOURCES = (
    "_config.yml", "_includes/archive-api-url.html", "_layouts/default.html", "_layouts/guide.html",
    "index.md", "llms.txt",
    "ru/index.md", "sitemap.xml", "static/style.css", "static/light.css", "static/main.js",
    "static/images/1337-logo.png", "_layouts/versions.html",
    "versions/en/index.md", "versions/ru/index.md",
    "guide/en/agents/index.md", "guide/en/ci/index.md", "guide/en/guided-assessment/index.md",
    "guide/en/index.md", "guide/en/quickstart/index.md", "guide/en/reports/index.md",
    "guide/en/vision/index.md", "guide/en/workspaces/index.md",
    "guide/ru/agents/index.md", "guide/ru/ci/index.md", "guide/ru/findings/index.md",
    "guide/ru/guided-assessment/index.md", "guide/ru/index.md", "guide/ru/intelligence/index.md",
    "guide/ru/quickstart/index.md", "guide/ru/reports/index.md",
    "guide/ru/saved-responses/index.md", "guide/ru/saved-web/index.md",
    "guide/ru/standards/index.md", "guide/ru/vision/index.md", "guide/ru/workspaces/index.md",
)
HANDBOOK_CHAPTERS = {
    "FINDINGS.md": "findings",
    "INTELLIGENCE_CLI.md": "intelligence",
    "SAVED_RESPONSE_REVIEW.md": "saved-responses",
    "SAVED_WEB_SCAN_DEMO.md": "saved-web",
    "STANDARDS_MAPPING.md": "standards",
}
TRAINING_FIXTURE = "docs/examples/guided-assessment.cve.json"
TRAINING_DESTINATION = "guide/en/guided-assessment/training-cve.json"
SOURCE_REPOSITORY = "https://github.com/Fuzzy-Technologies/1337"
MARKDOWN_LINK_TARGET = re.compile(
    r"(?<=\]\()((?:[.\w/-]+\.md|\.\./contracts/[\w-]+(?:[./][\w-]+)*\.json)"
    r"(?:#[A-Za-z0-9_-]+)?)(?=\))"
)
CODE_FENCE = re.compile(r"^(`{3,}|~{3,})")
LOCAL_API_VERSIONS = ("0.3.0", "0.4.0")
GUIDE_CUSTODY = ".github/documentation-custody/0.4.0"
GUIDE_RECEIPT_SHA256 = "6ae8d66884f031782594c434b34387bae61f0e229134d182d596d28069584078"
GUIDE_ARCHIVE = "guide/0.4.0"
HISTORICAL_HOST = "fuzzy-technologies.com"
HISTORICAL_ORIGIN = f"https://{HISTORICAL_HOST}"
HISTORICAL_API = {
    f"/1337/api/{source}/{locale}/": f"/1337/api/0.4.0/{locale}/"
    for source in ("latest", "0.4.0")
    for locale in ("en", "ru", "zh-cn")
}
HTML_ATTRIBUTE = re.compile(
    r"""\s+(?P<name>[^\s<>/="'`]+)(?:\s*=\s*(?P<value>"[^"]*"|'[^']*'|[^\s>]+))?"""
)


class ArchivedGuideLinks(HTMLParser):
    """Retarget URL attributes while retaining all other historical HTML bytes."""

    def __init__(
        self, source: str, originalUrl: str, archivedUrl: str, archiveRoutes: dict[str, str],
        *, localReleaseApi: bool = False,
    ) -> None:
        """Record original line offsets and the corresponding public archive routes.

        Args:
            source: Decoded HTML from the verified release snapshot.
            originalUrl: Absolute published page URL used to resolve its historical links.
            archivedUrl: Absolute versioned page URL used to test whether relative links still work.
            archiveRoutes: Original URL paths mapped to their versioned guide and asset paths.
            localReleaseApi: The artifact also hosts the guide's released API reference.
        """
        super().__init__(convert_charrefs=False)
        self.source = source
        self.originalUrl = originalUrl
        self.archivedUrl = archivedUrl
        self.archiveRoutes = archiveRoutes
        self.localReleaseApi = localReleaseApi
        self.lineOffsets = [0, *(offset + 1 for offset, char in enumerate(source) if char == "\n")]
        self.edits: list[tuple[int, int, str]] = []

    def ArchiveUrl(self, reference: str) -> str:
        """Keep same-version guide targets and point API links at the released reference.

        Args:
            reference: Decoded URL attribute value from the historical HTML.

        Returns:
            The reference as authored when it still resolves correctly, or a retargeted URL
            preserving the query and fragment.
        """
        resolved = urlsplit(urljoin(self.originalUrl, reference))

        if resolved.netloc != HISTORICAL_HOST:
            return reference

        if resolved.path in HISTORICAL_API:
            releasedApi = resolved._replace(path=HISTORICAL_API[resolved.path])

            if self.localReleaseApi:
                releasedApi = releasedApi._replace(scheme="", netloc="")

            return releasedApi.geturl()

        archivedPath = self.archiveRoutes.get(resolved.path)

        if archivedPath is None:
            return reference

        if urlsplit(urljoin(self.archivedUrl, reference)) == resolved._replace(path=archivedPath):
            return reference

        original = urlsplit(reference)
        return urlunsplit((original.scheme, original.netloc, archivedPath,
                           resolved.query, resolved.fragment))

    def HandleTag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Record edits inside real start tags, including Open Graph URL metadata.

        Args:
            tag: Normalized element name supplied by HTMLParser.
            attrs: Decoded attribute names and optional values from the same start tag.
        """
        names = {"href", "src"}

        if tag == "meta" and dict(attrs).get("property") == "og:url":
            names.add("content")

        if not any(name in names for name, _ in attrs):
            return

        line, column = self.getpos()
        offset = self.lineOffsets[line - 1] + column
        rawTag = self.get_starttag_text() or ""

        for attribute in HTML_ATTRIBUTE.finditer(rawTag):
            rawValue = attribute["value"]

            if attribute["name"].lower() not in names or rawValue is None:
                continue

            start, end = attribute.span("value")

            if rawValue.startswith(("'", '"')):
                start += 1
                end -= 1

            value = unescape(rawTag[start:end])
            revised = self.ArchiveUrl(value)

            if revised != value:
                self.edits.append((offset + start, offset + end, escape(revised)))

    handle_starttag = HandleTag
    handle_startendtag = HandleTag

    def Render(self) -> str:
        """Render one historical document by applying the URL edits at their source offsets.

        Returns:
            Original HTML with archive destinations substituted into the applicable attributes.
        """
        self.feed(self.source)
        self.close()
        parts: list[str] = []
        cursor = 0

        for start, end, value in self.edits:
            parts.extend((self.source[cursor:start], value))
            cursor = end

        parts.append(self.source[cursor:])
        return "".join(parts)


def ReviewedProductSource(root: Path, name: str, destination: Path) -> Path:
    """Validate a reviewed file against the repository and staging boundaries.

    Args:
        root: Repository root containing the allowlisted inputs.
        name: Repository-relative path from the product allowlist or verified guide receipt.
        destination: Proposed staging root used to detect overlap with the input.

    Returns:
        Path to the validated input file.

    Raises:
        ValueError: The input is missing, symbolic, or inside the proposed staging root.
    """
    source = root / name

    if any(part.is_symlink() for part in (source, *source.parents)):
        raise ValueError(f"Product source contains a symbolic link: {name}")

    if not source.is_file():
        raise ValueError(f"Missing reviewed product source: {name}")

    if source == destination or destination in source.parents:
        raise ValueError(f"Product output overlaps reviewed source: {name}")

    return source


def HandbookSource(source: Path, origin: str, slug: str) -> str:
    """Prepare a canonical operator chapter for the published handbook.

    Args:
        source: Markdown chapter distributed with this release.
        origin: Repository directory URL at the exact source revision.
        slug: Stable public topic shared by the three guide locales.

    Returns:
        Jekyll front matter and the chapter with its public links resolved.

    Raises:
        ValueError: The chapter has no top-level title.
        OSError: The chapter cannot be read.
    """

    lines = source.read_text(encoding="utf-8").splitlines(keepends=True)

    if not lines or not lines[0].startswith("# "):
        raise ValueError(f"Missing handbook chapter title: {source.name}")

    title = json.dumps(lines[0][2:].strip(), ensure_ascii=False)
    header = f'---\nlayout: guide\nlang: en\ntitle: {title}\ntranslations: "/{slug}/"\n---\n\n'

    def ChapterLink(match: re.Match[str]) -> str:
        """Link to the rendered chapter when available or to its reviewed source.

        Args:
            match: Matched Markdown destination outside a fenced example.

        Returns:
            Destination in the guide or the exact Git checkout.
        """

        target, separator, fragment = match.group().partition("#")

        if target in HANDBOOK_CHAPTERS:
            return f"../{HANDBOOK_CHAPTERS[target]}/{separator}{fragment}"

        return urljoin(origin, match.group())

    fence = ""

    for index, line in enumerate(lines):
        marker = CODE_FENCE.match(line)

        if marker:
            if not fence:
                fence = marker[1]

            elif line.strip().startswith(fence) and not line.strip().strip(fence[0]):
                fence = ""

        elif not fence:
            lines[index] = MARKDOWN_LINK_TARGET.sub(ChapterLink, line)

    return header + "".join(lines)


def ReadArchivedGuide(root: Path, destination: Path, *,
                      guideCompatibility: bool = False,
                      localReleaseApi: bool = False) -> dict[str, bytes]:
    """Verify the original Pages receipt and prepare the released guide for staging.

    Args:
        root: Repository root containing the retained release receipt and inputs.
        destination: Proposed staging root used to validate the input paths.
        guideCompatibility: Fill missing reviewed routes used by the released API.
        localReleaseApi: An original 0.4.0 API archive will be included in this artifact.

    Returns:
        Versioned staging paths mapped to retargeted HTML and verified supporting file bytes.

    Raises:
        ValueError: An input path violates the staging boundary or an input digest differs.
        OSError: A reviewed custody file cannot be read.
    """
    receiptData = ReviewedProductSource(root, f"{GUIDE_CUSTODY}/receipt.json", destination)
    receiptBytes = receiptData.read_bytes()

    if hashlib.sha256(receiptBytes).hexdigest() != GUIDE_RECEIPT_SHA256:
        raise ValueError("Retained guide receipt differs from the original Pages receipt")

    receipt = json.loads(receiptBytes)
    basePath = receipt["base_path"]
    entries = receipt["files"]
    outputPaths = {name: f"{GUIDE_ARCHIVE}/{name.removeprefix('guide/')}" for name in entries}
    archiveRoutes = {
        entry["published_path"]: f"{basePath}/{outputPaths[name].removesuffix('index.html')}"
        for name, entry in entries.items()
    }
    archive: dict[str, bytes] = {}
    generatedGuide = {f"guide/en/{slug}/index.html" for slug in HANDBOOK_CHAPTERS.values()}

    for name, entry in entries.items():
        source = ReviewedProductSource(root, f"{GUIDE_CUSTODY}/pages/{name}", destination)
        content = source.read_bytes()

        if len(content) != entry["bytes"] or hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError(f"Retained guide file differs from the original Pages receipt: {name}")

        if name.endswith(".html"):
            originalPath = entry["published_path"]
            originalUrl = HISTORICAL_ORIGIN + originalPath
            originalHtml = content.decode("utf-8")
            parser = ArchivedGuideLinks(
                originalHtml, originalUrl,
                HISTORICAL_ORIGIN + archiveRoutes[originalPath], archiveRoutes,
                localReleaseApi=localReleaseApi,
            )
            content = parser.Render().encode("utf-8")

            if (
                guideCompatibility and name.startswith(("guide/en/", "guide/ru/"))
                and name.endswith("/index.html")
                and name not in generatedGuide and name not in PRODUCT_SOURCES
                and Path(name).with_suffix(".md").as_posix() not in PRODUCT_SOURCES
            ):
                alias = ArchivedGuideLinks(
                    originalHtml, originalUrl, originalUrl, archiveRoutes,
                    localReleaseApi=localReleaseApi,
                )
                archive[name] = alias.Render().encode("utf-8")

        archive[outputPaths[name]] = content

    return archive


def PrepareProductSite(
    root: Path, destination: Path, *, guideCompatibility: bool = False,
    localApiVersions: Sequence[str] = (),
) -> None:
    """Stage reviewed product sources and the retained release guide to an absent directory.

    Args:
        root: Repository containing the reviewed product sources.
        destination: Disposable staging directory; existing output is rejected.
        guideCompatibility: Fill missing reviewed guide routes required by archived API pages.
        localApiVersions: API editions selected for inclusion in the composed artifact.

    Raises:
        ValueError: Input is missing, symbolic, unverified, or overlaps the output.
        FileExistsError: Destination already exists.
        OSError: Staging fails; partially copied output is removed.
    """

    if root.is_symlink():
        raise ValueError("Product source root must not be a symbolic link")

    root = root.resolve(strict=True)
    destination = destination.absolute()

    if destination.is_symlink() or destination.exists():
        raise FileExistsError(f"Product staging output already exists: {destination}")

    if any(parent.is_symlink() for parent in destination.parents):
        raise ValueError("Product output parent must not be a symbolic link")

    if any(version not in LOCAL_API_VERSIONS for version in localApiVersions):
        raise ValueError("Unsupported local API version")

    sources = {name: ReviewedProductSource(root, name, destination) for name in PRODUCT_SOURCES}
    training = ReviewedProductSource(root, TRAINING_FIXTURE, destination)
    chapters = {slug: ReviewedProductSource(root, f"docs/{name}", destination)
                for name, slug in HANDBOOK_CHAPTERS.items()}
    metadata = ReviewedProductSource(root, "pyproject.toml", destination)
    version = tomllib.loads(metadata.read_text(encoding="utf-8"))["project"]["version"]
    revision = f"v{quote(version, safe='')}"

    if (root / ".git").exists():
        revision = subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--verify", "HEAD"], text=True, timeout=30,
        ).strip()

    origin = f"{SOURCE_REPOSITORY}/blob/{revision}/docs/"
    archive = ReadArchivedGuide(
        root, destination, guideCompatibility=guideCompatibility,
        localReleaseApi="0.4.0" in localApiVersions,
    )

    destination.mkdir(parents=True, exist_ok=False)

    try:
        for name, source in sources.items():
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)

        for name, content in archive.items():
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)

        trainingTarget = destination / TRAINING_DESTINATION
        trainingTarget.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(training, trainingTarget)

        for slug, source in chapters.items():
            target = destination / f"guide/en/{slug}/index.md"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(HandbookSource(source, origin, slug), encoding="utf-8")

        if localApiVersions:
            data = destination / "_data"
            data.mkdir()
            (data / "local_api_versions.json").write_text(
                json.dumps(sorted(set(localApiVersions))) + "\n", encoding="utf-8",
            )

    except BaseException:
        shutil.rmtree(destination)
        raise


def Main() -> int:
    """Stage reviewed product sources from command-line paths.

    Returns:
        Zero after the staging directory has been populated successfully.
    """

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--guide-compatibility", action="store_true")
    parser.add_argument("--local-api-version", action="append", choices=LOCAL_API_VERSIONS,
                        default=[])
    arguments = parser.parse_args()
    PrepareProductSite(arguments.root, arguments.output,
                       guideCompatibility=arguments.guide_compatibility,
                       localApiVersions=arguments.local_api_version)

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
