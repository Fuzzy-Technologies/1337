# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Stage reviewed Jekyll sources and the operator guide for the released version."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
from collections.abc import Sequence
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

PRODUCT_SOURCES = (
    "_config.yml", "_includes/archive-api-url.html", "_layouts/default.html",
    "index.md", "llms.txt",
    "ru/index.md", "sitemap.xml", "static/style.css", "static/light.css", "static/main.js",
    "static/images/1337-logo.png", "zh-cn/index.md", "_layouts/versions.html",
    "versions/en/index.md", "versions/ru/index.md", "versions/zh-cn/index.md",
)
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
    ) -> None:
        """Record original line offsets and the corresponding public archive routes.

        Args:
            source: Decoded HTML from the verified release snapshot.
            originalUrl: Absolute published page URL used to resolve its historical links.
            archivedUrl: Absolute versioned page URL used to test whether relative links still work.
            archiveRoutes: Original URL paths mapped to their versioned guide and asset paths.
        """
        super().__init__(convert_charrefs=False)
        self.source = source
        self.originalUrl = originalUrl
        self.archivedUrl = archivedUrl
        self.archiveRoutes = archiveRoutes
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
            return resolved._replace(path=HISTORICAL_API[resolved.path]).geturl()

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


def ReadArchivedGuide(root: Path, destination: Path, *,
                      guideCompatibility: bool = False) -> dict[str, bytes]:
    """Verify the original Pages receipt and prepare the released guide for staging.

    Args:
        root: Repository root containing the retained release receipt and inputs.
        destination: Proposed staging root used to validate the input paths.
        guideCompatibility: Fill missing reviewed routes used by the released API.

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
            )
            content = parser.Render().encode("utf-8")

            if (
                guideCompatibility and name.startswith("guide/") and name.endswith("/index.html")
                and name not in PRODUCT_SOURCES
                and Path(name).with_suffix(".md").as_posix() not in PRODUCT_SOURCES
            ):
                alias = ArchivedGuideLinks(originalHtml, originalUrl, originalUrl, archiveRoutes)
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
    archive = ReadArchivedGuide(root, destination, guideCompatibility=guideCompatibility)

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
