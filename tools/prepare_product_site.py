# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Stage only reviewed Jekyll sources, excluding package and private build state."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from urllib.parse import quote, urljoin

PRODUCT_SOURCES = (
    "_config.yml", "_layouts/default.html", "_layouts/guide.html", "index.md", "llms.txt",
    "ru/index.md", "sitemap.xml", "static/style.css", "static/light.css", "static/main.js",
    "static/images/1337-logo.png", "zh-cn/index.md",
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
)
# These operator chapters are rendered from the same Markdown distributed in the repository.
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
MARKDOWN_LINK_TARGET = re.compile(r"(?<=\]\()([.\w/-]+\.md(?:#[A-Za-z0-9_-]+)?)(?=\))")
CODE_FENCE = re.compile(r"^(`{3,}|~{3,})")


def HandbookSource(source: Path, origin: str) -> str:
    """Prepare a canonical operator chapter for the published handbook.

    Args:
        source: Markdown chapter distributed with this release.
        origin: GitHub directory URL for ancillary files at the same revision.

    Returns:
        Jekyll front matter and the chapter with its HTML or source links resolved.

    Raises:
        ValueError: The chapter has no top-level title.
        OSError: The chapter cannot be read.
    """

    lines = source.read_text(encoding="utf-8").splitlines(keepends=True)
    if not lines or not lines[0].startswith("# "):
        raise ValueError(f"Missing handbook chapter title: {source.name}")

    title = json.dumps(lines[0][2:].strip(), ensure_ascii=False)
    header = f"---\nlayout: guide\nlang: en\ntitle: {title}\n---\n\n"

    def ChapterLink(match: re.Match[str]) -> str:
        """Link to the rendered chapter when available and to GitHub for design records."""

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


def PrepareProductSite(root: Path, destination: Path) -> None:
    """Copy the explicit product-site allowlist to an absent directory.

    Args:
        root: Repository containing the reviewed product sources.
        destination: Disposable staging directory; existing output is rejected.

    Raises:
        ValueError: Input is missing, symbolic, or output overlaps source files.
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

    chapters = tuple(f"docs/{filename}" for filename in HANDBOOK_CHAPTERS)

    for name in (*PRODUCT_SOURCES, *chapters, TRAINING_FIXTURE, "pyproject.toml"):
        source = root / name

        if any(part.is_symlink() for part in (source, *source.parents)):
            raise ValueError(f"Product source contains a symbolic link: {name}")

        if not source.is_file():
            raise ValueError(f"Missing reviewed product source: {name}")

        if source == destination or destination in source.parents:
            raise ValueError(f"Product output overlaps reviewed source: {name}")

    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = quote(project["version"], safe="")
    revision = f"v{version}"
    # A Pages checkout is available before its product tag. Point readers to its exact documents.
    if (root / ".git").exists():
        revision = subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--verify", "HEAD"], text=True
        ).strip()

    origin = f"{SOURCE_REPOSITORY}/blob/{revision}/docs/"
    destination.mkdir(parents=True, exist_ok=False)

    try:
        for name in PRODUCT_SOURCES:
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, target)

        training = destination / TRAINING_DESTINATION
        shutil.copyfile(root / TRAINING_FIXTURE, training)

        for filename, slug in HANDBOOK_CHAPTERS.items():
            target = destination / "guide" / "en" / slug / "index.md"
            target.parent.mkdir(parents=True, exist_ok=True)
            text = HandbookSource(root / "docs" / filename, origin)
            target.write_text(text, encoding="utf-8")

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
    arguments = parser.parse_args()
    PrepareProductSite(arguments.root, arguments.output)

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
