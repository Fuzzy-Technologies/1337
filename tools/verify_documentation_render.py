# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify documentation renderer output for formulas and release locale coverage."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

LOCALES = ("en", "ru")
RUSSIAN_SCRIPT = re.compile(r"[А-Яа-яЁё]")
VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
    "source", "track", "wbr",
})
PROSE_BOUNDARIES = frozenset({
    "address", "article", "aside", "blockquote", "br", "caption", "dd", "details",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav",
    "ol", "p", "pre", "section", "summary", "table", "tbody", "td", "th", "thead",
    "tfoot", "tr", "ul",
})
NON_PROSE_TAGS = frozenset({"code", "nav", "pre", "script", "style", "svg", "template"})
SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+")
QUOTED_TEXT = re.compile(r'«[^«»]*»|“[^“”]*”|„[^„“]*“|"[^"]*"')
PROSE_WORD = re.compile(r"(?:^|\s)[A-Za-z]{2,}(?=[,.!?;:]?(?:\s|$))")


class RenderedProse(HTMLParser):
    """Collect reader-facing prose separately from navigation and code examples."""

    def __init__(self) -> None:
        """Initialize the document language, scope stack, and prose inventory."""

        super().__init__()
        self.language = ""
        self.fallback = False
        self.blocks: set[str] = set()
        self.comparisons: set[str] = set()
        self.parts: list[str] = []
        self.comparableParts: list[str] = []
        self.scopes: list[tuple[str, bool, bool, bool, bool]] = []

    def FinishBlock(self) -> None:
        """Keep each visible block and its complete sentences for comparison across locales."""

        block = " ".join("".join(self.parts).split())

        if block:
            self.blocks.add(block)

        prose = " ".join(QUOTED_TEXT.sub(" ", "".join(self.comparableParts)).split())

        if prose:
            self.comparisons.add(prose)
            self.comparisons.update(sentence for sentence in SENTENCE_BREAK.split(prose)
                                    if sentence.endswith((".", "!", "?")))

        self.parts.clear()
        self.comparableParts.clear()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Track main-content prose blocks and explicit renderer fallback markers.

        Args:
            tag: Normalized HTML element name.
            attrs: Parsed attribute names and decoded values.
        """

        attributes = dict(attrs)

        if tag == "html":
            self.language = (attributes.get("lang") or "").lower()

        _, inMain, suppressed, _, literal = (
            self.scopes[-1] if self.scopes else ("", False, False, False, False)
        )
        inMain = inMain or tag == "main"
        boundary = inMain and not suppressed and tag in PROSE_BOUNDARIES

        if boundary:
            self.FinishBlock()

        if tag in VOID_TAGS:
            return

        suppressed = suppressed or (
            tag in NON_PROSE_TAGS or "hidden" in attributes
            or "mkdocstrings-source" in (attributes.get("class") or "").split()
        )

        if inMain and not suppressed and attributes.get("data-api-docstring-status") in {
            "fallback", "untracked",
        }:
            self.fallback = True

        literal = literal or tag in {"blockquote", "q"} or (
            attributes.get("translate") or ""
        ).lower() == "no"
        self.scopes.append((tag, inMain, suppressed, boundary, literal))

    def handle_endtag(self, tag: str) -> None:
        """Close the current element and any implied nested end tags.

        Args:
            tag: Normalized closing element name.
        """

        for index in range(len(self.scopes) - 1, -1, -1):
            if self.scopes[index][0] == tag:
                if any(scope[3] for scope in self.scopes[index:]):
                    self.FinishBlock()

                del self.scopes[index:]

                return

    def handle_data(self, data: str) -> None:
        """Capture text from the current visible content block only.

        Args:
            data: Text delivered for the active HTML element.
        """

        if self.scopes:
            _, inMain, suppressed, _, literal = self.scopes[-1]

            if inMain and not suppressed:
                self.parts.append(data)
                self.comparableParts.append(" " if literal else data)


def ReadProse(path: Path) -> RenderedProse:
    """Inspect one route's rendered reader-facing content.

    Args:
        path: Rendered UTF-8 HTML file in the composed artifact.

    Returns:
        Declared language, visible text, comparable prose and explicit fallback evidence.
    """

    rendered = RenderedProse()
    rendered.feed(path.read_text(encoding="utf-8"))
    rendered.close()
    rendered.FinishBlock()
    rendered.fallback = rendered.fallback or any(
        block.startswith("English fallback") for block in rendered.blocks
    )

    return rendered


def VerifyLocaleRoutes(
    pagesRoot: Path, releaseVersion: str | None = None, *, productSource: Path | None = None,
) -> dict[str, dict[str, int]]:
    """Check current product, guide and API output and the new release API when selected.

    Args:
        pagesRoot: Successfully composed Jekyll and MkDocs publication artifact.
        releaseVersion: Exact new API edition rendered in the same build, if any.
        productSource: Staged Jekyll sources that establish the complete guide route inventory.

    Returns:
        Checked page counts by route family and locale.

    Raises:
        ValueError: A required route, document language, or rendered translation is invalid.
        OSError: An existing artifact file cannot be read.
    """

    if releaseVersion is not None and not re.fullmatch(
        r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", releaseVersion,
    ):
        raise ValueError(f"Invalid release locale edition: {releaseVersion}")

    families = {
        "product": (("", "ru"), {"index.html"}),
        "versions": (tuple(f"versions/{locale}" for locale in LOCALES), {"index.html"}),
        "guide": (tuple(f"guide/{locale}" for locale in LOCALES),
                  {"index.html", "quickstart/index.html"}),
        "api/latest": (tuple(f"api/latest/{locale}" for locale in LOCALES), {"index.html"}),
    }

    if releaseVersion is not None:
        edition = f"api/{releaseVersion}"
        families[edition] = (tuple(f"{edition}/{locale}" for locale in LOCALES), {"index.html"})

    diagnostics = []
    evidence = {}

    for family, (directories, required) in families.items():
        pages = set(required)

        if family != "product":
            for directory in directories:
                localeRoot = pagesRoot / directory
                pages.update(path.relative_to(localeRoot).as_posix()
                             for path in localeRoot.rglob("index.html"))

                if family == "guide" and productSource is not None:
                    guideSource = productSource / directory
                    stagedPages = {
                        path.relative_to(guideSource).with_suffix(".html").as_posix()
                        for path in guideSource.rglob("index.md") if path.is_file()
                    }

                    for missing in sorted(required - stagedPages):
                        source = (Path(directory) / missing).with_suffix(".md")
                        diagnostics.append(f"{source}: missing staged guide source")

                    pages.update(stagedPages)

        evidence[family] = dict.fromkeys(LOCALES, len(pages))

        for page in sorted(pages):
            englishProse = set()

            for locale, directory in zip(LOCALES, directories, strict=True):
                relative = Path(directory) / page
                path = pagesRoot / relative

                if not path.is_file():
                    diagnostics.append(f"{relative}: missing {locale} documentation route")
                    continue

                rendered = ReadProse(path)

                if rendered.language != locale or not rendered.blocks:
                    diagnostics.append(
                        f"{relative}: expected {locale} language metadata and main content"
                    )

                if locale == "en":
                    englishProse = rendered.comparisons
                    continue

                if rendered.fallback:
                    diagnostics.append(f"{relative}: visible English fallback")

                if not any(RUSSIAN_SCRIPT.search(block) for block in rendered.blocks):
                    diagnostics.append(f"{relative}: no {locale} script in main content")

                shared = sorted(
                    block for block in rendered.comparisons & englishProse
                    if len(PROSE_WORD.findall(block)) >= 4
                    and not RUSSIAN_SCRIPT.search(block)
                )

                if shared:
                    diagnostics.append(f"{relative}: main content repeats English prose")

    if diagnostics:
        raise ValueError("Release documentation locale coverage failed:\n" + "\n".join(diagnostics))

    return evidence


class RenderedMath(HTMLParser):
    """Collect actual MathJax SVG containers from Chromium's rendered DOM."""

    def __init__(self) -> None:
        """Initialize an empty SVG proof and visible mathematical text buffer."""

        super().__init__()
        self.containers = 0
        self.svg_count = 0
        self.math_depth = 0
        self.depth = 0
        self.visible_math: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Record a renderer-owned container or a contained SVG element.

        Args:
            tag: Element name supplied by the standard HTML parser.
            attrs: Parsed attribute pairs; no JavaScript is evaluated here.
        """

        if tag in {"br", "img", "meta", "link", "input", "hr", "source", "wbr"}:
            return

        self.depth += 1

        if tag == "mjx-container" and dict(attrs).get("jax") == "SVG":
            self.containers += 1
            self.math_depth = self.depth

        if tag == "svg" and self.math_depth:
            self.svg_count += 1

    def handle_endtag(self, tag: str) -> None:
        """Close mathematical scopes without inspecting ordinary source code blocks.

        Args:
            tag: Closed element name supplied by HTMLParser.
        """

        if tag == "mjx-container":
            self.math_depth = 0

        self.depth = max(0, self.depth - 1)

    def handle_data(self, data: str) -> None:
        """Collect only text inside actual rendered mathematical containers.

        Args:
            data: Visible element text; executable scripts are outside this scope.
        """

        if self.math_depth:
            self.visible_math.append(data)


def ValidateRenderedMath(dom: str) -> dict[str, int]:
    """Reject missing SVG mathematics or leaked canonical TeX delimiters.

    Args:
        dom: Post-JavaScript Chromium DOM of the representative overview page.

    Returns:
        Counts proving at least the inline and block representative formulas render.

    Raises:
        ValueError: The browser did not produce two SVG formulas or delimiters remain.
    """

    parsed = RenderedMath()
    parsed.feed(dom)

    if parsed.containers < 2 or parsed.svg_count < parsed.containers:
        raise ValueError("Inline and block formula examples must render to MathJax SVG")

    if any(marker in "".join(parsed.visible_math) for marker in ("\\(", "\\)", "\\[", "\\]", "$$")):
        raise ValueError("Rendered mathematics leaked source delimiters")

    return {"containers": parsed.containers, "svgElements": parsed.svg_count}


def VerifyDocumentationRender(api_root: Path, browser: str) -> dict[str, dict[str, int]]:
    """Render all locale overview pages using a bounded offline Chromium invocation.

    Args:
        api_root: Built reference containing English and Russian overview pages.
        browser: Explicit installed Chromium/Chrome executable selected by the caller.

    Returns:
        Locale-scoped actual SVG rendering evidence.

    Raises:
        ValueError: A locale page is missing or formula rendering fails.
        OSError: Chromium cannot be executed.
        subprocess.SubprocessError: Chromium fails or exceeds the bounded deadline.
    """

    evidence = {}

    for locale in LOCALES:
        page = (api_root / locale / "index.html").resolve(strict=True)
        result = subprocess.run(
            [browser, "--headless", "--disable-gpu", "--no-sandbox", "--dump-dom",
             "--virtual-time-budget=8000", "--host-resolver-rules=MAP * ~NOTFOUND",
             page.as_uri()],
            capture_output=True, text=True, check=True, timeout=30,
        )
        evidence[locale] = ValidateRenderedMath(result.stdout)

    return evidence


def Main() -> int:
    """Run the locale artifact check or the existing browser formula proof.

    Returns:
        Zero after all required locales have rendered evidence.
    """

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pages-root", type=Path)
    parser.add_argument("--release-version")
    parser.add_argument("--product-source", type=Path)
    parser.add_argument("--api-root", type=Path, default=Path("_build/api-reference"))
    parser.add_argument(
        "--browser", default=shutil.which("google-chrome") or shutil.which("chromium"),
    )
    parser.add_argument("--output", type=Path, default=Path("_build/docs/render.json"))
    arguments = parser.parse_args()

    if arguments.release_version and arguments.pages_root is None:
        parser.error("--release-version requires --pages-root")

    if arguments.product_source is not None and arguments.pages_root is None:
        parser.error("--product-source requires --pages-root")

    if arguments.pages_root is not None:
        evidence = VerifyLocaleRoutes(
            arguments.pages_root, arguments.release_version, productSource=arguments.product_source,
        )

    else:
        if not arguments.browser:
            raise RuntimeError("A real Chromium browser is required for documentation render proof")

        evidence = VerifyDocumentationRender(arguments.api_root, arguments.browser)

    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
