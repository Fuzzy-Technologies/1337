# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Require proof of rendered mathematics and approved release locale content."""

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools.build_api_reference import PreparePublicOutput
from tools.compose_documentation import ValidateLinks
from tools.verify_documentation_render import (
    LOCALES,
    Main,
    ValidateRenderedMath,
    VerifyDocumentationRender,
    VerifyLocaleRoutes,
)

TRANSLATED_PROSE = {
    "en": "The reader can open a saved report.",
    "ru": (
        "\u0427\u0438\u0442\u0430\u0442\u0435\u043b\u044c \u043c\u043e\u0436\u0435\u0442 "
        "\u043e\u0442\u043a\u0440\u044b\u0442\u044c \u0441\u043e\u0445\u0440\u0430\u043d"
        "\u0451\u043d\u043d\u044b\u0439 \u043e\u0442\u0447\u0451\u0442."
    ),
}
RUSSIAN_REFERENCE = "\u0421\u043f\u0440\u0430\u0432\u043e\u0447\u043d\u0438\u043a"


def PublishedLocaleFixture(root: Path) -> None:
    """Create the complete synthetic product and reference routes used by locale checks."""

    for locale, prose in TRANSLATED_PROSE.items():
        directories = (
            "" if locale == "en" else locale, f"versions/{locale}", f"guide/{locale}",
            f"guide/{locale}/quickstart", f"api/latest/{locale}", f"api/0.5.0/{locale}",
        )

        for directory in directories:
            page = root / directory / "index.html"
            page.parent.mkdir(parents=True, exist_ok=True)
            page.write_text(
                f'<html lang="{locale}"><main><p>{prose}</p>'
                '<pre><code>The reader can open a saved report.</code></pre>'
                '<div data-api-docstring-status="untracked" hidden>'
                '<p>The reader can open a saved report.</p></div>'
                '<p hidden>English fallback hidden intentionally.</p></main></html>',
                encoding="utf-8",
            )


def test_ReleaseCliVerifiesOnlyCurrentAndSelectedVersionedRoutes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify all current locale routes while inherited archive bytes remain untouched."""

    site = tmp_path / "site"
    PublishedLocaleFixture(site)
    old = site / "api/0.4.0/ru/index.html"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"<html lang=en><main><p>English fallback</p></main></html>")
    original = old.read_bytes()
    output = tmp_path / "render.json"
    monkeypatch.setattr(sys, "argv", [
        "render", "--pages-root", str(site), "--release-version", "0.5.0",
        "--output", str(output),
    ])
    assert Main() == 0, "The release renderer rejected a complete localized Pages artifact"
    result = json.loads(output.read_text(encoding="utf-8"))
    assert set(result) == {"product", "versions", "guide", "api/latest", "api/0.5.0"}, (
        "Locale evidence must cover the current sites and only the selected versioned API"
    )
    assert result["guide"] == dict.fromkeys(LOCALES, 2), (
        "Locale evidence must count both the guide landing and quickstart in every language"
    )
    assert old.read_bytes() == original, "Locale verification changed the inherited archive bytes"


def test_ReleaseRequiresEveryStagedGuideTopic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject the loss of a staged chapter from every rendered locale."""

    site = tmp_path / "site"
    productSource = tmp_path / "product-source"
    PublishedLocaleFixture(site)
    output = tmp_path / "render.json"

    for locale, prose in TRANSLATED_PROSE.items():
        for topic in ("", "quickstart", "saved-web"):
            source = productSource / "guide" / locale / topic / "index.md"
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(prose, encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "render", "--pages-root", str(site), "--product-source", str(productSource),
        "--release-version", "0.5.0", "--output", str(output),
    ])

    with pytest.raises(ValueError) as error:
        Main()

    assert not output.exists(), "A missing guide topic produced release evidence"

    for locale, prose in TRANSLATED_PROSE.items():
        assert f"guide/{locale}/saved-web/index.html: missing {locale}" in str(error.value), (
            f"The release report omitted the missing saved-web topic for {locale}"
        )
        page = site / "guide" / locale / "saved-web" / "index.html"
        page.parent.mkdir()
        page.write_text(f'<html lang="{locale}"><main><p>{prose}</p></main>', encoding="utf-8")

    assert Main() == 0, "Restoring the complete staged topic did not restore release coverage"
    assert json.loads(output.read_text(encoding="utf-8"))["guide"] == dict.fromkeys(LOCALES, 3), (
        "Release evidence failed to count the restored guide topic"
    )

    (productSource / "guide/ru/quickstart/index.md").unlink()

    with pytest.raises(
        ValueError, match=r"guide/ru/quickstart/index\.md: missing staged guide source",
    ):
        Main()


def test_ProductSourcesRequireRenderedPages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject staged sources without a Pages artifact to reconcile."""

    monkeypatch.setattr(sys, "argv", ["render", "--product-source", "product-source"])

    with pytest.raises(SystemExit) as error:
        Main()

    assert error.value.code == 2, "Unbound staged guide sources did not fail CLI parsing"


@pytest.mark.parametrize("edition", ("latest", "0.5.0"))
@pytest.mark.parametrize("mixedParagraph", (False, True))
def test_ReleaseRejectsWorkingLocaleUrlWithEnglishOutput(
    tmp_path: Path, edition: str, mixedParagraph: bool,
) -> None:
    """Reject the real MkDocs page even when its declared locale and URL both resolve."""

    pytest.importorskip("mkdocs", reason="Strict rendering requires the separate docs tooling lock")

    from mkdocs.commands.build import build
    from mkdocs.config import load_config

    site = tmp_path / "1337"
    PublishedLocaleFixture(site)
    docs = tmp_path / "docs"
    docs.mkdir()
    english = TRANSLATED_PROSE["en"]
    body = f'{TRANSLATED_PROSE["ru"]} {english}' if mixedParagraph else english
    (docs / "index.md").write_text(
        f'# {RUSSIAN_REFERENCE}\n\n{body}\n', encoding="utf-8",
    )
    settings = tmp_path / "mkdocs.yml"
    settings.write_text(
        "site_name: Locale fixture\ntheme:\n  name: material\n  language: ru\n"
        f"site_url: https://fuzzy-technologies.github.io/1337/api/{edition}/ru/\n",
        encoding="utf-8",
    )
    destination = site / f"api/{edition}/ru"
    build(load_config(config_file=str(settings), site_dir=str(destination)))
    PreparePublicOutput(destination)
    index = site / "index.html"
    index.write_text(
        index.read_text(encoding="utf-8")
        + f'<a href="/1337/api/{edition}/ru/">Russian API</a>',
        encoding="utf-8",
    )
    assert ValidateLinks(site)["internal_references"] > 0, (
        "The real English-body regression must have a working localized route"
    )

    with pytest.raises(ValueError, match=rf"api/{edition}/ru/index.html: main content repeats"):
        VerifyLocaleRoutes(site, "0.5.0")


@pytest.mark.parametrize("layout", (
    "{localized}{english}",
    "{localized}<div>{english}</div>",
    "{localized}<section><span>{english}</span></section>",
    "<article>{english}{localized}</article>",
    "<div>{localized}{english}</div>",
    ("{localized}<div>\u041f\u0435\u0440\u0432\u0430\u044f "
     "\u0441\u0442\u0440\u043e\u043a\u0430.<br>{english}</div>"),
))
def test_ReleaseRejectsRepeatedEnglishOutsideParagraphs(tmp_path: Path, layout: str) -> None:
    """Compare direct and inline prose blocks even when adjacent paragraphs are translated."""

    PublishedLocaleFixture(tmp_path)
    english = "The original report contains five saved findings."
    (tmp_path / "guide/en/index.html").write_text(
        f'<html lang="en"><main><p>{english}</p></main></html>', encoding="utf-8",
    )
    section = layout.format(
        localized=f'<p>{TRANSLATED_PROSE["ru"]}</p>',
        english=english.replace("report contains", "<strong>report</strong> contains"),
    )
    (tmp_path / "guide/ru/index.html").write_text(
        f'<html lang="ru"><main>{section}</main></html>', encoding="utf-8",
    )

    with pytest.raises(ValueError, match="guide/ru/index.html: main content repeats English prose"):
        VerifyLocaleRoutes(tmp_path, "0.5.0")


def test_ReleaseAcceptsLocalizedInlineProseAndPreservedIdentifiers(tmp_path: Path) -> None:
    """Ignore non-prose scopes without treating bare dotted API identifiers as sentences."""

    PublishedLocaleFixture(tmp_path)
    identifier = "<div>fuzzy1337.adapters.native_http.Transport.Open</div>"
    english = TRANSLATED_PROSE["en"]
    (tmp_path / "guide/en/index.html").write_text(
        f'<html lang="en"><main><span>{english}</span>{identifier}</main></html>',
        encoding="utf-8",
    )
    (tmp_path / "guide/ru/index.html").write_text(
        f'<html lang="ru"><main><span>{TRANSLATED_PROSE["ru"]}</span>{identifier}'
        f'<nav>{english}</nav><script>{english}</script><style>{english}</style>'
        f'<details class="mkdocstrings-source"><p>{english}</p></details>'
        f'<section hidden>{english}</section><pre><code>{english}</code></pre>'
        '</main></html>', encoding="utf-8",
    )
    assert VerifyLocaleRoutes(tmp_path, "0.5.0")["guide"]["ru"] == 2, (
        "Localized inline content and canonical API identifiers must pass on both guide routes"
    )


@pytest.mark.parametrize("quotation", (
    "<q>{english}</q>", "<blockquote><p>{english}</p></blockquote>",
    '<span translate="no">{english}</span>',
    "\u00abFirst example. {english} Last example.\u00bb",
))
def test_ReleaseAcceptsCanonicalQuotationsExamplesAndNames(
    tmp_path: Path, quotation: str,
) -> None:
    """Preserve literal examples and names when checking adapted guide paragraphs."""

    PublishedLocaleFixture(tmp_path)
    english = TRANSLATED_PROSE["en"]
    brand = "1337 Security Workbench by Fuzzy Technologies"
    (tmp_path / "guide/en/index.html").write_text(
        f'<html lang="en"><main><p>{brand}</p><p>HTTP. {english}</p></main></html>',
        encoding="utf-8",
    )
    quoted = quotation.format(english=english)
    (tmp_path / "guide/ru/index.html").write_text(
        f'<html lang="ru"><main><p>{TRANSLATED_PROSE["ru"]} HTTP. {brand}.</p>'
        f'<div>{quoted}</div><p><code>{english}</code></p></main></html>', encoding="utf-8",
    )

    assert VerifyLocaleRoutes(tmp_path, "0.5.0")["guide"]["ru"] == 2, (
        "Intentional quotations, canonical product names and code must remain publishable"
    )


@pytest.mark.parametrize("status", ("untracked", "fallback"))
def test_ReleaseRejectsMissingWrongLanguageAndExplicitFallback(tmp_path: Path, status: str) -> None:
    """Emit the route and reason for missing, incorrectly labelled, and fallback content."""

    PublishedLocaleFixture(tmp_path)
    (tmp_path / "guide/ru/quickstart/index.html").unlink()
    (tmp_path / "ru/index.html").write_text(
        '<html lang="en"><main><p>English without any translated text.</p></main></html>',
        encoding="utf-8",
    )
    (tmp_path / "api/latest/ru/index.html").write_text(
        f'<html lang="ru"><main><p>{TRANSLATED_PROSE["ru"]}</p>'
        '<p>English fallback for generated API descriptions</p></main></html>',
        encoding="utf-8",
    )
    (tmp_path / "api/0.5.0/ru/index.html").write_text(
        f'<html lang="ru"><main><h1>{RUSSIAN_REFERENCE}</h1>'
        f'<blockquote translate="no"><div data-api-docstring-status="{status}">'
        '<p>Visible English prose.</p></div></blockquote> Continued in English.'
        '</main></html>', encoding="utf-8",
    )

    with pytest.raises(ValueError) as error:
        VerifyLocaleRoutes(tmp_path, "0.5.0")

    diagnostics = str(error.value)
    expected = (
        "guide/ru/quickstart/index.html: missing ru",
        "ru/index.html: expected ru language metadata",
        "ru/index.html: no ru script in main content",
        "api/0.5.0/ru/index.html: visible English fallback",
        "api/latest/ru/index.html: visible English fallback",
    )

    for diagnostic in expected:
        assert diagnostic in diagnostics, f"Missing locale diagnostic {diagnostic!r}"

    with pytest.raises(ValueError, match="Invalid release locale edition"):
        VerifyLocaleRoutes(tmp_path, "../0.5.0")


def MathDom(text: str = "x") -> str:
    """Create two representative browser-generated SVG formula containers."""

    return 2 * f'<mjx-container jax="SVG"><svg><title>{text}</title></svg></mjx-container>'


def test_ActualSvgFormulasAreAccepted() -> None:
    """Accept inline and block SVG output while ignoring literal examples in source blocks."""

    evidence = ValidateRenderedMath(MathDom() + '<pre><code>\\(x\\)</code></pre>')
    assert evidence == {"containers": 2, "svgElements": 2}, "Actual SVG proof was lost"


@pytest.mark.parametrize("dom", (
    '<span class="arithmatex">\\(x\\)</span>',
    '<mjx-container jax="CHTML"><span>x</span></mjx-container>',
    '<mjx-container jax="SVG"></mjx-container>' * 2,
    MathDom("\\(x\\)"),
    MathDom("$$x$$"),
))
def test_UnrenderedOrLeakedMathematicsIsRejected(dom: str) -> None:
    """Reject merely present resources, failed rendering, and visible source delimiters."""

    with pytest.raises(ValueError):
        ValidateRenderedMath(dom)


def test_AllLocalesUseBoundedOfflineBrowser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove the renderer uses locale output and bounds its external process authority."""

    calls = []

    for locale in LOCALES:
        page = tmp_path / locale / "index.html"
        page.parent.mkdir()
        page.write_text("unrendered", encoding="utf-8")

    def Run(command: list[str], **options: object) -> SimpleNamespace:
        """Record the external boundary and supply a completed browser DOM."""

        calls.append((command, options))

        return SimpleNamespace(stdout=MathDom())

    monkeypatch.setattr(subprocess, "run", Run)
    evidence = VerifyDocumentationRender(tmp_path, "reviewed-chromium")
    assert set(evidence) == set(LOCALES), "A locale lacked real rendering proof"
    assert len(calls) == len(LOCALES), "Every locale must pass the external renderer"

    for command, options in calls:
        assert command[0] == "reviewed-chromium", "Renderer executable was silently changed"
        assert "--host-resolver-rules=MAP * ~NOTFOUND" in command, (
            "Renderer enabled remote resources"
        )
        assert options["timeout"] == 30 and options["check"], "Browser failure/deadline was hidden"


def test_BrowserFailurePropagates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never convert browser startup failure into successful formula evidence."""

    page = tmp_path / "en/index.html"
    page.parent.mkdir()
    page.write_text("unrendered", encoding="utf-8")

    def Run(*args: object, **kwargs: object) -> None:
        """Simulate a bounded browser process failure."""

        raise subprocess.TimeoutExpired("chromium", 30)

    monkeypatch.setattr(subprocess, "run", Run)

    with pytest.raises(subprocess.TimeoutExpired):
        VerifyDocumentationRender(tmp_path, "chromium")


def test_RenderCliPreservesLocaleEvidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise command parsing and evidence serialization after the bounded browser proof."""

    for locale in LOCALES:
        path = tmp_path / locale / "index.html"
        path.parent.mkdir()
        path.write_text("before rendering", encoding="utf-8")

    def Run(*args: object, **kwargs: object) -> SimpleNamespace:
        """Supply successful DOM proof at the unit-tested browser boundary."""

        return SimpleNamespace(stdout=MathDom())

    monkeypatch.setattr(subprocess, "run", Run)
    output = tmp_path / "evidence/render.json"
    monkeypatch.setattr(sys, "argv", ["render", "--api-root", str(tmp_path),
                                      "--browser", "fixture-browser", "--output", str(output)])
    assert Main() == 0, "Rendering CLI rejected valid locale proofs"
    assert set(json.loads(output.read_text())) == set(LOCALES), (
        "CLI dropped locale rendering evidence"
    )


def test_MissingBrowserFailsCli(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing real browser capability cannot turn a documentation gate green."""

    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(sys, "argv", ["render"])

    with pytest.raises(RuntimeError, match="real Chromium"):
        Main()
