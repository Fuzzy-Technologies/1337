# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify portable locale identity, source drift, and accountable review contracts."""

import hashlib
import json
import shutil
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import tomlkit

from tools import build_api_reference as API
from tools import locale_documentation as LOCALE

ROOT = Path(__file__).resolve().parents[2]


def CopySources(destination: Path) -> Path:
    """Copy only the authored contracts needed for a deterministic mutation test."""

    for directory in ("src", "docs/i18n", "docs/site"):
        shutil.copytree(ROOT / directory, destination / directory)

    project = ReadToml(ROOT / "docs/i18n/project.toml")

    for row in project["publicationPages"]:
        for path in (row["sourcePath"], *row["translations"].values()):
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)

    return destination


def test_RepositoryLocaleInventoryIsValid() -> None:
    """Require every canonical unit to report its actual state for each target locale."""

    report = LOCALE.ValidateLocales(ROOT)

    assert not report.diagnostics, f"Canonical locale contracts failed: {report.diagnostics}"
    assert report.states, "Locale validator must inventory canonical documentation units"
    assert all(set(states) == {"ru"} for states in report.states.values()), (
        "Each current 1337 unit must report its Russian translation state"
    )


def test_RepositoryPublicationOwnershipMatchesStagedSources() -> None:
    """Keep guide, landing, version and README review mappings complete and exact."""

    from tools import prepare_product_site as SITE

    project = ReadToml(ROOT / "docs/i18n/project.toml")
    locales = project["locales"][1:]
    routes = {
        languageMap["sourcePath"]: languageMap["translations"]
        for languageMap in project["publicationPages"]
    }
    authoredGuide = {
        path: path.removeprefix("guide/en/")
        for path in SITE.PRODUCT_SOURCES if path.startswith("guide/en/")
    }
    generatedGuide = {
        f"docs/{filename}": f"{slug}/index.md"
        for filename, slug in SITE.HANDBOOK_CHAPTERS.items()
    }
    expected = {
        source: {locale: f"guide/{locale}/{suffix}" for locale in locales}
        for source, suffix in (authoredGuide | generatedGuide).items()
    }
    expected["index.md"] = {locale: f"{locale}/index.md" for locale in locales}
    expected["versions/en/index.md"] = {locale: f"versions/{locale}/index.md" for locale in locales}
    expected["README.md"] = {locale: f"docs/README.{locale}.md" for locale in locales}

    assert routes == expected, (
        "The locale ledger must bind the exact current guide, landing, version and README routes"
    )

    for source, translations in routes.items():
        if source != "README.md":
            assert set(translations.values()) <= set(SITE.PRODUCT_SOURCES), (
                f"Translations for {source} must match source paths used in product staging"
            )


@pytest.mark.parametrize("stale", (False, True))
def test_ReleaseCliRequiresCurrentApprovalsForEveryLocaleUnit(tmp_path: Path, stale: bool) -> None:
    """Keep normal fallback valid and require actionable missing or stale release evidence."""

    root = FixtureProject(tmp_path, target_locales=("ru",))
    ApprovePage(root)
    output = root / "_build/locales.json"
    arguments = ["--project-root", str(root), "--output", str(output)]
    assert LOCALE.Main(["validate", *arguments]) == 0, (
        "Preview validation must accept a valid fixture with unpublished translation coverage"
    )

    if stale:
        (root / "docs/content/en/index.md").write_text("# Changed canonical page\n")

    assert LOCALE.Main(["validate-release", *arguments]) == 1, (
        "Release validation must reject locales without complete current approvals"
    )
    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["status"] == "fail", (
        "The release report must record failure when approvals are incomplete"
    )
    assert any(
        "unit=symbol:package.ConvertAlias locale=ru state=missing" in diagnostic
        for diagnostic in result["diagnostics"]
    ), (
        "Release evidence must identify the missing Russian translation of the exported symbol"
    )

    if stale:
        assert any(
            "unit=page:index locale=ru state=stale" in diagnostic
            for diagnostic in result["diagnostics"]
        ), (
            "Release evidence must identify the stale Russian page after its source changes"
        )

    else:
        assert result["states"]["page:index"]["ru"] == "approved", (
            "The report must preserve the existing valid Russian approval"
        )
        assert not any(
            "unit=page:index locale=ru" in diagnostic
            for diagnostic in result["diagnostics"]
        ), (
            "A valid Russian approval must stay out of the release diagnostics"
        )


def test_SourceDriftFailsClosed(tmp_path: Path) -> None:
    """Reject an English edit until its recorded hash is reviewed and refreshed."""

    root = CopySources(tmp_path)
    source = root / "docs/site/content/en/index.md"
    source.write_text(source.read_text() + "\nCanonical contract changed.\n")
    report = LOCALE.ValidateLocales(root)

    assert any("canonical source drift" in item for item in report.diagnostics), (
        "Changed English documentation must invalidate the canonical source hash"
    )


def test_ApprovalRequiresAccountableReview(tmp_path: Path) -> None:
    """Reject approved translations that omit required review roles."""

    root = CopySources(tmp_path)
    translated = root / "docs/site/content/ru/index.md"
    translated.parent.mkdir(parents=True, exist_ok=True)
    translated.write_text("Translated contract.\n", encoding="utf-8")
    manifest = root / "docs/i18n/units.toml"
    records = ReadToml(manifest)
    page = next(unit for unit in records["units"] if unit["id"] == "page:index")
    page["translations"]["ru"] = {
        "state": "approved", "path": translated.relative_to(root).as_posix(), "reviews": [],
    }
    WriteToml(manifest, records)
    report = LOCALE.ValidateLocales(root)

    assert any("approved state lacks review roles" in item for item in report.diagnostics), (
        "Approved technical translations must require editorial and technical reviews"
    )


def test_HashIncludesIdentitySignatureAndBody() -> None:
    """Preserve versioned upstream hash semantics across independent contract changes."""

    unit = LOCALE.CanonicalUnit("symbol:fuzzy1337.Main", "symbol", "src/a.py", "def Main()", "A")
    baseline = LOCALE.CanonicalHash(unit)

    for changed in (
        LOCALE.CanonicalUnit("symbol:fuzzy1337.Other", "symbol", "src/a.py", "def Main()", "A"),
        LOCALE.CanonicalUnit(unit.identifier, "symbol", "src/a.py", "def Main(x)", "A"),
        LOCALE.CanonicalUnit(unit.identifier, "symbol", "src/a.py", unit.signature, "B"),
    ):
        assert LOCALE.CanonicalHash(changed) != baseline, "Contract changes must alter sourceHash"


FIXTURE_API = '''"""Controlled authored contracts; runtime must never execute."""
raise RuntimeError("static discovery must never import this module")


def Convert(value: int = 1) -> str:
    """Convert a controlled integer to text."""

    return str(value)


async def Fetch() -> str:
    """Return controlled data asynchronously."""

    return "fixture"


class Item(object, metaclass=type):
    """Hold an authored contract and one public property."""

    value: int = 1
    title = "item"
    _internal: int = 2

    def Apply(self) -> int:
        """Return the controlled stored value."""

        return self.value

    @property
    def Value(self) -> int:
        """Expose the controlled stored value."""

        return self.value

    @Value.setter
    def Value(self, value: int) -> None:
        """Set the controlled stored value."""

        self.value = value

    def _Internal(self) -> None:
        """Keep private implementation outside the declared authored surface."""

        return None
'''


def WriteToml(path: Path, value: dict[str, Any]) -> None:
    """Serialize independently authored fixture metadata for actual validator reads."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(tomlkit.dumps(value), encoding="utf-8")


def ReadToml(path: Path) -> dict[str, Any]:
    """Read fixture records before a scoped public-contract mutation."""

    return tomllib.loads(path.read_text(encoding="utf-8"))


def FixtureProject(root: Path, *, target_locales: tuple[str, ...] = ("ru", "de")) -> Path:
    """Create a tiny portable documentation project independent of product prose."""

    for directory in ("docs/content/en/guide", "docs/i18n", "package"):
        (root / directory).mkdir(parents=True, exist_ok=True)

    (root / "docs/content/en/index.md").write_text("# Controlled canonical page\n")
    (root / "docs/content/en/guide/topic_name.md").write_text("# Controlled topic\n")
    (root / "docs/reference.md").write_text("# Controlled concept reference\n")
    (root / "package/api.py").write_text(FIXTURE_API)
    (root / "package/__init__.py").write_text(
        '"""Controlled static export surface."""\n'
        'from package.api import Convert as ConvertAlias, Item as ItemAlias\n'
        '__all__ = ["ConvertAlias", "ItemAlias"]\n'
    )
    project = {
        "schemaVersion": 1, "projectId": "fixture", "projectName": "Fixture documentation",
        "sourceLocale": "en", "locales": ["en", *target_locales],
        "packageNames": ["package"], "contentRoot": "docs/content",
        "unitManifest": "docs/i18n/units.toml", "buildRoot": "_build/docs",
        "apiCoverageManifest": "docs/coverage.toml", "publicationPath": "/fixture",
        "branding": {"organization": "Fixture team", "assetRoot": "docs/content/en/assets"},
        "glossaries": {locale: f"docs/i18n/{locale}.toml" for locale in target_locales},
    }
    WriteToml(root / "docs/i18n/project.toml", project)
    WriteToml(root / "docs/coverage.toml", {
        "surfaces": [
            {"module": "package.api", "source": "package/api.py", "mode": "authored"},
            {"module": "package", "source": "package/__init__.py", "mode": "exports"},
        ],
        "exclusions": [{"symbol": "package.api.Fetch", "reason": "Explicit fixture exclusion"}],
    })

    for locale in target_locales:
        WriteToml(root / f"docs/i18n/{locale}.toml", {
            "schemaVersion": 1, "locale": locale,
            "terms": [{"id": "concept:unit", "english": "unit", "preferred": "approved term",
                       "avoid": ["discouraged term"], "references": ["docs/reference.md"]}],
        })

    units = LOCALE.DiscoverCanonicalUnits(root, project)
    WriteToml(root / "docs/i18n/units.toml", {
        "schemaVersion": 1,
        "units": [{"id": unit.identifier, "kind": unit.kind, "sourcePath": unit.source_path,
                   "sourceHash": LOCALE.CanonicalHash(unit), "reviewClass": "technical",
                   "translations": {locale: {"state": "missing"} for locale in target_locales}}
                  for unit in units],
    })

    return root


def ApprovePage(root: Path, *, review_class: str = "technical") -> dict[str, Any]:
    """Record accountable fixture reviews tied to the current canonical source hash."""

    path = root / "docs/i18n/units.toml"
    manifest = ReadToml(path)
    record = next(unit for unit in manifest["units"] if unit["id"] == "page:index")
    record["reviewClass"] = review_class
    translated = root / "docs/content/ru/index.md"
    translated.parent.mkdir(parents=True, exist_ok=True)
    translated.write_text("# Controlled translation\n")
    record["translations"]["ru"] = {
        "state": "approved", "path": "docs/content/ru/index.md",
        "reviews": [{"role": role, "reviewer": "fixture-reviewer",
                     "reviewedAt": "2026-01-02T03:04:05Z",
                     "reviewedSourceHash": record["sourceHash"]}
                    for role in sorted(LOCALE.REVIEW_ROLES[review_class])],
    }
    WriteToml(path, manifest)

    return manifest


def AddPublicationPage(root: Path) -> dict[str, Any]:
    """Add an explicitly owned guide route and alternate source Markdown."""

    identifier = "page:publication.guide.fixture"
    source = "guide/en/index.md"
    targets = {"ru": "guide/ru/index.md", "de": "guide/de/index.md"}

    for path, content in (
        (source, "# Canonical guide\n"),
        (targets["ru"], (
            "# \u0420\u0443\u0441\u0441\u043a\u043e\u0435 "
            "\u0440\u0443\u043a\u043e\u0432\u043e\u0434\u0441\u0442\u0432\u043e\n"
        )),
        (targets["de"], "# Deutsche Anleitung\n"),
    ):
        page = root / path
        page.parent.mkdir(parents=True, exist_ok=True)
        page.write_text(content, encoding="utf-8")

    projectPath = root / "docs/i18n/project.toml"
    project = ReadToml(projectPath)
    project["publicationPages"] = [
        {"id": identifier, "sourcePath": source, "translations": targets},
    ]
    WriteToml(projectPath, project)
    canonical = next(
        unit for unit in LOCALE.DiscoverCanonicalUnits(root, project)
        if unit.identifier == identifier
    )
    ledgerPath = root / "docs/i18n/units.toml"
    ledger = ReadToml(ledgerPath)
    publication = {
        "id": identifier, "kind": "page", "sourcePath": source, "reviewClass": "technical",
        "sourceHash": LOCALE.CanonicalHash(canonical),
        "translations": {
            locale: {"state": "review", "path": file} for locale, file in targets.items()
        },
    }
    ledger["units"].append(publication)
    WriteToml(ledgerPath, ledger)

    return ledger


def ApprovePublicationPage(root: Path, ledger: dict[str, Any]) -> dict[str, Any]:
    """Attach synthetic role-specific review records to the exact fixture files."""

    publication = ledger["units"][-1]

    for translation in publication["translations"].values():
        targetHash = hashlib.sha256((root / translation["path"]).read_bytes()).hexdigest()
        translation.update(state="approved", reviews=[
            {
                "role": role, "reviewer": f"fixture-{role}",
                "reviewedAt": "2026-01-02T03:04:05Z",
                "reviewedSourceHash": publication["sourceHash"],
                "reviewedTranslationHash": f"sha256:{targetHash}",
            }
            for role in ("editorial", "technical")
        ])

    WriteToml(root / "docs/i18n/units.toml", ledger)

    return publication


def test_PublicationPagesRequireReviewEvenWhenTranslated(tmp_path: Path) -> None:
    """Allow localized preview, require release approval, and keep MkDocs paths isolated."""

    root = FixtureProject(tmp_path)
    ledger = AddPublicationPage(root)
    identifier = ledger["units"][-1]["id"]
    arguments = ["--project-root", str(root), "--output", str(root / "_build/locales.json")]

    assert LOCALE.Main(["validate", *arguments]) == 0, (
        "Preview validation must accept the translated publication while it awaits review"
    )
    assert LOCALE.Main(["validate-release", *arguments]) == 1, (
        "Translated publication files still require accountable approvals for release"
    )
    receipt = json.loads((root / "_build/locales.json").read_bytes())

    for locale in ("ru", "de"):
        assert any(
            f"unit={identifier} locale={locale} state=review" in item
            for item in receipt["diagnostics"]
        ), (
            f"Release evidence must identify the publication candidate in {locale} awaiting review"
        )

    ApprovePublicationPage(root, ledger)
    report = LOCALE.ValidateLocales(root)
    assert not report.diagnostics, (
        f"Valid publication reviews produced unexpected diagnostics: {report.diagnostics}"
    )
    assert report.states[identifier] == {"ru": "approved", "de": "approved"}, (
        "Both publications must become eligible once their exact bytes have been reviewed"
    )
    assert not HasDiagnostic(LOCALE.RequireCompleteTranslations(report), identifier), (
        "A fully approved publication must satisfy the strict release requirement"
    )
    overlays = API.ReadApprovedTranslations(root, API.ReadManifest(root))
    assert not overlays.canonicalSources and overlays.pages == {"ru": {}, "de": {}}, (
        "Approved publication pages must remain outside the MkDocs overlay"
    )


@pytest.mark.parametrize(("mutation", "diagnostic"), (
    ("source", "canonical source drift"),
    ("target", "reviewed translation hash does not match"),
    ("missing-target-digest", "reviewedTranslationHash is required"),
    ("missing-role", "approved state lacks review roles technical"),
    ("only-editorial", "publication pages require both review roles"),
    ("wrong-path", "must use publication path guide/ru/index.md"),
    ("english-copy", "must contain localized Markdown"),
))
def test_PublicationApprovalRequiresOwnedBytesAndBothRoles(
    tmp_path: Path, mutation: str, diagnostic: str,
) -> None:
    """Reject claimed release approvals that detach from the staged page or its source."""

    root = FixtureProject(tmp_path)
    ledger = AddPublicationPage(root)
    publication = ApprovePublicationPage(root, ledger)
    translation = publication["translations"]["ru"]

    if mutation == "source":
        (root / publication["sourcePath"]).write_text("# Changed source\n")

    elif mutation == "target":
        with (root / translation["path"]).open("a", encoding="utf-8") as page:
            page.write("\n")

    elif mutation == "missing-target-digest":
        del translation["reviews"][0]["reviewedTranslationHash"]

    elif mutation == "missing-role":
        translation["reviews"].pop()

    elif mutation == "only-editorial":
        publication["reviewClass"] = "editorial"
        translation["reviews"].pop()

    elif mutation == "wrong-path":
        approved = root / translation["path"]
        approved.with_name("other.md").write_bytes(approved.read_bytes())
        translation["path"] = "guide/ru/other.md"

    else:
        (root / translation["path"]).write_bytes((root / publication["sourcePath"]).read_bytes())

    WriteToml(root / "docs/i18n/units.toml", ledger)
    assert HasDiagnostic(LOCALE.ValidateLocales(root), diagnostic), (
        f"Expected publication rejection for {mutation}: {diagnostic}"
    )


def HasDiagnostic(report: Any, text: str) -> bool:
    """Match a public actionable diagnosis without binding tests to private branches."""

    return any(text in diagnostic for diagnostic in report.diagnostics)


def test_PortableDiscoveryPreservesAliasesExclusionsAndStableIDs(tmp_path: Path) -> None:
    """Prove AST inventory handles aliases/properties and never imports security runtime."""

    root = FixtureProject(tmp_path)
    report = LOCALE.ValidateLocales(root)
    assert not report.diagnostics, f"Portable fixture should validate: {report.diagnostics}"
    assert "symbol:package.ConvertAlias" in report.states, "Static alias contract was omitted."
    assert "symbol:package.api.Item.Value" in report.states, "Property getter was omitted."
    assert "symbol:package.api.Fetch" not in report.states, "Explicit exclusion was ignored."
    assert "symbol:package.api.Item._Internal" not in report.states, "Private API leaked."
    assert "page:guide.topic-name" in report.states, "Stable underscore page normalization changed."
    project = ReadToml(root / "docs/i18n/project.toml")
    units = LOCALE.DiscoverCanonicalUnits(root, project)
    valueUnits = [unit for unit in units if unit.identifier == "symbol:package.api.Item.Value"]
    assert len(valueUnits) == 1, "Property setter duplicated the getter's canonical unit."
    item = next(unit for unit in units if unit.identifier == "symbol:package.api.Item")
    assert "value: int = 1" in item.signature and "title = 'item'" in item.signature, (
        "Public field contracts must participate in canonical class signatures."
    )
    assert "_internal" not in item.signature, "Private fields entered canonical signatures."


@pytest.mark.parametrize(("field", "value", "diagnosis"), [
    ("schemaVersion", 2, "schemaVersion must be 1"),
    ("projectId", "", "projectId must be a non-empty string"),
    ("sourceLocale", "ru", "sourceLocale must be 'en'"),
    ("locales", ["en"], "locales must be a unique list"),
    ("locales", ["en", "ru", "ru"], "locales must be a unique list"),
    ("locales", ["en", "invalid-locale-too-long"], "locales must be a unique list"),
    ("packageNames", [], "packageNames must be a non-empty string list"),
    ("publicationPath", "relative", "publicationPath must be an absolute URL path"),
    ("publicationPath", "/fixture/", "publicationPath must be an absolute URL path"),
    ("publicationPath", "/fixture/../other", "publicationPath must be an absolute URL path"),
    ("branding", "invalid", "branding must be a table"),
    ("branding", {"organization": "", "assetRoot": "a"}, "branding.organization"),
    ("glossaries", {"ru": "one"}, "glossaries must match target locales"),
])
def test_MalformedPortableProjectContractsFailClosed(
    tmp_path: Path, field: str, value: Any, diagnosis: str
) -> None:
    """Reject manifest identities and locale/publication contracts before discovery."""

    root = FixtureProject(tmp_path)
    path = root / "docs/i18n/project.toml"
    manifest = ReadToml(path)
    manifest[field] = value
    WriteToml(path, manifest)
    report = LOCALE.ValidateLocales(root)
    assert HasDiagnostic(report, diagnosis), (
        f"Invalid {field} contract escaped: {report.diagnostics}"
    )
    assert report.states == {}, (
        "Invalid project contract must not produce misleading locale states."
    )


@pytest.mark.parametrize(("mutation", "diagnosis"), [
    ("schema", "schemaVersion must be 1"),
    ("duplicate", "duplicate unit ID"),
    ("remove", "missing canonical unit"),
    ("unknown", "unknown or retired-unmarked unit"),
    ("kind", "kind must be symbol"),
    ("source", "preserve the stable ID and update its canonical source path"),
    ("hash", "invalid sourceHash"),
    ("class", "invalid reviewClass"),
    ("locale", "unsupported locale"),
    ("missing", "missing ru translation state"),
    ("state", "invalid ru state"),
    ("missing-path", "missing state cannot carry a path or reviews"),
    ("retired", "active canonical unit cannot have retired ru state"),
    ("draft-file", "add the locale file or use state=missing"),
])
def test_UnitManifestIdentityAndStateFailuresAreActionable(
    tmp_path: Path, mutation: str, diagnosis: str
) -> None:
    """Require one exact canonical inventory and honest locale lifecycle states."""

    root = FixtureProject(tmp_path)
    path = root / "docs/i18n/units.toml"
    manifest = ReadToml(path)
    symbol = next(unit for unit in manifest["units"] if unit["kind"] == "symbol")
    translation = symbol["translations"]["ru"]

    if mutation == "schema":
        manifest["schemaVersion"] = 2

    elif mutation == "duplicate":
        manifest["units"].append(dict(symbol))

    elif mutation == "remove":
        manifest["units"].remove(symbol)

    elif mutation == "unknown":
        manifest["units"].append({**symbol, "id": "symbol:package.Removed"})

    elif mutation == "kind":
        symbol["kind"] = "unexpected"

    elif mutation == "source":
        symbol["sourcePath"] = "package/old.py"

    elif mutation == "hash":
        symbol["sourceHash"] = "sha256:invalid"

    elif mutation == "class":
        symbol["reviewClass"] = "unknown"

    elif mutation == "locale":
        symbol["translations"]["fr"] = {"state": "missing"}

    elif mutation == "missing":
        del symbol["translations"]["ru"]

    elif mutation == "state":
        translation["state"] = "pretend-approved"

    elif mutation == "missing-path":
        translation["path"] = "docs/not-written.md"

    elif mutation == "retired":
        translation["state"] = "retired"

    else:
        translation.update({"state": "draft", "path": "docs/not-written.md"})

    WriteToml(path, manifest)
    report = LOCALE.ValidateLocales(root)
    assert HasDiagnostic(report, diagnosis), f"Mutation {mutation} escaped: {report.diagnostics}"


@pytest.mark.parametrize("review_class", ["editorial", "technical", "mathematical"])
def test_ApprovedReviewsMatchTheDeclaredContract(tmp_path: Path, review_class: str) -> None:
    """Accept complete editorial/domain reviews bound to the exact English source."""

    root = FixtureProject(tmp_path)
    ApprovePage(root, review_class=review_class)
    report = LOCALE.ValidateLocales(root)
    assert not report.diagnostics, f"Complete accountable review failed: {report.diagnostics}"
    assert report.states["page:index"]["ru"] == "approved", "Valid approval was not preserved."
    assert report.states["page:index"]["de"] == "missing", "Approval leaked across locales."


def test_ReviewedTargetByteEditsInvalidateStandaloneApproval(tmp_path: Path) -> None:
    """Report a previously approved translation as stale after its reviewed bytes change."""

    root = FixtureProject(tmp_path)
    manifest = ApprovePage(root)
    page = next(unit for unit in manifest["units"] if unit["id"] == "page:index")
    translation = page["translations"]["ru"]
    target = root / translation["path"]
    original = target.read_bytes()

    for review in translation["reviews"]:
        review["reviewedTranslationHash"] = f"sha256:{hashlib.sha256(original).hexdigest()}"

    WriteToml(root / "docs/i18n/units.toml", manifest)
    output = root / "locale-report.json"
    command = ["validate", "--project-root", str(root), "--output", str(output)]
    assert LOCALE.Main(command) == 0, "The exact reviewed target bytes must validate"
    target.write_bytes(original + b"\nEdited after the fixture review.\n")

    assert LOCALE.Main(command) == 1, "The standalone report must fail after a target-byte edit"
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["states"]["page:index"]["ru"] == "stale", (
        "A changed target needs a new review before standalone validation can report approval"
    )
    assert any("translation hash does not match" in item for item in report["diagnostics"]), (
        "A target-byte mismatch must report the review failure"
    )


def test_PageHashPolicyRequiresADigestFromEveryReviewer(tmp_path: Path) -> None:
    """Require each authored page review to bind the target when the project opts in."""

    root = FixtureProject(tmp_path)
    projectPath = root / "docs/i18n/project.toml"
    project = ReadToml(projectPath)
    project["requireReviewedPageTranslationHashes"] = True
    WriteToml(projectPath, project)
    manifest = ApprovePage(root)
    page = next(unit for unit in manifest["units"] if unit["id"] == "page:index")
    translation = page["translations"]["ru"]
    target = root / translation["path"]
    translation["reviews"][0]["reviewedTranslationHash"] = (
        f"sha256:{hashlib.sha256(target.read_bytes()).hexdigest()}"
    )
    WriteToml(root / "docs/i18n/units.toml", manifest)
    report = LOCALE.ValidateLocales(root)
    assert HasDiagnostic(report, "reviewedTranslationHash is required"), (
        "Each reviewer must supply the target digest under the authored page policy"
    )
    assert report.states["page:index"]["ru"] == "stale", (
        "Missing target review evidence must revoke the computed approval"
    )


@pytest.mark.parametrize(("mutation", "diagnosis"), [
    ("empty-reviewer", "reviewer must be non-empty"),
    ("bad-timestamp", "reviewedAt must be a UTC timestamp"),
    ("invalid-date", "reviewedAt must be a UTC timestamp"),
    ("duplicate-role", "duplicate review role"),
    ("missing-role", "approved state lacks review roles"),
    ("review-table", "reviews must be a list"),
    ("old-hash", "obtain new accountable human reviews"),
    ("changed-source", "canonical source drift"),
])
def test_ApprovalCannotConcealStaleOrUnaccountableEvidence(
    tmp_path: Path, mutation: str, diagnosis: str
) -> None:
    """Reject stale approvals, unauthenticated reviewers, and incomplete review roles."""

    root = FixtureProject(tmp_path)
    manifest = ApprovePage(root)
    page = next(unit for unit in manifest["units"] if unit["id"] == "page:index")
    translation = page["translations"]["ru"]
    reviews = translation["reviews"]

    if mutation == "empty-reviewer":
        reviews[0]["reviewer"] = " "

    elif mutation == "bad-timestamp":
        reviews[0]["reviewedAt"] = 123

    elif mutation == "invalid-date":
        reviews[0]["reviewedAt"] = "invalidZ"

    elif mutation == "duplicate-role":
        reviews.append(dict(reviews[0]))

    elif mutation == "missing-role":
        reviews.pop()

    elif mutation == "review-table":
        translation["reviews"] = {"role": "editorial"}

    elif mutation == "old-hash":
        reviews[0]["reviewedSourceHash"] = "sha256:" + "0" * 64

    else:
        (root / "docs/content/en/index.md").write_text("# Revised canonical contract\n")

    WriteToml(root / "docs/i18n/units.toml", manifest)
    report = LOCALE.ValidateLocales(root)
    assert HasDiagnostic(report, diagnosis), (
        f"Bad approval {mutation} escaped: {report.diagnostics}"
    )

    if mutation in {"old-hash", "changed-source"}:
        assert report.states["page:index"]["ru"] == "stale", "Old review hash retained approval."
        assert report.states["page:index"]["de"] == "missing", (
            "Stale review leaked into missing."
        )


@pytest.mark.parametrize(("mutation", "diagnosis"), [
    ("schema", "schemaVersion must be 1"),
    ("locale", "locale must be ru"),
    ("id", "invalid concept ID"),
    ("english", "english must be non-empty"),
    ("preferred", "preferred must be non-empty"),
    ("avoid-type", "avoid must be a string list"),
    ("avoid-preferred", "preferred term cannot be prohibited"),
    ("no-reference", "at least one reference is required"),
    ("bad-reference", "missing reference"),
    ("english-drift", "canonical English term differs across locales"),
    ("duplicate", "duplicate concept IDs"),
    ("concept-drift", "target locale concept IDs must match"),
    ("unreadable", "cannot load glossary"),
])
def test_GlossaryContractsPreventCrossLocaleTerminologyDrift(
    tmp_path: Path, mutation: str, diagnosis: str
) -> None:
    """Require stable shared concepts and traceable preferred terminology per locale."""

    root = FixtureProject(tmp_path)
    path = root / "docs/i18n/ru.toml"
    glossary = ReadToml(path)
    term = glossary["terms"][0]

    if mutation == "schema":
        glossary["schemaVersion"] = 2

    elif mutation == "locale":
        glossary["locale"] = "fr"

    elif mutation == "id":
        term["id"] = "unstable unit"

    elif mutation == "english":
        term["english"] = " "

    elif mutation == "preferred":
        term["preferred"] = " "

    elif mutation == "avoid-type":
        term["avoid"] = "discouraged"

    elif mutation == "avoid-preferred":
        term["avoid"] = [term["preferred"]]

    elif mutation == "no-reference":
        term["references"] = []

    elif mutation == "bad-reference":
        term["references"] = ["docs/absent.md"]

    elif mutation == "english-drift":
        term["english"] = "inconsistent unit"

    elif mutation == "duplicate":
        glossary["terms"].append(dict(term))

    elif mutation == "concept-drift":
        glossary["terms"] = []

    else:
        path.unlink()
        report = LOCALE.ValidateLocales(root)
        assert HasDiagnostic(report, diagnosis), "Unavailable glossary silently passed."

        return

    WriteToml(path, glossary)
    report = LOCALE.ValidateLocales(root)
    assert HasDiagnostic(report, diagnosis), f"Glossary {mutation} escaped: {report.diagnostics}"


@pytest.mark.parametrize(("mutation", "diagnosis"), [
    ("foreign-module", "outside declared packageNames"),
    ("invalid-mode", "invalid surface mode"),
    ("duplicate-surface", "duplicate discovered unit IDs"),
    ("missing-export", "missing literal __all__"),
    ("duplicate-export", "__all__ contains duplicate names"),
    ("invalid-export", "__all__ must be a literal string sequence"),
    ("unbound-export", "has no static import target"),
    ("missing-module", "cannot resolve project module"),
    ("missing-definition", "cannot find public definition"),
])
def test_StaticSurfaceContractsRejectUnresolvableInventories(
    tmp_path: Path, mutation: str, diagnosis: str
) -> None:
    """Reject ambiguous API discovery rather than importing code to guess its surface."""

    root = FixtureProject(tmp_path)
    path = root / "docs/coverage.toml"
    coverage = ReadToml(path)
    exportPath = root / "package/__init__.py"
    exports = exportPath.read_text()

    if mutation == "foreign-module":
        coverage["surfaces"][0]["module"] = "foreign.api"

    elif mutation == "invalid-mode":
        coverage["surfaces"][0]["mode"] = "dynamic"

    elif mutation == "duplicate-surface":
        coverage["surfaces"].append(dict(coverage["surfaces"][0]))

    elif mutation == "missing-export":
        exportPath.write_text(exports.replace('__all__ = ["ConvertAlias", "ItemAlias"]', ""))

    elif mutation == "duplicate-export":
        exportPath.write_text(exports.replace('"ItemAlias"]', '"ConvertAlias"]'))

    elif mutation == "invalid-export":
        exportPath.write_text(exports.replace('["ConvertAlias", "ItemAlias"]', "[1]"))

    elif mutation == "unbound-export":
        exportPath.write_text(exports.replace('"ItemAlias"]', '"Unbound"]'))

    elif mutation == "missing-module":
        exportPath.write_text(exports.replace("from package.api", "from package.missing"))

    else:
        exportPath.write_text(exports.replace("import Convert as", "import Missing as"))

    WriteToml(path, coverage)
    report = LOCALE.ValidateLocales(root)
    assert HasDiagnostic(report, diagnosis), f"Surface {mutation} escaped: {report.diagnostics}"


def test_StablePageIDsSurviveMovesButNotDuplicateOwnership(tmp_path: Path) -> None:
    """Preserve declared page identities across source moves and reject path collisions."""

    root = FixtureProject(tmp_path)
    path = root / "docs/i18n/units.toml"
    manifest = ReadToml(path)
    record = next(unit for unit in manifest["units"] if unit["id"] == "page:index")
    oldPage = root / record["sourcePath"]
    newPage = root / "docs/content/en/renamed.md"
    oldPage.rename(newPage)
    record["sourcePath"] = "docs/content/en/renamed.md"
    WriteToml(path, manifest)
    report = LOCALE.ValidateLocales(root)
    assert not report.diagnostics, f"Stable page move unexpectedly changed identity: {report}"
    duplicate = dict(record)
    duplicate["id"] = "page:duplicate-owner"
    manifest["units"].append(duplicate)
    WriteToml(path, manifest)
    assert HasDiagnostic(LOCALE.ValidateLocales(root), "already owned by"), (
        "One canonical page was accepted under conflicting stable identities."
    )


def test_BOMInvalidStableIDsAndCLIReportsFailHonestly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exercise inventory/validation evidence and explicit file/identity failures."""

    root = FixtureProject(tmp_path)
    argv = ["--project-root", str(root)]
    output = root / "reports/locales.json"
    assert LOCALE.Main(["validate", *argv, "--output", str(output)]) == 0, (
        "Valid portable project failed CLI validation."
    )
    evidence = json.loads(output.read_text())
    assert evidence["status"] == "pass" and evidence["schemaVersion"] == 1, (
        "Machine evidence did not describe the actual validation result."
    )
    assert LOCALE.Main(["inventory", *argv]) == 0, "Canonical inventory CLI failed."
    lines = capsys.readouterr().out.splitlines()
    assert any('"sourceHash"' in line for line in lines), (
        "Canonical hashes were absent from inventory."
    )
    unitsPath = root / "docs/i18n/units.toml"
    manifest = ReadToml(unitsPath)
    next(unit for unit in manifest["units"] if unit["id"] == "page:index")["id"] = "page:Invalid"
    WriteToml(unitsPath, manifest)
    assert HasDiagnostic(LOCALE.ValidateLocales(root), "invalid stable ID"), (
        "Manifest-controlled invalid page identity escaped stable ID validation."
    )
    assert LOCALE.Main(["validate", *argv, "--output", str(output)]) == 1, (
        "CLI silently accepted invalid stable identity."
    )
    assert json.loads(output.read_text())["status"] == "fail", "Failed evidence reported pass."
    projectPath = root / "docs/i18n/project.toml"
    projectPath.write_bytes(b"\xef\xbb\xbf" + projectPath.read_bytes())
    assert LOCALE.Main(["inventory", *argv]) == 1, "BOM manifest silently passed CLI inventory."
    assert "byte-order marks are not allowed" in capsys.readouterr().err, "BOM diagnosis was lost."


def test_CustomManifestAndMissingUnitInventoryAreSupported(tmp_path: Path) -> None:
    """Resolve locale-specific project configuration explicitly without modifying hashes."""

    root = FixtureProject(tmp_path)
    projectPath = root / "docs/i18n/project.toml"
    custom = root / "custom-project.toml"
    projectPath.rename(custom)
    report = LOCALE.ValidateLocales(root, custom)
    assert not report.diagnostics, f"Explicit portable manifest was ignored: {report.diagnostics}"
    (root / "docs/i18n/units.toml").unlink()
    assert LOCALE.Main([
        "inventory", "--project-root", str(root), "--project-manifest", str(custom)
    ]) == 0, "Fresh project inventory must work before its unit manifest exists."


@pytest.mark.parametrize("state", ["draft", "review", "stale"])
def test_UnapprovedExistingTranslationsNeverGainApproval(tmp_path: Path, state: str) -> None:
    """Keep generated/review-stage text explicitly unapproved without fabricated reviews."""

    root = FixtureProject(tmp_path)
    manifest = ApprovePage(root)
    page = next(unit for unit in manifest["units"] if unit["id"] == "page:index")
    page["translations"]["ru"].update({"state": state, "reviews": []})
    WriteToml(root / "docs/i18n/units.toml", manifest)
    report = LOCALE.ValidateLocales(root)
    assert not report.diagnostics, f"Honest pending state failed: {report.diagnostics}"
    assert report.states["page:index"]["ru"] == state, (
        "Pending translation was promoted to approved."
    )


def test_CanonicalNewlinesNormalizeAndSourcePathsDoNotChangeHash(tmp_path: Path) -> None:
    """Preserve portable hashes across platform newlines and stable-ID file moves."""

    root = FixtureProject(tmp_path)
    project = ReadToml(root / "docs/i18n/project.toml")
    before = LOCALE.DiscoverCanonicalUnits(root, project)
    page = next(unit for unit in before if unit.identifier == "page:index")
    source = root / page.source_path
    normalized = source.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    source.write_bytes(normalized.replace(b"\n", b"\r\n"))
    after = LOCALE.DiscoverCanonicalUnits(root, project)
    updated = next(unit for unit in after if unit.identifier == page.identifier)
    assert LOCALE.CanonicalHash(updated) == LOCALE.CanonicalHash(page), (
        "Platform newline changes must not invalidate canonical documentation hashes."
    )
    relocated = LOCALE.CanonicalUnit(page.identifier, page.kind, "docs/moved.md", "", page.body)
    assert LOCALE.CanonicalHash(relocated) == LOCALE.CanonicalHash(page), (
        "Source relocation must preserve reviewed content identity under the v1 hash scheme."
    )


@pytest.mark.parametrize("location", [
    "contentRoot", "unitManifest", "apiCoverageManifest", "glossary", "surface",
    "sourcePath", "translation", "reference",
])
def test_ManifestPathsCannotReadOrApproveOutsideTheProject(tmp_path: Path, location: str) -> None:
    """Reject escaped metadata paths before reading or approving their external targets."""

    root = FixtureProject(tmp_path / "project")
    external = tmp_path / "outside"
    external.mkdir()
    (external / "en").mkdir()
    (external / "en/index.md").write_text("# Controlled external content\n")
    (external / "api.py").write_text(FIXTURE_API)
    (external / "reference.md").write_text("# Controlled external reference\n")
    WriteToml(external / "units.toml", ReadToml(root / "docs/i18n/units.toml"))
    WriteToml(external / "coverage.toml", ReadToml(root / "docs/coverage.toml"))
    WriteToml(external / "glossary.toml", ReadToml(root / "docs/i18n/ru.toml"))
    manifestPath = root / "docs/i18n/project.toml"
    manifest = ReadToml(manifestPath)

    if location in {"contentRoot", "unitManifest", "apiCoverageManifest"}:
        targets = {
            "contentRoot": "../outside", "unitManifest": "../outside/units.toml",
            "apiCoverageManifest": "../outside/coverage.toml",
        }
        manifest[location] = targets[location]
        WriteToml(manifestPath, manifest)

    elif location == "glossary":
        manifest["glossaries"]["ru"] = "../outside/glossary.toml"
        WriteToml(manifestPath, manifest)

    elif location == "surface":
        coveragePath = root / "docs/coverage.toml"
        coverage = ReadToml(coveragePath)
        coverage["surfaces"][0]["source"] = "../outside/api.py"
        WriteToml(coveragePath, coverage)

    elif location in {"sourcePath", "translation"}:
        units = ApprovePage(root)
        page = next(unit for unit in units["units"] if unit["id"] == "page:index")

        if location == "sourcePath":
            page["sourcePath"] = "../outside/en/index.md"

        else:
            page["translations"]["ru"]["path"] = "../outside/en/index.md"

        WriteToml(root / "docs/i18n/units.toml", units)

    else:
        glossaryPath = root / "docs/i18n/ru.toml"
        glossary = ReadToml(glossaryPath)
        glossary["terms"][0]["references"] = ["../outside/reference.md"]
        WriteToml(glossaryPath, glossary)

    originalReader = LOCALE._ReadCanonicalText
    externalReads = []

    def ConfinedReader(path: Path) -> str:
        """Record attempted escape before any external fixture contents can be read."""

        if not path.resolve().is_relative_to(root.resolve()):
            externalReads.append(path)
            raise AssertionError("Validator attempted to read outside the selected project.")

        return originalReader(path)

    with patch.object(LOCALE, "_ReadCanonicalText", ConfinedReader):
        report = LOCALE.ValidateLocales(root)

    assert report.diagnostics, f"Escaped {location} path was accepted without a failing diagnosis."
    assert not externalReads, f"Escaped {location} path was read before rejection."


@pytest.mark.parametrize("location", ["source", "content", "translation", "root"])
def test_SymlinkedSourceOrTranslationCannotBypassTheProjectBoundary(
    tmp_path: Path, location: str
) -> None:
    """Refuse linked roots/source/translation files before following external read targets."""

    root = FixtureProject(tmp_path / "project")
    external = tmp_path / "outside"
    external.mkdir()
    target = external / "source.py"
    target.write_text(FIXTURE_API)
    selectedRoot = root

    if location == "source":
        link = root / "package/api.py"
        link.unlink()

    elif location == "content":
        link = root / "docs/content/en/index.md"
        link.unlink()
        target = external / "page.md"
        target.write_text("# Controlled external page\n")

    elif location == "translation":
        ApprovePage(root)
        link = root / "docs/content/ru/index.md"
        link.unlink()
        target = external / "translation.md"
        target.write_text("# Controlled external translation\n")

    else:
        link = tmp_path / "linked-root"
        target = root
        selectedRoot = link

    try:
        link.symlink_to(target, target_is_directory=location == "root")

    except (OSError, NotImplementedError):
        pytest.skip("Controlled symlink contracts require filesystem support and privileges.")

    originalReader = LOCALE._ReadCanonicalText

    def ConfinedReader(path: Path) -> str:
        """Fail immediately if the validator attempts to read a linked external source."""

        assert path.resolve().is_relative_to(root.resolve()), (
            "Validator followed an external symlink before rejecting its project path."
        )

        return originalReader(path)

    with patch.object(LOCALE, "_ReadCanonicalText", ConfinedReader):
        report = LOCALE.ValidateLocales(selectedRoot)

    assert report.diagnostics, (
        f"Linked {location} contract was accepted without a failing diagnosis."
    )
