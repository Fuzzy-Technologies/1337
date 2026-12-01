# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify private build state cannot enter the staged public product site."""

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tools.prepare_product_site import (
    HANDBOOK_CHAPTERS,
    PRODUCT_SOURCES,
    TRAINING_DESTINATION,
    TRAINING_FIXTURE,
    Main,
    PrepareProductSite,
)


def ProductSource(root: Path) -> Path:
    """Create a complete source allowlist with distinguishable file contents."""

    for name in PRODUCT_SOURCES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")

    for filename in HANDBOOK_CHAPTERS:
        path = root / "docs" / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# {filename}\n", encoding="utf-8")

    training = root / TRAINING_FIXTURE
    training.parent.mkdir(parents=True, exist_ok=True)
    training.write_bytes(b'{"synthetic":true}\n')
    (root / "pyproject.toml").write_text('[project]\nversion = "1.2.3"\n', encoding="utf-8")

    return root


def test_OnlyReviewedSourcesAreCopied(tmp_path: Path) -> None:
    """Prove runtime, wheel, evidence, and unreviewed files remain outside output."""

    root = ProductSource(tmp_path / "root")

    for name in ("dist/package.whl", "src/private.py", "coverage/report.json", "new-page.md"):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("private", encoding="utf-8")

    output = root / "_build/product-source"
    PrepareProductSite(root, output)
    actual = {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}
    chapters = {f"guide/en/{slug}/index.md" for slug in HANDBOOK_CHAPTERS.values()}
    assert actual == set(PRODUCT_SOURCES) | chapters | {TRAINING_DESTINATION}, (
        "Only reviewed product sources, handbook pages and the training fixture may be staged"
    )
    assert (output / TRAINING_DESTINATION).read_bytes() == (root / TRAINING_FIXTURE).read_bytes(), (
        "The public training fixture must retain the distributed bytes"
    )

    for name in PRODUCT_SOURCES:
        assert (output / name).read_bytes() == (root / name).read_bytes(), (
            f"Product source bytes changed while staging {name}"
        )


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


def test_SourceSymlinkIsRejected(tmp_path: Path) -> None:
    """Reject symbolic sources rather than following them to unrelated content."""

    root = ProductSource(tmp_path / "root")
    source = root / "index.md"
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


def test_StagingCliProducesOnlyFreshReviewedOutput(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the real CLI against a complete controlled repository fixture."""

    root = ProductSource(tmp_path / "root")
    output = tmp_path / "output"
    monkeypatch.setattr(sys, "argv", ["stage", "--root", str(root), "--output", str(output)])
    assert Main() == 0, "A valid product staging invocation failed"
    assert (output / "index.md").read_text() == "index.md", "CLI failed to stage reviewed source"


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


def test_HandbookRendersCanonicalPagesAndPreservesExamples(tmp_path: Path) -> None:
    """Follow a relative chapter link, a technical source link and literal fenced Markdown."""

    root = ProductSource(tmp_path / "source")
    source = root / "docs/SAVED_WEB_SCAN_DEMO.md"
    source.write_text(
        "# Demo\n[Read](SAVED_RESPONSE_REVIEW.md#redirect) and [Decision](adr/design.md).\n"
        "```text\n[Literal](SAVED_RESPONSE_REVIEW.md)\n```\n",
        encoding="utf-8",
    )
    output = tmp_path / "staging"
    PrepareProductSite(root, output)
    chapter = (output / "guide/en/saved-web/index.md").read_text(encoding="utf-8")
    assert "layout: guide" in chapter, (
        "Rendered handbook chapters must select the operator layout"
    )
    assert "[Read](../saved-responses/#redirect)" in chapter, (
        "An internal chapter link must point to its published HTML anchor"
    )
    url = "https://github.com/Fuzzy-Technologies/1337/blob/v1.2.3/docs/adr/design.md"
    assert f"[Decision]({url})" in chapter, (
        "An ancillary source link must retain the revision of the product"
    )
    assert "```text\n[Literal](SAVED_RESPONSE_REVIEW.md)\n```" in chapter, (
        "A fenced Markdown example must retain its literal link text"
    )


def test_MissingHandbookTitleRollsBackStaging(tmp_path: Path) -> None:
    """Reject an invalid canonical page before it can enter the publishable tree."""

    root = ProductSource(tmp_path / "source")
    (root / "docs/SAVED_WEB_SCAN_DEMO.md").write_text("No title", encoding="utf-8")
    output = tmp_path / "output"
    with pytest.raises(ValueError, match="chapter title"):
        PrepareProductSite(root, output)
    assert not output.exists(), (
        "Invalid handbook source must leave no partial staging directory"
    )


def test_HandbookSourceLinksUseThePublishedCheckout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Resolve ancillary source links on an untagged Pages checkout."""

    root = ProductSource(tmp_path / "source")
    (root / ".git").mkdir()
    (root / "docs/SAVED_WEB_SCAN_DEMO.md").write_text("# Demo\n[Decision](adr/design.md)\n")
    revision = "1234567890abcdef1234567890abcdef12345678"
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: revision + "\n")
    output = tmp_path / "handbook"
    PrepareProductSite(root, output)
    chapter = (output / "guide/en/saved-web/index.md").read_text(encoding="utf-8")
    assert f"/blob/{revision}/docs/adr/design.md" in chapter, (
        "Source links must use the exact checkout that built this handbook"
    )
