# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify the original 0.4.0 operator guide retained from GitHub Pages."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CUSTODY = ROOT / ".github/documentation-custody/0.4.0"
# Pin the captured receipt independently of the files it verifies.
RECEIPT_SHA256 = "6ae8d66884f031782594c434b34387bae61f0e229134d182d596d28069584078"
LOCALIZED_TOPICS = ("agents", "ci", "quickstart")
ENGLISH_TOPICS = (
    *LOCALIZED_TOPICS,
    "findings",
    "guided-assessment",
    "intelligence",
    "reports",
    "saved-responses",
    "saved-web",
    "standards",
    "vision",
    "workspaces",
)


def test_RetainedGuideMatchesOriginalPagesReceipt() -> None:
    """Verify the exact deployed guide routes, supporting files and bytes offline."""
    receiptBytes = (CUSTODY / "receipt.json").read_bytes()
    assert hashlib.sha256(receiptBytes).hexdigest() == RECEIPT_SHA256, (
        "The original Pages receipt must retain its captured SHA-256."
    )
    receipt = json.loads(receiptBytes)

    expectedPaths = {
        "guide/en/guided-assessment/training-cve.json",
        "static/light.css",
        "static/main.js",
        "static/style.css",
    }
    for locale, topics in (
        ("en", ENGLISH_TOPICS), ("ru", LOCALIZED_TOPICS), ("zh-cn", LOCALIZED_TOPICS),
    ):
        expectedPaths.add(f"guide/{locale}/index.html")
        expectedPaths.update(f"guide/{locale}/{topic}/index.html" for topic in topics)
    assert set(receipt["files"]) == expectedPaths, "The receipt must list all guide files."

    pages = CUSTODY / "pages"
    entries = list(pages.rglob("*"))
    assert not pages.is_symlink(), "The snapshot must be stored in this repository."
    assert all(not path.is_symlink() and (path.is_dir() or path.is_file()) for path in entries), (
        "The snapshot may contain only local regular files and directories."
    )
    actualPaths = {path.relative_to(pages).as_posix() for path in entries if path.is_file()}
    assert actualPaths == expectedPaths, "The snapshot must contain exactly the expected files."

    for relativePath, entry in receipt["files"].items():
        content = (pages / relativePath).read_bytes()
        assert len(content) == entry["bytes"], relativePath
        assert hashlib.sha256(content).hexdigest() == entry["sha256"], relativePath
        publishedPath = f"{receipt['base_path']}/{relativePath.removesuffix('index.html')}"
        assert entry["published_path"] == publishedPath, relativePath
