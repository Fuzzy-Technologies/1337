# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify CVSS v3.1 Base scores and bounded vector validation."""

from __future__ import annotations

import pytest

from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

PREFIX = "CVSS:3.1/"
BASE_VECTOR = PREFIX + "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"


# FIRST CVSS v3.1 Examples, sections 3, 4, 5, and 7:
# https://www.first.org/cvss/v3.1/examples
@pytest.mark.parametrize(("vector", "scoreTenths"), [
    pytest.param(PREFIX + "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 64, id="CVE-2013-0375"),
    pytest.param(PREFIX + "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 31, id="CVE-2014-3566"),
    pytest.param(PREFIX + "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 99, id="CVE-2012-1516"),
    pytest.param(BASE_VECTOR, 72, id="CVE-2012-0384"),
])
def test_FirstPublishedBaseScores(vector: str, scoreTenths: int) -> None:
    """Match known scores published by FIRST for both scopes.

    Args:
        vector: Base vector derived from a published example's metric table.
        scoreTenths: Published Base score expressed in integer tenths.
    """

    assert CalculateCvss31Base(vector).baseScoreTenths == scoreTenths, (
        "Calculated Base score differs from FIRST's published example"
    )


@pytest.mark.parametrize(("vector", "display"), [
    pytest.param(BASE_VECTOR.replace("/S:U/", "/S:C/"), "9.1", id="changed-high-privileges"),
    pytest.param(PREFIX + "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "10.0", id="changed-cap"),
    pytest.param(PREFIX + "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "0.0", id="unchanged-zero-impact"),
    pytest.param(PREFIX + "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", "0.0", id="changed-zero-impact"),
    pytest.param(PREFIX + "AV:P/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H", "5.3", id="roundup-boundary"),
])
def test_BaseEquationBoundaries(vector: str, display: str) -> None:
    """Exercise different scopes and the zero, cap, and Roundup boundaries.

    Args:
        vector: Base vector selected to exercise one boundary.
        display: Expected string from the exact score in tenths.
    """

    assert CalculateCvss31Base(vector).DisplayScore() == display, (
        "Calculated Base score differs from the derived formula boundary"
    )


@pytest.mark.parametrize("vector", [
    pytest.param(BASE_VECTOR.encode(), id="bytes"),
    pytest.param(BASE_VECTOR.removeprefix(PREFIX), id="no-version"),
    pytest.param(BASE_VECTOR.replace("3.1", "3.0"), id="version-3.0"),
    pytest.param(BASE_VECTOR.replace("3.1", "4.0"), id="version-4.0"),
    pytest.param(BASE_VECTOR.removesuffix("/A:H"), id="missing-metric"),
    pytest.param(BASE_VECTOR.replace("/I:H/", "/C:H/"), id="duplicate-metric"),
    pytest.param(BASE_VECTOR.replace("/S:U/", "/S:X/"), id="invalid-scope"),
    pytest.param(BASE_VECTOR.replace("AV:N", "AV:H"), id="invalid-value"),
    pytest.param(BASE_VECTOR.replace("AC:L", "AC=L"), id="invalid-delimiter"),
    pytest.param(BASE_VECTOR.replace("AV:N", "AV:n"), id="lowercase-value"),
    pytest.param(BASE_VECTOR.replace("AV:N", "AV:Ｎ"), id="non-ascii-value"),
    pytest.param(BASE_VECTOR.replace("AV:N", "AV:\t"), id="whitespace-value"),
    pytest.param(BASE_VECTOR + "\n", id="trailing-newline"),
    pytest.param(BASE_VECTOR + "/E:X", id="temporal-extension"),
    pytest.param(BASE_VECTOR + "/MA:X", id="environmental-extension"),
    pytest.param(BASE_VECTOR.replace("/I:H/", "/E:X/"), id="temporal-in-place-of-base"),
    pytest.param(BASE_VECTOR.replace("/I:H/", "/MC:X/"), id="environmental-in-place-of-base"),
])
def test_InvalidVectorsFailClosed(vector: str | bytes) -> None:
    """Refuse inputs outside the complete, case-sensitive v3.1 Base grammar.

    Args:
        vector: Malformed, unversioned, incomplete, or non-text input.
    """

    with pytest.raises(ValueError, match="CVSS v3.1 Base"):
        CalculateCvss31Base(vector)
