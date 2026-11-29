# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Pin the canonical, immutable CVSS v3.1 Base calculator output."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base, Cvss31BaseResult


def test_BaseResultIsCanonicalComputedAndDetached() -> None:
    """Apply the real SDK to an out-of-order vector and verify its result contract."""

    result = CalculateCvss31Base("CVSS:3.1/A:N/C:L/S:C/AC:L/I:L/UI:N/AV:N/PR:L")
    canonical = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N"
    expected = {"algorithm": "cvss3.1-base", "vector": canonical, "base_score_tenths": 64}
    output = result.ToDict()

    assert isinstance(result, Cvss31BaseResult), "Expected the typed calculation result"
    assert result == CalculateCvss31Base(canonical), "Input ordering changed the canonical result"
    assert output == expected, "Detached representation changed"
    assert type(result.baseScoreTenths) is int, "Expected exact integer tenths"
    assert result.DisplayScore() == "6.4", "Expected exact one-decimal display"
    output["base_score_tenths"] = 100

    assert result.ToDict() == expected, "Caller mutation changed the result"

    with pytest.raises(FrozenInstanceError):
        setattr(result, "baseScoreTenths", 100)

    with pytest.raises(TypeError, match="baseScoreTenths"):
        Cvss31BaseResult(canonical, baseScoreTenths=100)
