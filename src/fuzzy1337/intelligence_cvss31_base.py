# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Calculate exact CVSS v3.1 Base scores from explicit Base vectors."""

from __future__ import annotations

from collections.abc import Container, Mapping
from dataclasses import dataclass, field
from fractions import Fraction
from math import ceil
from types import MappingProxyType

__all__ = ("CalculateCvss31Base", "Cvss31BaseResult")

_VECTOR_PREFIX = "CVSS:3.1/"
_MAX_VECTOR_LENGTH = 44
_AV = MappingProxyType({"N": Fraction(".85"), "A": Fraction(".62"),
                        "L": Fraction(".55"), "P": Fraction(".20")})
_AC = MappingProxyType({"L": Fraction(".77"), "H": Fraction(".44")})
_PR_UNCHANGED = MappingProxyType({"N": Fraction(".85"), "L": Fraction(".62"),
                                  "H": Fraction(".27")})
_PR_CHANGED = MappingProxyType({"N": Fraction(".85"), "L": Fraction(".68"),
                                "H": Fraction(".50")})
_UI = MappingProxyType({"N": Fraction(".85"), "R": Fraction(".62")})
_IMPACT = MappingProxyType({"H": Fraction(".56"), "L": Fraction(".22"), "N": Fraction(0)})
_BASE_VALUES: Mapping[str, Container[str]] = MappingProxyType({
    "AV": _AV, "AC": _AC, "PR": _PR_UNCHANGED, "UI": _UI,
    "S": ("U", "C"), "C": _IMPACT, "I": _IMPACT, "A": _IMPACT,
})


def ParseBaseMetrics(vector: str) -> dict[str, str]:
    """Require bounded versioned text and one valid value for every Base metric.

    Args:
        vector: Candidate vector including the version prefix and metric text.

    Returns:
        The eight validated abbreviations mapped to their exact values.

    Raises:
        ValueError: The candidate fails the Base-only grammar.
    """

    if type(vector) is not str:
        raise ValueError("CVSS v3.1 Base vector must be text")

    if len(vector) > _MAX_VECTOR_LENGTH or not vector.startswith(_VECTOR_PREFIX):
        raise ValueError("CVSS v3.1 Base vector has an invalid version or length")

    tokens: dict[str, str] = {}

    for component in vector[len(_VECTOR_PREFIX):].split("/"):
        name, _, value = component.partition(":")

        if value not in _BASE_VALUES.get(name, ()) or name in tokens:
            raise ValueError("CVSS v3.1 Base vector has an invalid or repeated metric")

        tokens[name] = value

    if len(tokens) != len(_BASE_VALUES):
        raise ValueError("CVSS v3.1 Base vector must include all eight Base metrics")

    return tokens


def BaseScoreTenths(tokens: Mapping[str, str]) -> int:
    """Evaluate FIRST section 7.1 exactly and apply final Roundup after the cap.

    Args:
        tokens: Complete validated metric abbreviations and values.

    Returns:
        Exact integer tenths from zero to one hundred.
    """

    impactSubscore = (
        1 - (1 - _IMPACT[tokens["C"]]) * (1 - _IMPACT[tokens["I"]]) * (1 - _IMPACT[tokens["A"]])
    )

    if tokens["S"] == "C":
        impact = (
            Fraction("7.52") * (impactSubscore - Fraction(".029"))
            - Fraction("3.25") * (impactSubscore - Fraction(".02")) ** 15
        )
        privilegeWeight = _PR_CHANGED[tokens["PR"]]
        scopeMultiplier = Fraction("1.08")

    else:
        impact = Fraction("6.42") * impactSubscore
        privilegeWeight = _PR_UNCHANGED[tokens["PR"]]
        scopeMultiplier = Fraction(1)

    if impact <= 0:
        return 0

    exploitability = (
        Fraction("8.22") * _AV[tokens["AV"]] * _AC[tokens["AC"]]
        * privilegeWeight * _UI[tokens["UI"]]
    )
    cappedBase = min(scopeMultiplier * (impact + exploitability), Fraction(10))

    return ceil(cappedBase * 10)


@dataclass(frozen=True, slots=True)
class Cvss31BaseResult:
    """Store a canonical versioned vector and its computed integer score in tenths.

    Args:
        vector: Complete CVSS v3.1 Base vector, canonicalized on construction.

    Raises:
        ValueError: Vector does not meet the Base-only grammar.
    """

    vector: str
    baseScoreTenths: int = field(init=False)
    algorithm: str = field(init=False, default="cvss3.1-base")

    def __post_init__(self) -> None:
        """Canonicalize the validated vector and derive its score."""

        tokens = ParseBaseMetrics(self.vector)
        canonicalVector = _VECTOR_PREFIX + "/".join(
            f"{name}:{tokens[name]}" for name in _BASE_VALUES
        )
        object.__setattr__(self, "vector", canonicalVector)
        object.__setattr__(self, "baseScoreTenths", BaseScoreTenths(tokens))

    def DisplayScore(self) -> str:
        """Render the derived score as a decimal.

        Returns:
            Text with exactly one fractional digit, including 0.0 and 10.0.
        """

        return f"{self.baseScoreTenths // 10}.{self.baseScoreTenths % 10}"

    def ToDict(self) -> dict[str, object]:
        """Copy the result into a JSON-compatible mapping.

        Returns:
            Algorithm identifier, canonical vector, and integer score in tenths.
        """

        return {"algorithm": self.algorithm, "vector": self.vector,
                "base_score_tenths": self.baseScoreTenths}


def CalculateCvss31Base(vector: str) -> Cvss31BaseResult:
    """Derive a CVSS v3.1 Base score from a complete versioned vector.

    Args:
        vector: Exact text containing the eight Base metrics in any order.

    Returns:
        Canonical vector, algorithm identifier, and integer score in tenths from 0 through 100.

    Raises:
        ValueError: Input fails the case-sensitive Base-only vector grammar.
    """

    return Cvss31BaseResult(vector)
