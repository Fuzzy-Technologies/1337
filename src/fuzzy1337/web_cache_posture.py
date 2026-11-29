# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Assess a closed Cache-Control profile from supplied saved response metadata."""

from __future__ import annotations

import re

__all__ = ["AssessSavedCachePosture"]

_MAX_OCCURRENCES = 64
_MAX_OCCURRENCE_LENGTH = 4096
_MAX_TOTAL_LENGTH = 16384
_FLAG_DIRECTIVES = frozenset({
    "must-revalidate", "no-cache", "no-store", "no-transform", "private", "proxy-revalidate",
    "public",
})
_FRESHNESS_DIRECTIVES = frozenset({"max-age", "s-maxage"})
_SHARED_DIRECTIVES = frozenset({"public", "s-maxage"})
_DELTA_SECONDS = re.compile(r"[0-9]{1,10}")


def CacheControlDirectives(cacheControlValues: list[str]) -> set[str] | None:
    """Reduce bounded Cache-Control field occurrences to supported directive names.

    Args:
        cacheControlValues: Supplied field values in occurrence order, each at most 4096
            ASCII characters and together at most 16384 characters before trimming.

    Returns:
        Unique, lowercase directive names, or None for unsupported syntax, duplicated
        directives, or text that exceeds either limit. The profile covers bare flags and
        unquoted decimal freshness values of one to ten digits. Only space and horizontal
        tab around complete comma-separated directives are accepted as whitespace.
    """

    if sum(map(len, cacheControlValues)) > _MAX_TOTAL_LENGTH:
        return None

    directives: set[str] = set()

    for value in cacheControlValues:
        if len(value) > _MAX_OCCURRENCE_LENGTH or not value.isascii():
            return None

        for member in value.split(","):
            name, separator, argument = member.strip(" \t").lower().partition("=")

            if name in directives:
                return None

            if separator:
                if name not in _FRESHNESS_DIRECTIVES or _DELTA_SECONDS.fullmatch(argument) is None:
                    return None

            elif name not in _FLAG_DIRECTIVES:
                return None

            directives.add(name)

    return directives


def AssessSavedCachePosture(sensitive: bool, cacheControlValues: list[str]) -> dict[str, object]:
    """Report selected cache hardening observations for operator-designated sensitive content.

    Args:
        sensitive: Explicit boolean sensitivity designation for the response content.
        cacheControlValues: Exact list of at most 64 strings, one per Cache-Control
            occurrence in the supplied response. An empty list records field absence.

    Returns:
        The status (``assessed`` or ``unknown``) and an ordered list of fixed observation
        identifiers. Unsupported syntax yields ``unknown`` with no observations. So does
        ``private`` with ``public`` or ``s-maxage`` when ``no-store`` is absent. For assessed
        sensitive responses without ``no-store``, the list records its omission and, when
        ``public`` or ``s-maxage`` is present, explicit shared-cache policy. An admitted
        ``no-store`` suppresses both observations. The result describes supplied policy only.

    Raises:
        ValueError: The sensitivity designation or field occurrence list has an invalid shape.
    """

    if type(sensitive) is not bool or type(cacheControlValues) is not list or (
        len(cacheControlValues) > _MAX_OCCURRENCES
        or any(type(value) is not str for value in cacheControlValues)
    ):
        raise ValueError("saved cache metadata is invalid")

    directives = CacheControlDirectives(cacheControlValues)

    if directives is None:
        return {"status": "unknown", "observations": []}

    explicitShared = not _SHARED_DIRECTIVES.isdisjoint(directives)
    noStore = "no-store" in directives

    if explicitShared and "private" in directives and not noStore:
        return {"status": "unknown", "observations": []}

    observations: list[str] = []

    if sensitive and not noStore:
        observations.append("sensitive-cache-missing-no-store")

        if explicitShared:
            observations.append("sensitive-cache-explicit-shared")

    return {"status": "assessed", "observations": observations}
