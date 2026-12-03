# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bounded interpretation of pre-redacted saved JMeter sample metadata."""

from __future__ import annotations

import csv
import re
from io import StringIO

MAX_JMETER_SOURCE_BYTES = 1024 * 1024
MAX_JMETER_SAMPLES = 10_000
_HEADER = ("timeStamp", "elapsed", "success")
_DECIMAL = re.compile(r"[0-9]{1,15}")
_MAX_TIMESTAMP_MS = 253_402_300_799_999
_MAX_ELAPSED_MS = 2_147_483_647


def BoundedDecimal(value: str, ceiling: int) -> int:
    """Interpret a finite unsigned decimal without retaining rejected text.

    Args:
        value: Saved numeric sample field in ASCII decimal notation.
        ceiling: Maximum allowed value of the selected field, inclusive.

    Returns:
        Exact nonnegative integer for the selected sample field.

    Raises:
        ValueError: The saved value is malformed or exceeds the ceiling.
    """

    if _DECIMAL.fullmatch(value) is None:
        raise ValueError("unsupported JMeter sample number")

    result = int(value)

    if result > ceiling:
        raise ValueError("JMeter sample number exceeds its limit")

    return result


def ParseSavedJMeter(raw: bytes) -> dict[str, object]:
    """Read exactly three saved CSV fields and derive deterministic sample facts.

    Args:
        raw: Bounded saved ASCII CSV with timeStamp, elapsed and success columns.

    Returns:
        Saved records in source order with counts and selected time ranges.

    Raises:
        ValueError: The saved CSV lies outside the closed three-column profile.
    """

    if len(raw) > MAX_JMETER_SOURCE_BYTES:
        raise ValueError("saved JMeter CSV exceeds its byte limit")

    samples: list[dict[str, int | bool]] = []
    timestamps: list[int] = []
    elapsedTimes: list[int] = []
    successful = 0

    try:
        rows = csv.reader(StringIO(raw.decode("ascii"), newline=""), strict=True)

        if tuple(next(rows, [])) != _HEADER:
            raise ValueError("unsupported JMeter sample header")

        for row in rows:
            if len(samples) >= MAX_JMETER_SAMPLES or len(row) != 3 or row[2] not in {
                "true", "false",
            }:
                raise ValueError("unsupported JMeter sample row or row count")

            timestamp = BoundedDecimal(row[0], _MAX_TIMESTAMP_MS)
            elapsed = BoundedDecimal(row[1], _MAX_ELAPSED_MS)
            success = row[2] == "true"
            successful += success
            timestamps.append(timestamp)
            elapsedTimes.append(elapsed)
            samples.append({"timestamp_ms": timestamp, "elapsed_ms": elapsed, "success": success})

    except (UnicodeDecodeError, csv.Error) as error:
        raise ValueError("invalid saved JMeter CSV") from error

    return {
        "sample_count": len(samples),
        "successful_samples": successful,
        "failed_samples": len(samples) - successful,
        "min_timestamp_ms": min(timestamps, default=None),
        "max_timestamp_ms": max(timestamps, default=None),
        "min_elapsed_ms": min(elapsedTimes, default=None),
        "max_elapsed_ms": max(elapsedTimes, default=None),
        "sum_elapsed_ms": sum(elapsedTimes),
        "samples": samples,
    }
