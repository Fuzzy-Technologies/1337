# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read-only chronology of explicitly selected original RFC 5424 sources."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzy1337.syslog_artifacts import LoadSavedSyslog

__all__ = ["ViewRetainedSyslogOrder"]

MAX_SYSLOG_ORDER_SOURCES = 4
_ORDER_FIELDS = ("record_index", "line_number", "byte_offset", "byte_length", "terminator",
    "timestamp", "timestamp_offset", "offset_known", "timestamp_utc", "utc_status")


def ViewRetainedSyslogOrder(workspaceRoot: Path,
                            selections: tuple[tuple[str, str], ...]) -> dict[str, object]:
    """Project the observed UTC timestamps of independently pinned retained originals.

    Args:
        workspaceRoot: Existing owning workspace or its complete relocated copy.
        selections: Two to four ordered (original receipt ID, independent source SHA-256) pairs.
            Each receipt must be unique.

    Returns:
        Version-one source metadata, UTC-ordered rows, and separate rows without available UTC.
        Equal instants and rows without UTC retain input selection order then original ordinal.
        Only timestamp and record position fields are projected, with at most 1,024 rows.

    Raises:
        ValueError: Selection, original verification or retained parser outcome was refused.
        EvidenceError: Selected evidence is missing or corrupt.
        OSError: The owning saved workspace cannot be opened.
    """

    if type(selections) is not tuple or not 2 <= len(selections) <= MAX_SYSLOG_ORDER_SOURCES:
        raise ValueError("Retained syslog order requires two to four original selections")

    receiptIds: set[str] = set()

    for selection in selections:
        if type(selection) is not tuple or len(selection) != 2 or any(
            type(value) is not str for value in selection
        ):
            raise ValueError("Retained syslog selection requires a receipt ID and original pin")

        receiptId, _ = selection

        if receiptId in receiptIds:
            raise ValueError("Retained syslog order requires unique original receipt IDs")

        receiptIds.add(receiptId)

    sources: list[dict[str, object]] = []
    sortable: list[tuple[tuple[str, str], dict[str, object]]] = []
    unordered: list[dict[str, object]] = []
    workspaceId = None

    for sourceIndex, (receiptId, expectedSha256) in enumerate(selections):
        acquired = LoadSavedSyslog(workspaceRoot, receiptId, expectedSha256)
        raw, receipt, declaration = acquired.raw, acquired.receipt, acquired.readConsent

        if acquired.document is None:
            raise ValueError("The retained syslog parser refused a selected original")

        if raw is None or receipt is None or declaration is None:
            raise ValueError("Retained syslog order requires complete original provenance")

        if workspaceId is not None and workspaceId != raw.provenance.workspace_id:
            raise ValueError("Selected syslog originals must share one owning workspace")

        workspaceId = raw.provenance.workspace_id
        sources.append({"source_index": sourceIndex, "receipt_id": receipt.evidence_id,
            "raw_id": raw.evidence_id, "source_sha256": acquired.sourceSha256,
            "source": acquired.source.ToDict(), "provenance": raw.provenance.ToDict(),
            "read_declaration": {"actor_reference": declaration.actor_ref,
                                 "consent_reference": declaration.record_ref}})
        records: list[dict[str, object]] = json.loads(acquired.document)["records"]

        for record in records:
            row = {name: record[name] for name in _ORDER_FIELDS}
            row["source_index"] = sourceIndex
            timestampUtc = row["timestamp_utc"]

            if isinstance(timestampUtc, str):
                # The parser has already normalized UTC. Preserve its original fraction spelling
                # in the row and pad only the comparison key, including whole seconds and year 0000.
                seconds, _, fraction = timestampUtc[:-1].partition(".")
                sortable.append(((seconds, fraction.ljust(6, "0")), row))

            else:
                unordered.append(row)

    sortable.sort(key=lambda entry: entry[0])

    return {"schema_version": 1, "sources": sources,
        "ordered": [row for _, row in sortable], "unordered": unordered}
