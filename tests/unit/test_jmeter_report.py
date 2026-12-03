# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise the closed, offline JMeter sample report through the product route."""

from __future__ import annotations

import hashlib
import json
import os
from io import StringIO
from pathlib import Path

import pytest

from fuzzy1337.jmeter_report import MAX_JMETER_SAMPLES, MAX_JMETER_SOURCE_BYTES, ParseSavedJMeter
from fuzzy1337.report_commands import RunReportCommands

HEADER = b"timeStamp,elapsed,success\n"
SAMPLES = HEADER + b"220,20,true\n100,37,false\n110,0,true\n"


def Arguments(source: Path, destination: Path, digest: str) -> list[str]:
    """Build an explicit command using owned synthetic sample facts."""

    return [
        "jmeter-summary", str(source), "--sha256", digest, "--plan-sha256", "1" * 64,
        "--jmeter-version", "5.6.3", "--declared-outcome", "partial",
        "--request-limit", "1", "--output", str(destination),
    ]


def test_OfflineJMeterExportBindsExactBytesAndKeepsDeclarationsSeparate(tmp_path):
    """Verify report attribution, original custody and deterministic repeated publication."""

    source = tmp_path / "owned.jtl"
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    source.write_bytes(SAMPLES)
    digest = hashlib.sha256(SAMPLES).hexdigest()

    for destination in (first, second):
        output = StringIO()
        arguments = Arguments(source, destination, digest)
        status = RunReportCommands(arguments, output, json_output=True)
        observed = json.loads(output.getvalue())
        payload = destination.read_bytes()
        assert status == 0 and observed["output_published"] is True, "Publication must succeed."
        assert observed["report_sha256"] == hashlib.sha256(payload).hexdigest(), \
            "Reported digest must identify the exact output bytes."
        assert observed["source_sha256"] == digest, "Outcome must attribute the verified CSV bytes."
        assert observed["size_bytes"] == len(payload), "Outcome must report the exact output size."

    assert first.read_bytes() == second.read_bytes(), "Output filenames cannot affect report bytes."
    assert source.read_bytes() == SAMPLES, "Summary must preserve the exact source file."
    report = json.loads(first.read_bytes())
    assert report["source"] == {"sha256": digest, "size_bytes": len(SAMPLES)}, \
        "Report must identify its precise saved input."
    assert report["operator_declaration"] == {
        "provider_version": "5.6.3", "plan_sha256": "1" * 64,
        "run_outcome": "partial", "request_limit": 1,
    }, "Declared execution metadata must stay separate from saved facts."
    assert report["run_completeness"] == "not-assessed", "Publication proves no completed run."
    assert report["sample_facts"] == {
        "sample_count": 3, "successful_samples": 2, "failed_samples": 1,
        "min_timestamp_ms": 100, "max_timestamp_ms": 220,
        "min_elapsed_ms": 0, "max_elapsed_ms": 37, "sum_elapsed_ms": 57,
        "samples": [
            {"timestamp_ms": 220, "elapsed_ms": 20, "success": True},
            {"timestamp_ms": 100, "elapsed_ms": 37, "success": False},
            {"timestamp_ms": 110, "elapsed_ms": 0, "success": True},
        ],
    }, "Sample facts must retain original order and explicit failed outcomes."


def test_ClosedJMeterProfileHandlesHeaderOnlyAndTimestampCeilings():
    """Distinguish no recorded samples and exact edge measurements from inferred values."""

    empty = ParseSavedJMeter(b"timeStamp,elapsed,success\r\n")
    assert empty["sample_count"] == 0 and empty["samples"] == [], "Header alone means no rows."
    assert empty["max_elapsed_ms"] is None and empty["min_timestamp_ms"] is None, \
        "Empty evidence must not have a timing range."
    ceiling = ParseSavedJMeter(HEADER + b'"253402300799999",2147483647,true\n')
    assert ceiling["max_timestamp_ms"] == 253_402_300_799_999, "Kept timestamp must stay exact."
    assert ceiling["sum_elapsed_ms"] == 2_147_483_647, "Kept elapsed value must stay exact."


@pytest.mark.parametrize("raw", [
    b"", b"elapsed,timeStamp,success\n1,2,true\n", HEADER + b"1,2,True\n",
    HEADER + b"1,2,false,https://fixture.invalid/\n", HEADER + b"1,2\n",
    HEADER + b"-1,2,true\n", HEADER + b"253402300800000,2,true\n",
    HEADER + b"1,2147483648,true\n", HEADER + b"1,2,\xff\n", HEADER + b'1,2,"true',
    HEADER + b"\n", b"x" * (MAX_JMETER_SOURCE_BYTES + 1),
])
def test_ClosedJMeterProfileRejectsUnsupportedFieldsAndValues(raw):
    """Malformed input cannot become attributed sample facts."""

    with pytest.raises(ValueError):
        ParseSavedJMeter(raw)


def test_JMeterSampleCountBudgetRejectsTheFirstExcessRow():
    """Admit the exact finite row limit and refuse one extra record."""

    valid = HEADER + b"1,0,true\n" * MAX_JMETER_SAMPLES
    assert ParseSavedJMeter(valid)["sample_count"] == MAX_JMETER_SAMPLES, \
        "The declared sample budget includes its upper bound."

    with pytest.raises(ValueError):
        ParseSavedJMeter(valid + b"2,0,false\n")


def test_JMeterExportRefusesUnpinnedAndUnredactedSources(tmp_path):
    """Failed attribution or an undeclared field cannot publish or leak input."""

    source = tmp_path / "source.jtl"
    destination = tmp_path / "summary.json"
    marker = b"https://fixture.invalid/nonpublic-marker"
    raw = b"timeStamp,elapsed,success,URL\n1,2,true," + marker + b"\n"
    source.write_bytes(raw)

    for digest in ("3" * 64, hashlib.sha256(raw).hexdigest()):
        output = StringIO()
        arguments = Arguments(source, destination, digest)
        status = RunReportCommands(arguments, output, json_output=True)
        observed = json.loads(output.getvalue())
        assert status == 4 and observed["failure"] == "integrity", "Input must fail closed."
        assert not destination.exists() and observed["output_published"] is False, \
            "A failed read or interpretation cannot publish a report."
        assert marker.decode() not in output.getvalue(), "Input text must stay out of diagnostics."
        assert str(source) not in output.getvalue(), "A local input path must stay out of outcomes."


def test_JMeterExportPreservesAConcurrentForeignOutput(tmp_path, monkeypatch):
    """Losing the atomic output claim never overwrites a different owner's bytes."""

    source = tmp_path / "source.jtl"
    destination = tmp_path / "summary.json"
    source.write_bytes(SAMPLES)
    digest = hashlib.sha256(SAMPLES).hexdigest()
    realLink = os.link

    def ClaimThenLink(temporary, selected):
        """Create a different complete output immediately before the link."""

        selected.write_bytes(b"foreign data")
        realLink(temporary, selected)

    monkeypatch.setattr(os, "link", ClaimThenLink)
    output = StringIO()
    status = RunReportCommands(Arguments(source, destination, digest), output, json_output=True)
    observed = json.loads(output.getvalue())
    assert status == 4 and observed["failure"] == "publication", "Concurrent claim must be refused."
    assert observed["output_published"] is False, "Foreign bytes cannot count as our publication."
    assert destination.read_bytes() == b"foreign data", "Concurrent owner bytes must be preserved."
    assert not list(tmp_path.glob(".1337-report-*.pending")), "Temporary output must be removed."


@pytest.mark.parametrize(("flag", "value"), [
    ("--sha256", "invalid"), ("--plan-sha256", "invalid"),
    ("--jmeter-version", "confidential-marker"), ("--request-limit", "100001"),
    ("--declared-outcome", "unsupported"),
])
def test_JMeterExportRejectsMalformedConfigurationWithoutEcho(tmp_path, flag, value):
    """Report fixed configuration failures and leave the selected output absent."""

    destination = tmp_path / "summary.json"
    arguments = Arguments(tmp_path / "unreadable.jtl", destination, "2" * 64)
    arguments[arguments.index(flag) + 1] = value
    output = StringIO()
    status = RunReportCommands(arguments, output, json_output=True)
    observed = json.loads(output.getvalue())
    assert status == 2 and observed["failure"] == "configuration", "Invalid declaration must fail."
    assert value not in output.getvalue(), "The rejected token must not enter terminal output."
    assert not destination.exists(), "Invalid declaration must not publish."
