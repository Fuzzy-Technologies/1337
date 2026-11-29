# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Independent source-coordinate oracles and consumed RFC 5424 grammar boundaries."""

from __future__ import annotations

import hashlib
import json

import pytest

from fuzzy1337 import syslog_records as records
from tests.syslog_helpers import FIRST, ORIGINAL, SECOND, THIRD


def Decode(payload: bytes, framing: str = "single") -> dict:
    """Invoke the actual parser with an independently computed original checksum."""

    return json.loads(records.ParseSavedSyslog(payload,
        expectedSha256=hashlib.sha256(payload).hexdigest(), framing=framing))


def test_IndependentByteOraclePreservesRepeatedValuesOffsetsAndUnknownFields():
    """The handwritten 166-byte original has independently specified spans and source clocks."""

    assert len(ORIGINAL) == 166, "The independent original byte oracle must remain fixed"
    document = Decode(ORIGINAL, "lines")
    items = document["records"]
    assert [(item["byte_offset"], item["byte_length"]) for item in items] == [
        (0, 99), (101, 16), (118, 48)
    ], "RFC source framing changed original message coordinates"
    assert [item["terminator"] for item in items] == ["CRLF", "LF", None], (
        "Saved line delimiters must remain observable without trimming message bytes"
    )
    first, second, third = items
    element = first["structured_data"][0]
    assert (element["byte_offset"], element["byte_length"]) == (51, 39), (
        "Structured data must retain its exact original global byte span"
    )
    parameters = element["parameters"]
    assert [(item["name"], item["value"]) for item in parameters] == [
        ("a", "one"), ("a", "two"), ("e", 'x]y"z\\')
    ], "Repeated RFC parameters and decoded escapes must keep source order"
    assert (parameters[2]["value_byte_offset"], parameters[2]["value_byte_length"]) == (79, 9), (
        "Escaped value coordinates must address original escaped bytes"
    )
    assert first["message"] == {
        "byte_offset": 91, "byte_length": 8, "content_byte_offset": 94,
        "content_byte_length": 5, "encoding": "utf-8-bom",
        "sha256": hashlib.sha256(b"\xef\xbb\xbfcaf\xc3\xa9").hexdigest(),
    }, "BOM and UTF-8 byte coordinates must be distinct from character counts"
    assert first["timestamp_utc"] == third["timestamp_utc"] == (
        "2026-11-25T04:45:30.123456Z"
    ), "Derived UTC must preserve original fractional precision"
    assert third["offset_known"] is False and third["timestamp_offset"] == "Z" and (
        third["utc_status"] == first["utc_status"] == "available"
    ), "Known UTC time must not imply a known local numeric offset or geographic zone"
    assert first["timestamp_offset"] == "+05:30" and first["offset_known"] is True, (
        "An explicitly declared offset must remain distinguishable from UTC and unknown"
    )
    assert all(second[key] is None for key in (
        "timestamp", "hostname", "app_name", "procid", "msgid", "structured_data", "message"
    )), "NIL fields must remain unknown without acquisition-clock or identity substitution"
    assert third["message"]["byte_offset"] == 166 and third["message"]["byte_length"] == 0, (
        "A present-empty message must remain distinct from an absent optional message"
    )
    assert [(item["facility_code"], item["severity_code"]) for item in items] == [
        (1, 5), (0, 0), (23, 7)
    ], "Facility and severity are preserved source codes, not product risk scores"
    assert "café" not in json.dumps(document, ensure_ascii=False), (
        "The normalized document must never contain arbitrary original MSG content"
    )


@pytest.mark.parametrize("timestamp,known,utc", [
    (b"-", None, None),
    (b"2026-11-25T00:00:00-00:00", False, "2026-11-25T00:00:00Z"),
    (b"2026-11-25T00:00:00Z", False, "2026-11-25T00:00:00Z"),
    (b"2026-11-25T00:00:00+00:00", True, "2026-11-25T00:00:00Z"),
    (b"2026-11-25T00:00:00.1Z", False, "2026-11-25T00:00:00.1Z"),
    (b"2026-11-25T00:00:00.123456-00:00", False, "2026-11-25T00:00:00.123456Z"),
    (b"0000-02-29T00:00:00Z", False, "0000-02-29T00:00:00Z"),
    (b"0000-02-29T00:00:00-00:00", False, "0000-02-29T00:00:00Z"),
    (b"0000-02-29T00:00:00+00:00", True, "0000-02-29T00:00:00Z"),
    (b"0000-02-29T00:00:00+01:00", True, None),
    (b"0001-01-01T00:00:00+23:59", True, None),
])
def test_DeclaredTimeNeverInfersUnknownOffsetOrRejectsUnrepresentableUtc(timestamp, known, utc):
    """Independent RFC3339/9557 examples separate source UTC from the declared local offset."""

    item = Decode(b"<0>1 " + timestamp + b" opaque-host opaque-app not-a-pid ID -")["records"][0]
    assert item["offset_known"] is known and item["timestamp_utc"] == utc, (
        "Known offset, unknown offset and unrepresentable derived UTC were conflated"
    )
    expectedStatus = "available" if utc is not None else (
        "unknown" if timestamp == b"-" else "unrepresentable")
    assert item["utc_status"] == expectedStatus, (
        "UTC availability must not be confused with knowledge of the original local offset"
    )
    assert item["timestamp"] == (None if timestamp == b"-" else timestamp.decode()), (
        "Timestamp semantics must never rewrite original spelling or numeric offset tokens"
    )
    assert item["timestamp_offset"] == (None if timestamp == b"-" else (
        "Z" if timestamp.endswith(b"Z") else timestamp[-6:].decode())), (
        "NIL, Z, negative zero and explicit numeric local offsets must remain distinguishable"
    )
    assert item["hostname"] == "opaque-host" and item["procid"] == "not-a-pid", (
        "Source hostname and PROCID must remain opaque declarations"
    )


@pytest.mark.parametrize("payload", [
    b'<0>1 - - - - - [x a="one" a="two"]',
    b'<0>1 - - - - - [[ [="opening"]',
    b'<0>1 - - - - - [x a="unknown\\q"]',
    b'<0>1 - - - - - [x a="\x00\n\r"]',
    b"<0>1 - - - - - - \xff\x00\n\r",
    b"<0>1 - - - - - - \xef\xbb\xbf",
])
def test_ValidSourceGrammarPreservesValuesAndOpaqueMessageOctets(payload):
    """Do not reject repeated names, bracket names, unknown escapes or unmarked binary MSG."""

    assert len(Decode(payload)["records"]) == 1, "Valid consumed RFC bytes were rejected"


def test_UnknownEscapeAndControlParameterValuesRemainExact():
    """Unknown backslashes stay literal and UTF-8 parameter controls remain source data."""

    item = Decode(b'<0>1 - - - - - [x a="unknown\\q" a="\x00\n\r"]')["records"][0]
    assert [entry["value"] for entry in item["structured_data"][0]["parameters"]] == [
        "unknown\\q", "\x00\n\r"
    ], "The receiver must preserve unknown escapes and admitted UTF-8 control characters"


@pytest.mark.parametrize("payload", [
    b"", b"<00>1 - - - - - -", b"<192>1 - - - - - -", b"<0>2 - - - - - -",
    b"<0>1 2026-11-25t00:00:00Z - - - - -",
    b"<0>1 2026-11-25T00:00:00z - - - - -",
    b"<0>1 2026-11-25T00:00:60Z - - - - -",
    b"<0>1 2026-02-29T00:00:00Z - - - - -",
    b"<0>1 2026-11-25T00:00:00.1234567Z - - - - -",
    b"<0>1 2026-11-25T00:00:00+24:00 - - - - -",
    b"<0>1 - - - - - [x][x]", b'<0>1 - - - - - [x a="unescaped]"]',
    b'<0>1 - - - - - [x a="\xff"]', b"<0>1 - - - - - - \xef\xbb\xbf\xff",
    b"<0>1 - - - - - []", b"<0>1 - - - - - [x]unexpected",
    b"<0>1 - - - - - [private@not-decimal]",
])
def test_InvalidConsumedGrammarRefusesTheWholeDocument(payload):
    """A malformed original supplies no partial normalized output or source-bearing error."""

    with pytest.raises(records.SyslogDecodeError) as refusal:
        Decode(payload)

    assert refusal.value.code in {
        "source-limit", "priority-version", "timestamp", "structured-data",
        "parameter-utf8", "message-utf8",
    }, "Parser refusal must retain a fixed category rather than source text"


def test_LinesIsAnExplicitStorageRestrictionWithNoUnicodeSplittingOrTrimming():
    """Only byte LF/CRLF delimiters split records and significant trailing spaces survive."""

    raw = b"<0>1 - - - - - - \xe2\x80\xa8\r\n" + THIRD
    items = Decode(raw, "lines")["records"]
    assert len(items) == 2 and items[0]["message"]["byte_length"] == 3, (
        "Unicode line separators must remain message bytes, never framing delimiters"
    )
    assert items[1]["message"]["byte_length"] == 0, "A final significant SP was trimmed"

    with pytest.raises(records.SyslogDecodeError):
        Decode(FIRST + b"\n\n" + SECOND, "lines")

    assert Decode(b"<0>1 - - - - - - \n\x00")["records"][0]["message"]["byte_length"] == 2, (
        "Single-message mode must preserve control and LF payload octets"
    )


@pytest.mark.parametrize("field,maximum", [(2, 255), (3, 48), (4, 128), (5, 32)])
def test_HeaderLengthBoundariesAreExactAndDoNotNormalizeCase(field, maximum):
    """Each independent RFC header field preserves its exact admitted spelling."""

    parts = [b"<0>1", b"-", b"-", b"-", b"-", b"-", b"-"]
    parts[field] = b"A" * maximum
    assert len(Decode(b" ".join(parts))["records"]) == 1, "An exact header boundary was rejected"
    parts[field] += b"A"

    with pytest.raises(records.SyslogDecodeError):
        Decode(b" ".join(parts))


def test_ProfileCapsAndIndependentBytePinApplyBeforeAnyPartialResult():
    """Exercise byte, record, parameter, element and original-checksum ceilings separately."""

    raw = b"<0>1 - - - - - - " + b"x" * (records.MAX_SYSLOG_RECORD_BYTES - 17)
    assert len(raw) == records.MAX_SYSLOG_RECORD_BYTES, "Record ceiling oracle must be exact"
    assert len(Decode(raw)["records"]) == 1, "An exact record byte boundary was rejected"

    for refused in (
        raw + b"x",
        (SECOND + b"\n") * (records.MAX_SYSLOG_RECORDS + 1),
        b'<0>1 - - - - - [x a="' + b"x" * (records.MAX_SYSLOG_VALUE_BYTES + 1) + b'"]',
        b"<0>1 - - - - - " + b"".join(
            b"[x" + str(index).encode() + b"]" for index in range(33)),
        b"<0>1 - - - - - [x" + b' a=""' * 65 + b"]",
        b"x" * (records.MAX_SYSLOG_SOURCE_BYTES + 1),
    ):
        with pytest.raises(records.SyslogDecodeError):
            Decode(refused, "lines" if refused.startswith(SECOND + b"\n") else "single")

    assert len(Decode((SECOND + b"\n") * 256, "lines")["records"]) == 256, (
        "The exact saved-record count ceiling was rejected"
    )

    with pytest.raises(records.SyslogDecodeError, match="source-digest"):
        records.ParseSavedSyslog(SECOND, expectedSha256="0" * 64)

    with pytest.raises(ValueError):
        records.ParseSavedSyslog(SECOND, expectedSha256="A" * 64)

    with pytest.raises(ValueError):
        Decode(SECOND, "auto")


def test_ExactStructuredDataBoundariesAndExpandedDocumentBudget(monkeypatch):
    """Exact SD count/value limits remain admitted; canonical expansion has its own ceiling."""

    value = b'<0>1 - - - - - [x a="' + b"x" * 4096 + b'"]'
    assert len(Decode(value)["records"]) == 1, "Exact parameter raw-byte cap was rejected"
    elements = b"<0>1 - - - - - " + b"".join(
        b"[x" + str(index).encode() + b"]" for index in range(32))
    assert len(Decode(elements)["records"][0]["structured_data"]) == 32, (
        "Exact SD element count cap was rejected"
    )
    parameters = b"<0>1 - - - - - [x" + b' a=""' * 64 + b"]"
    assert len(Decode(parameters)["records"][0]["structured_data"][0]["parameters"]) == 64, (
        "Exact repeated parameter count cap was rejected"
    )
    monkeypatch.setattr(records, "MAX_SYSLOG_DOCUMENT_BYTES", 1)

    with pytest.raises(records.SyslogDecodeError, match="document-limit"):
        Decode(SECOND)


@pytest.mark.parametrize("payload", [
    b"<0>1 - - - - -", b"<0>1 -  - - - -", b"<0>1 - - - - - -extra",
    b'<0>1 - - - - - [x a="unterminated]', b'<0>1 - - - - - [x a=unquoted]',
    b'<0>1 - - - - - [x ="" ]', b"<0>1 - - - - - [" + b"x" * 33 + b"]",
    b'<0>1 - - - - - [x a b=""]', b"<0>1 - - - - - [x",
])
def test_IncompleteHeaderAndStructuredDataCannotYieldPartialRecords(payload):
    """Truncated names, values, delimiters and header tokens refuse completely."""

    with pytest.raises(records.SyslogDecodeError):
        Decode(payload)


@pytest.mark.parametrize(("framing", "payload", "document_digest"), [
    ("single", SECOND, "07aeb0558a67254255ff7a258f63291d087a7e76a5af4c2c2176e430f0dc7956"),
    ("lines", ORIGINAL, "5e10153502cea21ea16d6df7be01e71b7268e859dd428513b18b0890eaacb982"),
])
def test_ExistingSavedFramingsKeepCanonicalReplayBytes(framing, payload, document_digest):
    """Retained receipts from parser revision one still verify against their original digests."""

    document = records.ParseSavedSyslog(payload, expectedSha256=hashlib.sha256(payload).hexdigest(),
                                        framing=framing)
    assert hashlib.sha256(document).hexdigest() == document_digest, (
        "A framing extension changed the original canonical bytes of a revision-one receipt"
    )


def test_CountFramesPreservePhysicalCoordinatesAndArbitraryMessageOctets():
    """Adjacent length-prefixed records can share a physical line or contain embedded LF."""

    first = SECOND + b" a\r\nb\n\x00\xff"
    original = b"24 " + first + b"16 " + SECOND + b"16 " + SECOND
    document = Decode(original, "octet-counted")
    assert document["parser_version"] == "2", "The counted framing lost its parser provenance"
    items = document["records"]
    assert [(item["byte_offset"], item["byte_length"], item["line_number"]) for item in items] == [
        (3, 24, 1), (30, 16, 3), (49, 16, 3),
    ], "Counted framing confused wire bytes, physical lines and record ordinals"
    assert [item["length_prefix"] for item in items] == [
        {"byte_offset": 0, "byte_length": 3}, {"byte_offset": 27, "byte_length": 3},
        {"byte_offset": 46, "byte_length": 3},
    ], "Prefix spans must include the original count and its single separating space"
    assert items[0]["message"]["sha256"] == hashlib.sha256(b"a\r\nb\n\x00\xff").hexdigest() and (
        all(item["terminator"] is None for item in items)
    ), "Message bytes or terminator facts changed during octet-counted intake"


@pytest.mark.parametrize("tail", [
    b"0 ", b"016 " + SECOND, b"+16 " + SECOND, b"16\t" + SECOND, b"16", b"17 " + SECOND,
    b"16385 ", b"9" * 16000 + b" ", b"16  " + SECOND, b"16 " + b"x" * 16, b"\n",
])
def test_CountFramesRejectInvalidTailAtItsExactOriginalPrefix(tail):
    """A bad prefix, truncated payload or malformed RFC record invalidates the entire file."""

    original = b"16 " + SECOND + tail

    with pytest.raises(records.SyslogDecodeError) as caught:
        Decode(original, "octet-counted")

    assert (caught.value.recordIndex, caught.value.byteOffset) == (2, 19), (
        "A rejected frame must identify its one-based ordinal and original zero-based prefix"
    )


def test_CountFramesEnforceExactRecordSizeAndCountCeilings():
    """Message length excludes its decimal prefix and the retained original has a record cap."""

    message = SECOND + b" " + b"." * (16384 - len(SECOND) - 1)
    item = Decode(b"16384 " + message, "octet-counted")["records"][0]
    assert item["byte_length"] == 16384, "The finite message ceiling incorrectly counted framing"
    frame = b"16 " + SECOND
    assert len(Decode(frame * 256, "octet-counted")["records"]) == 256, (
        "The exact counted-record ceiling was refused"
    )

    with pytest.raises(records.SyslogDecodeError, match="record-limit") as caught:
        Decode(frame * 257, "octet-counted")

    assert (caught.value.recordIndex, caught.value.byteOffset) == (257, 4864), (
        "Count overrun must stop on the first unadmitted prefix"
    )
