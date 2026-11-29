# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Pure handwritten header grammar cases, not original receipts or scanner acceptance."""

import pytest

from fuzzy1337.native_response_headers import HeaderFieldAbsent, NativeResponseHeaderError
from fuzzy1337.web_redirect_posture import ViewSavedRedirectPosture

BASE = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 0\r\n"
SOURCE = "https://example.test/private/source?sample=source-marker"


@pytest.mark.parametrize("extra,absent", [
    (b"", True), (b"X-Content-Type-Options: nosniff\r\n", False),
    (b"x-content-type-options: nosniff\r\n", False),
    (b"X-CONTENT-TYPE-OPTIONS: nosniff\r\n", False),
    (b"X-Content-Type-Options-Description: nosniff\r\n", True),
    (b"X-Description: X-Content-Type-Options: nosniff\r\n", True),
])
def test_OnlyTheCompleteActualFieldNameDeterminesAbsence(extra, absent):
    """Header-name interpretation ignores similarly named fields and header-like value text."""

    assert HeaderFieldAbsent(BASE + extra + b"\r\n") is absent, (
        "The predicate must compare complete case-insensitive field names only."
    )


@pytest.mark.parametrize("raw", [
    b"", b"\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\nX: y\n\n",
    BASE + b"\r\nX-Content-Type-Options: nosniff", BASE + b"\r\nbody\r\n\r\n",
    b"HTTP/1.1 404 Missing\r\nX: value\r\n\r\n", BASE + b" folded\r\n\r\n",
    b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\n\r\n",
    BASE + b"X : value\r\n\r\n", BASE + b"X: \xff\r\n\r\n",
    BASE + b"Content-Type: duplicate\r\n\r\n", BASE + b"content-type: duplicate\r\n\r\n",
    BASE + b"X: " + b"x" * 4096 + b"\r\n\r\n", b"x" * 16385 + b"\r\n\r\n",
    BASE + b"".join(f"X{index}: value\r\n".encode() for index in range(63)) + b"\r\n",
    bytearray(BASE + b"\r\n"), None,
], ids=lambda value: f"header-{len(value)}" if value is not None else "none")
def test_UnadmittedHeaderGrammarCannotProduceAnAbsenceResult(raw):
    """Partial framing, body suffixes, duplicate names and resource overflow remain unassessed."""

    with pytest.raises(NativeResponseHeaderError, match="header section is unadmitted"):
        HeaderFieldAbsent(raw)


@pytest.mark.parametrize("status,values,classification", [
    (301, (), "absent"),
    (302, ("/next", "/next"), "ambiguous"),
    (303, ("/next", "https://other.test"), "ambiguous"),
    (307, ("?sample=destination-marker",), "same_origin"),
    (308, ("#destination-marker",), "same_origin"),
    (200, ("/next",), "not_redirect"),
    (300, ("/next",), "not_redirect"),
    (304, (), "not_redirect"),
])
def test_SavedRedirectUsesOnlyExplicitFieldOccurrencesAndDefinedStatuses(
    status, values, classification,
):
    """Report occurrence count and a fixed classification without releasing metadata values."""

    assert ViewSavedRedirectPosture(SOURCE, status, values) == {
        "classification": classification,
        "location_count": len(values),
    }, "The status and exact number of occurrences must determine whether a value is assessed."


@pytest.mark.parametrize("source,location,classification", [
    (SOURCE, "../next%20page?sample=destination-marker", "same_origin"),
    (SOURCE, "HTTPS://EXAMPLE.TEST:443/next", "same_origin"),
    (SOURCE, "//example.test:443/next", "same_origin"),
    (SOURCE, "//other.test/next", "cross_origin"),
    (SOURCE, "https://example.test:444/next", "cross_origin"),
    (SOURCE, "http://example.test/next", "https_downgrade"),
    (SOURCE, "http://other.test/next", "https_downgrade"),
    ("http://example.test:80/start", "https://example.test/next", "cross_origin"),
    ("http://192.0.2.1/start", "//192.0.2.1:80/next", "same_origin"),
    ("https://[2001:db8::1]/start", "//[2001:0DB8:0:0:0:0:0:1]/next", "same_origin"),
])
def test_SavedRedirectComparesCanonicalOriginsAndGivesDowngradePrecedence(
    source, location, classification,
):
    """Resolve only the origin relation using the effective scheme, host and port."""

    assert ViewSavedRedirectPosture(source, 302, (location,)) == {
        "classification": classification,
        "location_count": 1,
    }, "The report must use the canonical origin relation and release only approved fields."


@pytest.mark.parametrize("source,location", [
    ("/private/source", "/next"),
    ("https://sample-user@example.test/source", "/next"),
    (SOURCE, ""),
    (SOURCE, "/" + "x" * 4096),
    (SOURCE, " https://example.test/next"),
    (SOURCE, "/next\r\n"),
    (SOURCE, "./next\\archive"),
    (SOURCE, "/next%0a"),
    (SOURCE, "/next%5carchive"),
    (SOURCE, "/next%2"),
    (SOURCE, "https://example%2Etest/next"),
    (SOURCE, "https://sample-user@example.test/next"),
    (SOURCE, "https://example.test:65536/next"),
    (SOURCE, "https://example.test:/next"),
    (SOURCE, "https://[2001:db8:::1]/next"),
    (SOURCE, "//192.0.2.01/next"),
    (SOURCE, "//example.test./next"),
    (SOURCE, "//caf\u00e9.test/next"),
    (SOURCE, "//XN--CAF-DMA.test/next"),
    (SOURCE, "///example.test/next"),
    (SOURCE, "https:/next"),
    (SOURCE, "ftp://example.test/next"),
    (SOURCE, "1segment:two"),
])
def test_SavedRedirectLeavesUncertainSyntaxUnclassified(source, location):
    """Reject malformed or unsupported references without disclosing input in the result."""

    assert ViewSavedRedirectPosture(source, 302, (location,)) == {
        "classification": "malformed_or_unsupported",
        "location_count": 1,
    }, "An uncertain authority or URI reference must never produce an origin conclusion."


@pytest.mark.parametrize("source,status,values", [
    (None, 302, ("/next",)),
    (SOURCE, True, ("/next",)),
    (SOURCE, 600, ("/next",)),
    (SOURCE, 302, ["/next"]),
])
def test_SavedRedirectRejectsInvalidCallShapeWithFixedDiagnostic(source, status, values):
    """Distinguish invalid calls from observations and keep diagnostics free of input."""

    with pytest.raises(ValueError, match="^saved redirect metadata is invalid$"):
        ViewSavedRedirectPosture(source, status, values)
