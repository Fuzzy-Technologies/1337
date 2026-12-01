# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Offline origin classification of explicitly supplied HTTP Location metadata."""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv6Address

__all__ = ["ViewSavedRedirectPosture"]

_REDIRECT_STATUSES = frozenset((301, 302, 303, 307, 308))
_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_URI_LENGTH = 4096
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_URI_CHARACTERS = r"A-Za-z0-9._~!$&'()*+,;=:@%/-"
_PATH = re.compile(rf"[{_URI_CHARACTERS}]*")
_QUERY_OR_FRAGMENT = re.compile(rf"[?{_URI_CHARACTERS}]*")
_INVALID_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})|%(?:[01][0-9A-Fa-f]|7[fF]|5[cC])")
_AUTHORITY = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_IPV4_NUMBER = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)")


def ReferenceAuthority(value: str) -> tuple[str | None, str | None] | None:
    """Validate the bounded ASCII reference syntax outside the authority itself.

    Args:
        value: A complete absolute or relative reference.

    Returns:
        The optional scheme and authority of a valid reference, or None when
        its syntax is invalid or the input exceeds the supported bounds.
    """

    if type(value) is not str or not 1 <= len(value) <= _MAX_URI_LENGTH or not value.isascii() or (
        _INVALID_ESCAPE.search(value) is not None
    ):
        return None

    resource, _, fragment = value.partition("#")
    path, _, query = resource.partition("?")
    schemeMatch = _SCHEME.match(path)
    scheme = None
    authority = None

    if schemeMatch is not None:
        scheme = path[:schemeMatch.end() - 1].lower()
        path = path[schemeMatch.end():]

    if path.startswith("//"):
        authority, separator, remainder = path[2:].partition("/")
        path = separator + remainder

    elif scheme is None and ":" in path.partition("/")[0]:
        return None

    if _PATH.fullmatch(path) is None or _QUERY_OR_FRAGMENT.fullmatch(query) is None or (
        _QUERY_OR_FRAGMENT.fullmatch(fragment) is None
    ):
        return None

    return scheme, authority


def CanonicalHost(host: str) -> str | None:
    """Normalize strict IP literals or ASCII DNS labels without a resolver.

    Args:
        host: The isolated host from the authority grammar.

    Returns:
        A canonical host for comparison, or None for unsupported host syntax.
    """

    if host.startswith("["):
        try:
            return str(IPv6Address(host[1:-1]))

        except ValueError:
            return None

    canonicalHost = host.lower()
    labels = canonicalHost.split(".")

    # A-labels require an IDNA profile to establish the host's interpretation.
    if any(_DNS_LABEL.fullmatch(label) is None or label.startswith("xn--") for label in labels):
        return None

    if _IPV4_NUMBER.fullmatch(labels[-1]) is not None:
        # Numeric host endings can trigger different interpretations across URL parsers.
        try:
            return str(IPv4Address(host))

        except ValueError:
            return None

    return canonicalHost


def HttpOrigin(scheme: str | None, authority: str | None) -> tuple[str, str, int] | None:
    """Accept only explicit HTTP(S) origins with unambiguous authority syntax.

    Args:
        scheme: Normalized scheme of the absolute reference.
        authority: Its host and optional port.

    Returns:
        The normalized scheme, host and effective port, or None when the
        parts cannot establish a supported HTTP origin.
    """

    if scheme is None or scheme not in _DEFAULT_PORTS or authority is None:
        return None

    authorityMatch = _AUTHORITY.fullmatch(authority)

    if authorityMatch is None:
        return None

    hostText, portText = authorityMatch.groups()
    host = CanonicalHost(hostText)
    port = _DEFAULT_PORTS[scheme] if portText is None else int(portText)

    if host is None or not 1 <= port <= 65535:
        return None

    return scheme, host, port


def ClassifyLocation(sourceUrl: str, locationValue: str) -> str:
    """Compare origins only after validating both inputs' applicable syntax.

    Args:
        sourceUrl: Absolute source URL with a supported HTTP origin.
        locationValue: One saved URI reference from a Location field.

    Returns:
        A fixed origin classification, including an HTTPS downgrade or
        an unsupported source or destination reference.
    """

    sourceReference = ReferenceAuthority(sourceUrl)
    destinationReference = ReferenceAuthority(locationValue)

    if sourceReference is None or destinationReference is None:
        return "malformed_or_unsupported"

    sourceOrigin = HttpOrigin(*sourceReference)

    if sourceOrigin is None:
        return "malformed_or_unsupported"

    destinationScheme, destinationAuthority = destinationReference

    if destinationScheme is None and destinationAuthority is None:
        # Valid path, query and fragment references inherit the entire source origin.
        return "same_origin"

    destinationOrigin = HttpOrigin(destinationScheme or sourceOrigin[0], destinationAuthority)

    if destinationOrigin is None:
        return "malformed_or_unsupported"

    if sourceOrigin[0] == "https" and destinationOrigin[0] == "http":
        return "https_downgrade"

    return "same_origin" if sourceOrigin == destinationOrigin else "cross_origin"


def ViewSavedRedirectPosture(sourceUrl: str, status: int,
                             locationValues: tuple[str, ...]) -> dict[str, object]:
    """Classify one caller-supplied redirect response from its saved metadata.

    Each value represents one separately observed field occurrence. This pure
    interpreter establishes no source custody and performs no network or writes.

    Args:
        sourceUrl: Absolute HTTP(S) response URL, with at most 4096 ASCII characters.
            Authority accepts plain ASCII DNS names or strict IP literals.
        status: HTTP response status in the 100 to 599 range. Only 301, 302, 303,
            307 and 308 are assessed.
        locationValues: Exact tuple of Location field values. A single value must
            be a nonempty URI reference with at most 4096 ASCII characters.

    Returns:
        The field count and a fixed classification. A valid HTTPS-to-HTTP
        reference is reported as a downgrade before other origin comparisons.

    Raises:
        ValueError: The argument shape or status range is invalid.
    """

    if type(sourceUrl) is not str or type(status) is not int or not 100 <= status <= 599 or (
        type(locationValues) is not tuple
    ):
        raise ValueError("saved redirect metadata is invalid")

    locationCount = len(locationValues)

    if status not in _REDIRECT_STATUSES:
        classification = "not_redirect"

    elif locationCount == 0:
        classification = "absent"

    elif locationCount > 1:
        classification = "ambiguous"

    else:
        classification = ClassifyLocation(sourceUrl, locationValues[0])

    return {"classification": classification, "location_count": locationCount}
