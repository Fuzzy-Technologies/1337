# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Produce passive session-cookie and credential-form posture from supplied offline facts."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from html import unescape
from html.entities import html5
from typing import Literal, TypedDict

from fuzzy1337.captured_web import MAX_BODY_BYTES, MAX_MARKUP_TOKENS, MarkupEnd
from fuzzy1337.web_redirect_posture import HttpOrigin, ReferenceAuthority

_MAX_COOKIES = 128
_MAX_URL = 2048
MAX_SESSION_ROWS = 64
_MAX_PARAMETER_NAMES = 32
_ASCII_SPACE = "\t\n\f\r "
_COOKIE_FIELDS = frozenset({"secure", "http_only", "same_site", "applicability"})
_URL_FIELDS = frozenset({"query_parameter_names", "path_parameter_names", "applicability"})
_PARAMETER_NAME = re.compile(r"[A-Za-z0-9._~-]{1,64}")
_QUERY_SESSION_NAMES = frozenset({
    "sessionid", "session_id", "jsessionid", "phpsessid", "asp.net_sessionid",
})
_PATH_SESSION_NAMES = frozenset({"jsessionid"})
_TOKEN_FIELD_NAMES = frozenset({"csrf_token", "_csrf", "csrfmiddlewaretoken",
                                "__RequestVerificationToken"})
_INVALID_URL_FACTS = "session URL facts are outside the redacted parameter-name profile"
_SAME_SITE = ("strict", "lax", "none", "omitted", "invalid", "unknown")
_APPLICABILITY = ("applicable", "expired", "unrelated", "unknown")
_TAG = re.compile(r"<(/?)([a-z][a-z0-9:-]*)(?=[\t\n\f\r />])(.*)>\Z",
                  re.IGNORECASE | re.ASCII | re.DOTALL)
_ATTRIBUTE = re.compile(
    r"""[\t\n\f\r ]+([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:[\t\n\f\r ]*=[\t\n\f\r ]*"""
    r"""(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r "'=<>`]+)))?"""
)
_RAW_CLOSE = {
    tag: re.compile(r"</" + tag + r"(?=[\t\n\f\r />])", re.IGNORECASE | re.ASCII)
    for tag in ("script", "style", "title", "textarea", "xmp", "iframe",
                "noembed", "noframes", "noscript")
}
_UNSUPPORTED_CONTEXTS = frozenset({
    "template", "noscript", "select", "datalist", "svg", "math", "table", "frameset", "plaintext",
})
_OVERRIDES = frozenset({"formaction", "formmethod", "formenctype", "formtarget", "formnovalidate"})
_VALUE_FIELDS = frozenset({"action", "href", "method", "type"})
_PRESENCE_FIELDS = _OVERRIDES | {"disabled", "form", "http-equiv", "target"}
_SCRIPT_URL = re.compile(r"^javascript:", re.IGNORECASE | re.ASCII)
_REFERENCE = re.compile(
    r"&(?:#[xX][0-9a-fA-F]+;|#[0-9]+;|[A-Za-z][A-Za-z0-9]*(?:;|=)|(?=[#A-Za-z]))"
)
_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "image", "img", "input",
    "keygen", "link", "meta", "param", "source", "track", "wbr",
})
__all__ = ["AssessSessionCookiePosture", "AssessCredentialFormPosture"]


class PostureRow(TypedDict):
    """One redacted observation row in the caller's original input or source order."""

    position: int
    status: Literal["assessed", "expired", "unrelated", "unknown"]
    observations: list[str]


class CookiePosture(TypedDict):
    """Policy observations for the individually selected, pre-redacted cookie facts."""

    cookies: list[PostureRow]


class FormPosture(TypedDict):
    """Document assessment status and supported source-position observations."""

    status: Literal["assessed", "unknown", "not-applicable"]
    forms: list[PostureRow]


def AssessSessionCookiePosture(cookieFacts: object) -> CookiePosture:
    """Assess explicit flag omissions and SameSite policy on selected session cookies.

    Args:
        cookieFacts: A list of at most 128 pre-redacted objects. Each contains only
            secure and http_only (true, false or null), same_site (strict, lax, none,
            omitted, invalid or unknown), and applicability (applicable, expired, unrelated
            or unknown). Unrelated denotes a known non-session purpose.

    Returns:
        One position-only row per selected cookie. Expired, unrelated and applicability-unknown
        rows have no observations. For applicable cookies, SameSite=None with an explicitly
        absent Secure flag is reported alongside the flag omission. Unknown attributes keep
        the row unknown while preserving any independently observable policy facts.

    Raises:
        ValueError: The supplied facts do not match the closed, bounded attribute contract.
    """

    if type(cookieFacts) is not list or len(cookieFacts) > _MAX_COOKIES:
        raise ValueError("session cookie facts must be a bounded list")

    rows: list[PostureRow] = []

    for position, facts in enumerate(cookieFacts, start=1):
        if type(facts) is not dict or len(facts) != len(_COOKIE_FIELDS) or (
            any(type(key) is not str for key in facts) or facts.keys() != _COOKIE_FIELDS
        ):
            raise ValueError("session cookie fact fields are outside the attribute profile")

        secure, httpOnly = facts["secure"], facts["http_only"]
        sameSite, applicability = facts["same_site"], facts["applicability"]

        if (secure is not None and type(secure) is not bool) or (
            httpOnly is not None and type(httpOnly) is not bool
        ) or (type(sameSite) is not str or sameSite not in _SAME_SITE) or (
            type(applicability) is not str or applicability not in _APPLICABILITY
        ):
            raise ValueError("session cookie fact values are outside the attribute profile")

        row: PostureRow = {"position": position, "status": "unknown", "observations": []}
        rows.append(row)

        if applicability == "expired":
            row["status"] = "expired"

        elif applicability == "unrelated":
            row["status"] = "unrelated"

        if applicability != "applicable":
            continue

        if secure is not None and httpOnly is not None and sameSite != "unknown":
            row["status"] = "assessed"

        if secure is False:
            row["observations"].append("missing-secure")

            if sameSite == "none":
                row["observations"].append("same-site-none-without-secure")

        if httpOnly is False:
            row["observations"].append("missing-http-only")

        if sameSite == "omitted":
            row["observations"].append("missing-explicit-same-site")

        if sameSite == "invalid":
            row["observations"].append("invalid-same-site")

    return {"cookies": rows}


def SessionNamePresent(value: object, accepted: frozenset[str]) -> bool | None:
    """Reduce a supplied parameter-name list to presence or unknown.

    Args:
        value: Pre-redacted parameter names, or None for an unknown URL portion.
        accepted: Lowercase names recognized by the selected posture profile.

    Returns:
        Whether a recognized name is present, or None when the input is unknown.

    Raises:
        ValueError: The supplied names exceed the profile or its limits.
    """

    if value is None:
        return None

    if type(value) is not list or len(value) > _MAX_PARAMETER_NAMES:
        raise ValueError(_INVALID_URL_FACTS)

    present = False

    for name in value:
        if type(name) is not str or _PARAMETER_NAME.fullmatch(name) is None:
            raise ValueError(_INVALID_URL_FACTS)

        present = present or name.lower() in accepted

    return present


def AssessSessionUrlPosture(facts: object) -> dict[str, object]:
    """Classify session parameter-name presence from redacted URL observations.

    Args:
        facts: Rows with pre-redacted name lists and a declared applicability state.

    Returns:
        Input-ordered positions, statuses, and fixed observation codes.

    Raises:
        ValueError: The rows do not meet the offline session URL profile.
    """

    if type(facts) is not list or not 1 <= len(facts) <= MAX_SESSION_ROWS:
        raise ValueError(_INVALID_URL_FACTS)

    rows: list[PostureRow] = []

    for position, row in enumerate(facts, 1):
        if type(row) is not dict or row.keys() != _URL_FIELDS:
            raise ValueError(_INVALID_URL_FACTS)

        applicability = row["applicability"]

        if type(applicability) is not str or applicability not in _APPLICABILITY:
            raise ValueError(_INVALID_URL_FACTS)

        query = SessionNamePresent(row["query_parameter_names"], _QUERY_SESSION_NAMES)
        path = SessionNamePresent(row["path_parameter_names"], _PATH_SESSION_NAMES)
        result: PostureRow = {"position": position, "status": "unknown", "observations": []}

        if applicability == "applicable":
            if query is not None and path is not None:
                result["status"] = "assessed"

            if query:
                result["observations"].append("session-parameter-in-query")

            if path:
                result["observations"].append("session-parameter-in-path")

        elif applicability == "expired":
            result["status"] = "expired"

        elif applicability == "unrelated":
            result["status"] = "unrelated"

        rows.append(result)

    return {"urls": rows}


def PostureUrlOrigin(
    value: str, documentOrigin: tuple[str, str, int] | None = None,
) -> tuple[str, str, int] | None:
    """Reduce an ordinary URL reference to its normalized HTTP(S) origin.

    Args:
        value: A supplied locator or action reference up to 2048 ASCII characters.
        documentOrigin: Known origin for a default or relative action. Omit it when an
            explicit absolute document locator is required.

    Returns:
        The scheme, canonical host and effective port, or None for unsupported or
        ambiguous references.
    """

    if not value:
        return documentOrigin

    if len(value) > _MAX_URL or "'" in value:
        return None

    reference = ReferenceAuthority(value)

    if reference is None:
        return None

    scheme, authority = reference

    if scheme is None and authority is None:
        return documentOrigin

    if scheme is None and documentOrigin is not None:
        scheme = documentOrigin[0]

    return HttpOrigin(scheme, authority)


def PostureAttributeValue(value: str) -> str | None:
    """Decode only exact printable ASCII references within relevant attributes.

    Args:
        value: Raw attribute text from one already bounded markup token.

    Returns:
        One decoded value or None for an unsupported or ambiguous reference.
    """

    parts: list[str] = []
    cursor = 0

    for match in _REFERENCE.finditer(value):
        reference = match[0]

        # Attribute-state legacy references before equals remain literal.
        if reference.endswith("="):
            continue

        if not reference.endswith(";"):
            return None

        decoded = unescape(reference) if reference.startswith("&#") else html5.get(reference[1:])

        if not decoded or any(not 32 <= ord(character) <= 126 for character in decoded):
            return None

        parts.extend((value[cursor:match.start()], decoded))
        cursor = match.end()

    parts.append(value[cursor:])

    return "".join(parts)


def PostureAttributes(tail: str) -> tuple[dict[str, str | None], bool]:
    """Parse a bounded start token and retain only supported attribute facts.

    Args:
        tail: Complete bounded markup between a start tag name and its final delimiter.

    Returns:
        Attributes of interest and whether the token uses self-closing syntax.

    Raises:
        ValueError: The token has duplicate attributes or unsupported attribute grammar.
    """

    attributes: dict[str, str | None] = {}
    seen: set[str] = set()
    position = 0

    while True:
        attribute = _ATTRIBUTE.match(tail, position)

        if attribute is None:
            break

        name = attribute[1].lower()

        if name in seen:
            raise ValueError("credential form source contains duplicate attributes")

        value = next((item for item in attribute.groups()[1:] if item is not None), "")
        seen.add(name)
        position = attribute.end()

        if name in _VALUE_FIELDS:
            attributes[name] = PostureAttributeValue(value)

        elif name == "name":
            decoded = PostureAttributeValue(value)
            attributes[name] = (
                "recognized-token" if decoded in _TOKEN_FIELD_NAMES else decoded and "present"
            )

        elif name in _PRESENCE_FIELDS or name.startswith("on"):
            attributes[name] = ""

    trailer = tail[position:].strip(_ASCII_SPACE)

    if trailer not in {"", "/"}:
        raise ValueError("credential form source contains unsupported attributes")

    return attributes, trailer == "/"


def PostureMarkup(html: str) -> Iterator[tuple[str, bool, dict[str, str | None], bool]]:
    """Yield strict lexical tokens with comments and common raw-text contents suppressed.

    Args:
        html: The complete UTF-8-bounded HTML source.

    Yields:
        Tag name, end-tag status, reduced attributes and self-closing status.

    Raises:
        ValueError: Source markup is unsupported, incomplete or exceeds the token budget.
    """

    position = 0
    tokens = 0
    rawTag: str | None = None

    while position < len(html):
        if rawTag is None:
            start = html.find("<", position)

        else:
            match = _RAW_CLOSE[rawTag].search(html, position)

            if match is None:
                raise ValueError("credential form source has unclosed raw text")

            start = match.start()

            if rawTag == "script" and html.find("<!--", position, start) >= 0:
                raise ValueError("credential form source contains ambiguous script text")

            rawTag = None

        if start < 0:
            break

        end = MarkupEnd(html, start)
        token = html[start:end]
        position = end
        tokens += 1

        if tokens > MAX_MARKUP_TOKENS:
            raise ValueError("credential form source exceeds the markup budget")

        if token.startswith("<!--"):
            comment = token[4:-3]

            if "--" in comment or comment.startswith(">") or comment.endswith("-"):
                raise ValueError("credential form source contains ambiguous comments")

            continue

        if token.lower() == "<!doctype html>":
            continue

        parsed = _TAG.fullmatch(token)

        if parsed is None:
            raise ValueError("credential form source contains unsupported markup")

        tag, tail = parsed[2].lower(), parsed[3]

        if parsed[1]:
            if tail.strip(_ASCII_SPACE):
                raise ValueError("credential form source contains an ambiguous close tag")

            yield tag, True, {}, False
            continue

        attributes, selfClosing = PostureAttributes(tail)
        rawTag = tag if tag in _RAW_CLOSE else None

        yield tag, False, attributes, selfClosing

    if rawTag is not None:
        raise ValueError("credential form source has unclosed raw text")


@dataclass(slots=True)
class CredentialFormFacts:
    """Keep a source position and reduced submission and control facts for one static form."""

    position: int
    origin: tuple[str, str, int] | None
    method: str | None
    unknown: bool
    hasPassword: bool = False
    hasNamedPassword: bool = False
    hasTokenName: bool = False
    hasUnknownTokenName: bool = False


def CollectCredentialForms(
    html: str, documentOrigin: tuple[str, str, int], *, allForms: bool = False,
) -> tuple[list[CredentialFormFacts], bool]:
    """Collect supported lexical form ownership and detect unresolved submission context.

    Args:
        html: The complete UTF-8-bounded HTML source.
        documentOrigin: Normalized explicit HTTP(S) origin for this document.
        allForms: Include forms without password controls for session-form review.

    Returns:
        Supported credential-form facts and a document-wide ambiguity flag.

    Raises:
        ValueError: Unsupported markup or inconsistent boundaries prevent form attribution.
    """

    forms: list[CredentialFormFacts] = []
    activeForm: CredentialFormFacts | None = None
    opaque: list[str] = []
    descendants: list[str] = []
    position = 0
    unknown = False

    for tag, closing, attributes, selfClosing in PostureMarkup(html):
        if tag == "plaintext":
            raise ValueError("credential form source uses an unsupported text context")

        if tag in _UNSUPPORTED_CONTEXTS:
            unknown = True

            if closing and opaque and opaque[-1] == tag:
                opaque.pop()

            if not closing and not (selfClosing and tag in {"svg", "math"}):
                opaque.append(tag)

            continue

        if opaque:
            continue

        href = attributes.get("href", "")

        if not closing and (tag in {"base", "script", "iframe", "object", "embed"} or any(
            name.startswith("on") for name in attributes
        ) or (tag == "meta" and "http-equiv" in attributes) or href is None or (
            _SCRIPT_URL.match(re.sub(r"[\t\n\r]", "", href).lstrip(_ASCII_SPACE))
        )):
            unknown = True

        if tag == "form":
            if closing and activeForm is not None:
                if descendants:
                    raise ValueError("credential form source closes across open descendants")

                if allForms or activeForm.hasPassword:
                    forms.append(activeForm)

                activeForm = None
                continue

            if closing or activeForm is not None or selfClosing:
                raise ValueError("credential form source has ambiguous form boundaries")

            position += 1
            action = attributes.get("action", "")
            method = attributes.get("method", "get")
            activeForm = CredentialFormFacts(
                position,
                PostureUrlOrigin(action.strip(_ASCII_SPACE), documentOrigin)
                if action is not None else None,
                method.lower() if method is not None else None,
                "target" in attributes,
            )
            continue

        if activeForm is not None and tag not in _VOID_TAGS:
            if closing:
                if not descendants or descendants[-1] != tag:
                    raise ValueError("credential form source has ambiguous descendant boundaries")

                descendants.pop()

            else:
                descendants.append(tag)

        if closing:
            continue

        if tag == "fieldset" and "disabled" in attributes:
            unknown = True

        if tag not in {"input", "button"}:
            continue

        if "form" in attributes:
            unknown = True
            continue

        if activeForm is None:
            continue

        if _OVERRIDES.intersection(attributes):
            activeForm.unknown = True

        if tag != "input":
            continue

        controlType = attributes.get("type", "")

        if controlType is None:
            unknown = True

        elif controlType.lower() == "hidden" and "disabled" not in attributes:
            name = attributes.get("name", "")
            activeForm.hasTokenName |= name == "recognized-token"
            activeForm.hasUnknownTokenName |= name is None

        elif controlType.lower() == "password":
            activeForm.hasPassword = True
            activeForm.hasNamedPassword |= "disabled" not in attributes and bool(
                attributes.get("name")
            )

    if activeForm is not None or opaque:
        raise ValueError("credential form source has unclosed form or context boundaries")

    return forms, unknown


def ReadStaticForms(
    documentUrl: str, html: str, *, allForms: bool,
) -> tuple[tuple[str, str, int], list[CredentialFormFacts], bool]:
    """Read bounded static forms and indicate ambiguity in document-wide ownership.

    Args:
        documentUrl: Absolute HTTP(S) document locator from the selected observation.
        html: Complete bounded HTML supplied for this offline review.
        allForms: Include forms without password controls.

    Returns:
        Document origin, ordered forms and an ambiguity flag.

    Raises:
        ValueError: The URL or source text is outside the profile.
    """

    documentOrigin = PostureUrlOrigin(documentUrl) if type(documentUrl) is str else None

    if documentOrigin is None:
        raise ValueError("credential form posture requires an ordinary HTTP(S) document URL")

    if type(html) is not str or len(html) > MAX_BODY_BYTES:
        raise ValueError("credential form source must be bounded UTF-8 text")

    try:
        valid = len(html.encode("utf-8")) <= MAX_BODY_BYTES

    except UnicodeError:
        valid = False

    if not valid:
        raise ValueError("credential form source must be bounded UTF-8 text")

    if "\x00" in html or html.startswith("\ufeff"):
        return documentOrigin, [], True

    try:
        forms, documentUnknown = CollectCredentialForms(html, documentOrigin, allForms=allForms)

    except ValueError:
        return documentOrigin, [], True

    return documentOrigin, forms, documentUnknown


def AssessCredentialFormPosture(documentUrl: str, html: str) -> FormPosture:
    """Read credential form posture from complete operator-supplied static HTML.

    Args:
        documentUrl: Explicit ordinary absolute HTTP(S) document locator, kept in memory.
        html: Complete UTF-8 HTML text up to 262144 bytes, with sensitive values removed
            before use. Only bounded lexical markup and ordinary form defaults are supported.

    Returns:
        One-based source positions among supported form start tags and fixed observations for
        forms with password inputs. Submission observations describe declared markup,
        including changes of normalized HTTP(S) origin for supported named password forms.
        Unknown covers unresolved or unsupported markup, behavior or control association.

    Raises:
        ValueError: The explicit URL or document text is malformed or outside the input bounds.
    """

    documentOrigin, forms, documentUnknown = ReadStaticForms(documentUrl, html, allForms=False)

    rows: list[PostureRow] = []
    anyUnknown = documentUnknown

    for form in forms:
        submissionOrigin = form.origin
        observations = ["http-document"] if documentOrigin[0] == "http" else []
        status: Literal["assessed", "unknown"]

        if documentUnknown or form.unknown or not form.hasNamedPassword or (
            submissionOrigin is None or form.method not in {"get", "post"}
        ):
            status = "unknown"
            anyUnknown = True

        else:
            status = "assessed"

            if submissionOrigin[0] == "http":
                observations.append("http-submit")

            if form.method == "get":
                observations.append("password-in-get")

            if submissionOrigin != documentOrigin:
                observations.append("cross-origin-submit")

        rows.append({
            "position": form.position, "status": status, "observations": observations,
        })

    return {"status": "unknown" if anyUnknown else "assessed", "forms": rows}


def AssessSessionFormPosture(documentUrl: str, html: str, contexts: object) -> FormPosture:
    """Check selected static POST forms for a recognized, enabled hidden field name.

    Args:
        documentUrl: Explicit HTTP(S) source URL used for destination resolution.
        html: Complete operator-supplied static HTML.
        contexts: One context per source form in document order. Each is applicable,
            expired, unrelated, or unknown. Context is supplied, never authenticated here.

    Returns:
        Redacted posture rows. Field values and supplied names are never retained.
        Only an applicable, supported same-origin HTTPS POST can be assessed.

    Raises:
        ValueError: The source or supplied context list is outside the bounded profile.
    """

    if type(contexts) is not list or len(contexts) > MAX_SESSION_ROWS or any(
        type(item) is not str or item not in _APPLICABILITY for item in contexts
    ):
        raise ValueError("session form context is outside the supported profile")

    origin, forms, ambiguous = ReadStaticForms(documentUrl, html, allForms=True)

    if ambiguous:
        return {"status": "unknown", "forms": []}

    if len(forms) != len(contexts):
        raise ValueError("session form context must match each source form")

    rows: list[PostureRow] = []
    complete = True

    for form, context in zip(forms, contexts, strict=True):
        row: PostureRow = {"position": form.position, "status": "unknown", "observations": []}
        rows.append(row)

        if context in ("expired", "unrelated"):
            row["status"] = "expired" if context == "expired" else "unrelated"

        elif context == "applicable" and not form.unknown and form.method == "post" and (
            origin[0] == "https" and form.origin == origin
        ) and (form.hasTokenName or not form.hasUnknownTokenName):
            row["status"] = "assessed"

            if not form.hasTokenName:
                row["observations"].append("no-recognized-hidden-token-field")

        else:
            complete = False

    if not complete:
        return {"status": "unknown", "forms": rows}

    eligible = any(row["status"] == "assessed" for row in rows)

    return {"status": "assessed" if eligible else "not-applicable", "forms": rows}
