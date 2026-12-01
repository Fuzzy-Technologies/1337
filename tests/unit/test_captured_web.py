# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Hostile static source, resource, URI and copied-output admission regressions."""

from __future__ import annotations

import json

import pytest

from fuzzy1337.web_session_posture import (
    AssessCredentialFormPosture,
    AssessSessionCookiePosture,
)


def test_SessionCookiePostureConsumesSelectedAttributeFactsInOrder():
    """Keep observable policy omissions separate from incomplete and expired applicability."""

    facts = [
        {"secure": False, "http_only": False, "same_site": "omitted",
         "applicability": "applicable"},
        {"secure": True, "http_only": True, "same_site": "lax", "applicability": "applicable"},
        {"secure": None, "http_only": False, "same_site": "unknown", "applicability": "applicable"},
        {"secure": False, "http_only": False, "same_site": "omitted", "applicability": "expired"},
        {"secure": False, "http_only": True, "same_site": "invalid", "applicability": "unknown"},
        {"secure": True, "http_only": None, "same_site": "invalid", "applicability": "applicable"},
        {"secure": None, "http_only": True, "same_site": "none", "applicability": "applicable"},
        {"secure": True, "http_only": True, "same_site": "unknown", "applicability": "applicable"},
        {"secure": True, "http_only": True, "same_site": "strict", "applicability": "applicable"},
    ]
    assert AssessSessionCookiePosture(facts) == {"cookies": [
        {"position": 1, "status": "assessed", "observations": [
            "missing-secure", "missing-http-only", "missing-explicit-same-site",
        ]},
        {"position": 2, "status": "assessed", "observations": []},
        {"position": 3, "status": "unknown", "observations": ["missing-http-only"]},
        {"position": 4, "status": "expired", "observations": []},
        {"position": 5, "status": "unknown", "observations": []},
        {"position": 6, "status": "unknown", "observations": ["invalid-same-site"]},
        {"position": 7, "status": "unknown", "observations": []},
        {"position": 8, "status": "unknown", "observations": []},
        {"position": 9, "status": "assessed", "observations": []},
    ]}, "Cookie selection order, applicability or independent attribute omissions changed"
    assert AssessSessionCookiePosture([]) == {"cookies": []}, "Empty selection produced rows"


@pytest.mark.parametrize("field,value", [
    ("secure", 0), ("http_only", "true"), ("same_site", []), ("same_site", "private-marker"),
    ("applicability", True), ("applicability", "private-marker"), ("name", "private-marker"),
    ("value", "private-marker"), ("set-cookie", "private-marker"),
])
def test_SessionCookiePostureRefusesCoercionAndFreeTextFields(field, value):
    """Reject input outside the attribute vocabulary with fixed error text."""

    facts = {"secure": True, "http_only": True, "same_site": "strict",
             "applicability": "applicable"}

    with pytest.raises(ValueError, match="outside the attribute profile") as error:
        AssessSessionCookiePosture([facts, {**facts, field: value}])

    assert "private-marker" not in str(error.value), "Refusal echoed caller text"


def test_SessionCookiePostureBoundsAndClosesTheFactsContainer():
    """A batch admits only a bounded list of exact, complete fact objects."""

    facts = {"secure": True, "http_only": True, "same_site": "strict",
             "applicability": "applicable"}
    assert len(AssessSessionCookiePosture([facts] * 128)["cookies"]) == 128, "Limit is inclusive"

    for value in ((facts,), "Cookie: synthetic", [facts] * 129, [None], [{}], [
        {"secure": True, "http_only": False, "same_site": "none", "extra": "synthetic"},
    ], [
        {"secure": True, "http_only": False, "same_site": "none", 1: "applicable"},
    ]):
        with pytest.raises(ValueError):
            AssessSessionCookiePosture(value)


def test_CredentialFormPostureReportsOnlyRedactedSourcePositionsAndPolicyFacts():
    """Defaults, relative actions and absolute actions differ without retaining locators."""

    url = "http://offline.example.test/private-path?source=private-marker"
    html = """<!DOCTYPE html><html><head>
    <title><form><input name="fake" type=password></form></title></head><body>
    <!-- <form><input type=password></form> -->
    <form id="private-first"><textarea><input type=password></textarea><input type=text></form>
    <form method="POST" action="HTTPS://forms.example.test/private-action?test=private-marker">
      <INPUT TYPE="Passwor&#100;" name='private-field' value='private-placeholder'>
      <input type=hidden name=private-hidden value=private-placeholder>
    </form>
    <form action="/private-action?test=private-marker"><input type=password name=secret></form>
    <form method=post><input type=password name=secret /></form>
    </body></html>"""
    result = AssessCredentialFormPosture(url, html)
    assert result == {
        "status": "assessed",
        "forms": [
            {"position": 2, "status": "assessed", "observations": [
                "http-document", "cross-origin-submit",
            ]},
            {"position": 3, "status": "assessed", "observations": [
                "http-document", "http-submit", "password-in-get",
            ]},
            {"position": 4, "status": "assessed", "observations": ["http-document", "http-submit"]},
        ],
    }, "Unexpected document or submission scheme, origin, method or form position"

    for marker in ("private-", "example.test", "secret", "fake"):
        assert marker not in json.dumps(result), "Output retained source text"


@pytest.mark.parametrize("action,observations", [
    ("//forms.example.test:443/submit", ["cross-origin-submit"]), ("?source=sample", []),
    ("#sample", []), ("../submit", []), ("", []),
    ("HTTPS://EXAMPLE.TEST:443/submit", []), ("//example.test/submit", []),
    ("https://example.test:444/submit", ["cross-origin-submit"]),
    ("https://[2001:db8::1]:443/submit", ["cross-origin-submit"]),
    ("http&#58;//example.test:443/submit", ["http-submit", "cross-origin-submit"]),
    ("http://forms.example.test:8080/submit", ["http-submit", "cross-origin-submit"]),
    ("ftp://forms.example.test/submit", None), ("https:submit", None),
    ("https:///submit", None), ("///submit", None), (":broken", None),
    ("https://example.test:too-long", None), ("/{{dynamic}}", None),
    ("https://[2001:db8::1]suffix", None), ("https://[2001:db8::1%25test]", None),
    ("https://invalid_host/submit", None), ("https://user@example.test/submit", None),
    ("https://example.test:/submit", None), ("/bad%escape", None), ("/bad&#9;tab", None),
    ("ht&#1;tp://forms.example.test/submit", None), ("/submit&#x7f;", None),
    ("https://127.1/submit", None), ("http://0177.0.0.1/submit", None),
    ("//0x7f000001/submit", None), ("//example.42/submit", None),
    ("http://127.0.0.1/submit", ["http-submit", "cross-origin-submit"]),
    ("//127.0.0.1/submit", ["cross-origin-submit"]),
    ("/submit?q=one&amp;other=two", []), ("/submit?q=one&copy=two", []),
    ("/submit?q=one&notrecognized;", None), ("/submit?q=one&copy", None),
])
def test_CredentialFormPostureRequiresAnOrdinaryDeterminateAction(
    action: str, observations: list[str] | None,
) -> None:
    """Classify the origin only for supported absolute or relative actions."""

    result = AssessCredentialFormPosture(
        "https://example.test/login",
        f'<form method=post action="{action}"><input name=synthetic type=password></form>',
    )
    status = "unknown" if observations is None else "assessed"
    assert result == {
        "status": status,
        "forms": [{"position": 1, "status": status, "observations": observations or []}],
    }, "Action scheme, origin or refusal drifted from the declared URL profile"


def test_CredentialFormPostureNormalizesIpOriginsAndInheritsRelativePorts() -> None:
    """Normalize IPv6 aliases while preserving the full origin for default and path actions."""

    url = "https://[2001:db8::1]:8443/login"
    html = """
    <form method=post action="https://[2001:0DB8:0:0:0:0:0:1]:8443/submit">
      <input name=synthetic type=password>
    </form>
    <form method=post action="//[2001:db8::1]/submit"><input name=synthetic type=password></form>
    <form method=post action="/submit"><input name=synthetic type=password></form>
    <form method=post><input name=synthetic type=password></form>
    """
    assert AssessCredentialFormPosture(url, html) == {"status": "assessed", "forms": [
        {"position": 1, "status": "assessed", "observations": []},
        {"position": 2, "status": "assessed", "observations": ["cross-origin-submit"]},
        {"position": 3, "status": "assessed", "observations": []},
        {"position": 4, "status": "assessed", "observations": []},
    ]}, "A network-path action applies the scheme's default port, while relative paths inherit"


@pytest.mark.parametrize("prefix,suffix,control", [
    ("<base>", "", "<input name=synthetic type=password>"),
    ("", '<base href="https://example.test/">', "<input name=synthetic type=password>"),
    ('<script src="/synthetic"></script>', "", "<input name=synthetic type=password>"),
    ("", '<a href="java&#9;script:">sample</a>', "<input name=synthetic type=password>"),
    ("<iframe></iframe>", "", "<input name=synthetic type=password>"),
    ("<div onkeydown=example></div>", "", "<input name=synthetic type=password>"),
    ("<meta http-equiv=example>", "", "<input name=synthetic type=password>"),
    ("", "<button form=example>sample</button>", "<input name=synthetic type=password>"),
    ("", "", "<fieldset disabled><input name=synthetic type=password></fieldset>"),
    ("", "", "<input name=synthetic type=password disabled>"),
    ("", "", "<input type=password>"),
    ("", "", '<input type=password name="">'),
    ("", "", "<input name=synthetic type=password><button formaction=/other>submit</button>"),
    ("", "", "<input name=synthetic type=password><input type=submit formmethod=post>"),
    ("<noscript><form><input type=password></form></noscript>", "",
     "<input name=synthetic type=password>"),
    ("<svg/><template><form><input type=password></form></template>", "",
     "<input name=synthetic type=password>"),
])
def test_CredentialFormPostureRemainsUnknownWithAmbiguity(prefix, suffix, control):
    """Retain the supplied HTTP document fact while suppressing uncertain submission facts."""

    form = '<form action="http://forms.example.test/submit">' + control + "</form>"
    result = AssessCredentialFormPosture(
        "http://example.test/login", prefix + form + suffix,
    )
    assert result == {
        "status": "unknown",
        "forms": [{"position": 1, "status": "unknown", "observations": ["http-document"]}],
    }, "Unresolved behavior produced a submission observation"


def test_CredentialFormPosturePreservesIndependentUnambiguousForms():
    """Keep a known regular form intact when explicitly unsupported form defaults follow it."""

    result = AssessCredentialFormPosture(
        "https://example.test/login",
        "<form action='//forms.example.test/submit'><input name=a type=password></form>"
        "<form method=dialog action='//forms.example.test/submit'>"
        "<input name=b type=password></form>"
        "<form target=other><input name=c type=password></form>"
        "<form method=p&#1;ost><input name=d type=password></form>"
        "<form method=g&#x7f;et><input name=e type=password></form>"
        "<form method=post><input name='&#1;' type=password></form>",
    )
    assert result == {"status": "unknown", "forms": [
        {"position": 1, "status": "assessed", "observations": [
            "password-in-get", "cross-origin-submit",
        ]},
        {"position": 2, "status": "unknown", "observations": []},
        {"position": 3, "status": "unknown", "observations": []},
        {"position": 4, "status": "unknown", "observations": []},
        {"position": 5, "status": "unknown", "observations": []},
        {"position": 6, "status": "unknown", "observations": []},
    ]}, "Form-local uncertainty changed another independently assessable form"


@pytest.mark.parametrize("html", [
    '<form><input type=password form=other name=synthetic></form>',
    '<form><input type=passw&#1;ord name=synthetic></form>',
    '<form><input type=passwor&#100 name=synthetic></form>',
    '<form><div></form><input type=password name=synthetic></div>',
    '<form><div></span><input type=password name=synthetic></form>',
    '<input type=password form=remote name=synthetic>',
    '<form><input type=password TYPE=text name=synthetic></form>',
    '<form><input type=password name="unclosed></form>',
    '<form><input type=password name=synthetic>', '</form>',
    '<form><form><input type=password name=synthetic></form></form>',
    '<form/><input name=synthetic type=password></form>',
    '<form><input name=synthetic type=password></form junk>',
    '<form><input name=synthetic type=password></form><script>',
    '<form><input name=synthetic type=password></form><script>ordinary',
    '<script><!--<script></script><form><input name=synthetic type=password></form></script>',
    '<script></script junk>',
    '<script></script><plaintext><form><input type=password></form>',
    '<form><input name=synthetic type=password></form><template>',
    '<div foo=></div>', '<!-- malformed', '<!--> malformed -->',
    '<!-- malformed --!> trailing -->', '<!-- malformed --->',
    '<!ENTITY synthetic "value">', '<form><input type=password></form>\x00',
    '\ufeff<form><input type=password></form>',
    '<div attr="' + "x" * 4096 + '"></div>', '<br>' * 8193,
])
def test_MalformedOrAmbiguousSavedMarkupHasNoSupportedPasswordPositions(html):
    """Report unknown without constructing form ownership from unsupported markup."""

    assert AssessCredentialFormPosture("https://example.test/", html) == {
        "status": "unknown", "forms": [],
    }, "Ambiguous or incomplete markup produced an assessed form"


@pytest.mark.parametrize("url", [
    None, "", "//example.test/", "https:/example.test/", "/login",
    "https://private-marker@example.test/", "https://example.test/private marker",
    "https://example.test/private-marker" + "x" * 2048, "http://.", "http://-",
    "https://example.test:65536/", "http://example.test/\\ambiguous", "http://[oops]/",
    "http://127.1/", "https://0177.0.0.1/", "http://example.42/",
])
def test_CredentialFormPostureRejectsNonordinaryExplicitDocumentLocators(url):
    """Refuse an unknown document scheme before interpreting any credential controls."""

    with pytest.raises(ValueError, match="ordinary HTTP") as error:
        AssessCredentialFormPosture(url, "")

    assert "private-marker" not in str(error.value), "Refusal echoed caller text"


def test_CredentialFormPostureUsesItsCompleteBoundedUtf8Input():
    """Observe exact byte admission and distinguish empty HTML from an unsupported document."""

    url = "https://example.test/"
    assert AssessCredentialFormPosture(url, "é" * (128 * 1024)) == {
        "status": "assessed", "forms": [],
    }, "The exact UTF-8 byte bound should admit this document"
    assert AssessCredentialFormPosture(url, "<form><input type=text></form>") == {
        "status": "assessed", "forms": [],
    }, "A form without a password input produced a credential observation"

    for value in (b"<form></form>", "x" * (256 * 1024 + 1), "é" * (128 * 1024 + 1), "\ud800"):
        with pytest.raises(ValueError, match="bounded UTF-8"):
            AssessCredentialFormPosture(url, value)
