# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Define the synthetic response observations for the offline web demo."""

from __future__ import annotations

import json

__all__ = ["SavedWebDemoInputs"]


def SavedWebDemoInputs() -> tuple[bytes, ...]:
    """Return seven pre-redacted observations as UTF-8 JSON in demo file order.

    The observations contain only synthetic data. Their bytes are invariant
    across runs and can be passed directly to the saved-response reader.

    Returns:
        Exact JSON bytes in the documented demonstration order.
    """

    observations = (
        {
            "schema_version": 1,
            "profile": "redirect",
            "source_url": "https://account.invalid/account",
            "status": 302,
            "location_values": ["http://account.invalid/sign-in"],
        },
        {
            "schema_version": 1,
            "profile": "redirect",
            "source_url": "https://account.invalid/account",
            "status": 302,
            "location_values": ["/sign-in"],
        },
        {
            "schema_version": 1,
            "profile": "session",
            "cookie_facts": [{
                "secure": False,
                "http_only": False,
                "same_site": "omitted",
                "applicability": "applicable",
            }],
            "document_url": "https://account.invalid/sign-in",
            "html": (
                '<!doctype html><html lang="en"><head><title>Sign in</title></head><body>'
                '<form method="post" action="https://identity.invalid/sign-in">'
                '<input type="password" name="password">'
                '</form></body></html>'
            ),
        },
        {
            "schema_version": 1,
            "profile": "session",
            "cookie_facts": [{
                "secure": True,
                "http_only": True,
                "same_site": "strict",
                "applicability": "applicable",
            }],
            "document_url": "https://account.invalid/sign-in",
            "html": (
                '<!doctype html><html lang="en"><head><title>Sign in</title></head><body>'
                '<form method="post" action="/sign-in">'
                '<input type="password" name="password">'
                '</form></body></html>'
            ),
        },
        {
            "schema_version": 1,
            "profile": "session",
            "cookie_facts": [{
                "secure": False,
                "http_only": False,
                "same_site": "omitted",
                "applicability": "unknown",
            }],
            "document_url": None,
            "html": None,
        },
        {
            "schema_version": 1,
            "profile": "cache",
            "sensitive": True,
            "cache_control_values": ["public, max-age=60"],
        },
        {
            "schema_version": 1,
            "profile": "cache",
            "sensitive": True,
            "cache_control_values": ["private, no-store"],
        },
    )

    return tuple((json.dumps(observation, indent=2, allow_nan=False) + "\n").encode("utf-8")
                 for observation in observations)
