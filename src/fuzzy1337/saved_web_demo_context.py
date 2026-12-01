# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Describe the bundled saved web observations for an offline report."""

from __future__ import annotations

import hashlib

from fuzzy1337.saved_web_demo_inputs import SavedWebDemoInputs

__all__ = ["SavedWebDemoContext"]


def SavedWebDemoContext(inputDigests: tuple[str, ...]) -> dict[str, object] | None:
    """Return the synthetic target and scenario descriptions for the bundled input set.

    Args:
        inputDigests: SHA-256 hex digests of the exact input bytes, in scan order.

    Returns:
        Demo context with host roles and one-based scenario positions if the digests
        exactly match the bundled observations in order, otherwise None.
    """

    demoDigests = tuple(hashlib.sha256(raw).hexdigest() for raw in SavedWebDemoInputs())

    if inputDigests != demoDigests:
        return None

    return {
        "kind": "demo",
        "title": "Synthetic account portal",
        "description": "The offline review evaluated seven bundled synthetic HTTP observations.",
        "hosts": [
            {"name": "account.invalid", "role": "Source host for the account and sign-in pages"},
            {"name": "identity.invalid", "role": "Declared destination of a sign-in form"},
        ],
        "scenarios": [
            {
                "position": 1,
                "label": "HTTPS-to-HTTP redirect",
                "detail": (
                    "The saved 302 Location points from the HTTPS account page to HTTP sign-in."
                ),
            },
            {
                "position": 2,
                "label": "Same-origin redirect",
                "detail": "A saved 302 uses a relative sign-in location on the same HTTPS origin.",
            },
            {
                "position": 3,
                "label": "Cross-origin sign-in form",
                "detail": (
                    "The password form declares the identity host as its destination. "
                    "The applicable cookie lacks Secure, HttpOnly and SameSite."
                ),
            },
            {
                "position": 4,
                "label": "Same-origin sign-in form",
                "detail": (
                    "The password form declares a relative destination on the account host. "
                    "The applicable cookie uses Secure, HttpOnly and SameSite=Strict."
                ),
            },
            {
                "position": 5,
                "label": "Unknown cookie applicability",
                "detail": (
                    "Cookie attributes were supplied with unknown applicability. "
                    "The observation has no stored document URL."
                ),
            },
            {
                "position": 6,
                "label": "Public caching of a sensitive response",
                "detail": (
                    "The saved header declares public caching and a 60-second freshness limit. "
                    "The observation marks the response sensitive and has no stored URL."
                ),
            },
            {
                "position": 7,
                "label": "No-store policy for a sensitive response",
                "detail": (
                    "The saved cache policy specifies private and no-store. "
                    "The observation marks the response sensitive and has no stored URL."
                ),
            },
        ],
    }
