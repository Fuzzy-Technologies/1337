# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bounded markup parsing for saved observation reviews."""

from __future__ import annotations

MAX_BODY_BYTES = 256 * 1024
MAX_TOKEN_BYTES = 4096
MAX_MARKUP_TOKENS = 8192


def MarkupEnd(text: str, start: int) -> int:
    """Locate one bounded complete quote-aware token before its parser can allocate attributes.

    Args:
        text: Entire already byte-bounded UTF-8-decoded artifact.
        start: Explicit opening less-than position.

    Returns:
        Exclusive end of a complete admitted token.

    Raises:
        ValueError: Token is incomplete, malformed or exceeds the inclusive byte limit.
    """

    if text.startswith("<!--", start):
        marker = text.find("-->", start + 4)

        if marker < 0:
            raise ValueError("captured web markup comment is incomplete")

        end = marker + 3

        if end - start > MAX_TOKEN_BYTES or len(text[start:end].encode("utf-8")) > MAX_TOKEN_BYTES:
            raise ValueError("captured web markup token exceeds the byte budget")

        return end

    quote: str | None = None
    used = 0

    for index in range(start, len(text)):
        character = text[index]
        codepoint = ord(character)
        used += 1 if codepoint < 128 else 2 if codepoint < 2048 else 3 if codepoint < 65536 else 4

        if used > MAX_TOKEN_BYTES:
            raise ValueError("captured web markup token exceeds the byte budget")

        if quote is not None:
            if character == quote:
                quote = None

        elif character in {"'", '"'}:
            quote = character

        elif character == ">":
            return index + 1

        elif character == "<" and index != start:
            raise ValueError("captured web markup token is malformed")

    raise ValueError("captured web markup token is incomplete")
