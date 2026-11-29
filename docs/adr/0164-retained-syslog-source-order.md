# ADR 0164 — Inspect retained syslog source order

Accepted on 2026-11-29 as a slice of [M8 task #85](https://github.com/Fuzzy-Technologies/1337/issues/85).

## Decision

Inspect two to four uniquely selected original RFC 5424 log receipts using an
independent source SHA-256 for each. Reuse the existing original receipt and
parser owner for every selection. Refuse the whole view if an original
verification or retained parse fails. The existing per-source limit bounds
the result to 1,024 rows.

Sort usable UTC timestamps by instant and preserve source selection and
original record order when instants tie. Keep original fractional spelling,
offset knowledge, byte coordinates and source provenance. Return records
with unknown or unrepresentable UTC separately in original source order.
This describes logged source times; clock accuracy remains source uncertainty.

## Acceptance

Verify ordering across original offsets, equal instants written with different
fractions, one-microsecond separation and unavailable timestamps. Check the
original byte positions and provenance after relocation. Refuse repeat receipt
IDs, incorrect original pins and unusable original inputs.
