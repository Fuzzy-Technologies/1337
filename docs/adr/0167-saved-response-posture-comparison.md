# ADR 0167 — Compare saved response posture offline

Accepted on 2026-11-29 for the saved observation workflows in
[#414](https://github.com/Fuzzy-Technologies/1337/issues/414) and
[#417](https://github.com/Fuzzy-Technologies/1337/issues/417).

## Decision

Support an explicitly selected baseline and candidate of the same response
posture profile. Open both observation files through the existing bounded
review and carry their exact content digests into the comparison. Compare
observed redirect facts or cookie and form status and observation counts.
Keep unknown or absent evidence visible by section. Fold the comparable
section outcomes into a single result while preserving independent unknowns.

Use the existing strict HTTP origin grammar for supported static form actions.
Emit a fixed observation when the declared destination changes origin. Keep
origin values internal to the assessor and preserve the existing static form
eligibility checks.

## Acceptance

Verify both original input digests and an independently observable change
through the CLI. Confirm that reordering cookies leaves aggregates equal,
one-sided or unknown coverage stays explicit, mixed profiles are refused,
and the output carries only bounded posture facts.

## Sensitive-response cache policy

For saved cache inputs, compare the fixed observations produced by the existing
cache assessor. Carry the explicitly supplied sensitivity designation alongside
the review from the same bytes. Preserve the original single-review and batch
result contracts. Compare only two sensitive selections with assessed policies.
An unknown policy or a selection outside the sensitive-response checks has no
observation counts for comparison. Keep those cases distinct from an assessed
sensitive selection with zero observations.
