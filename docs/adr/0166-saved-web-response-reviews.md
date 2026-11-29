# ADR 0166 — Review saved web-response evidence offline

Accepted on 2026-11-29 for the passive review slices of
[#410](https://github.com/Fuzzy-Technologies/1337/issues/410),
[#414](https://github.com/Fuzzy-Technologies/1337/issues/414) and
[#417](https://github.com/Fuzzy-Technologies/1337/issues/417).

## Decision

Extend the existing response namespace with two read-only reviews.
The fallback review reopens three explicitly selected content-family
receipts through the original capture owner. Require two operator-declared
missing-page originals and one candidate at separate paths with common
origin and recorded scope. Compare verified body bytes by size and digest
with media type. Preserve exact receipt IDs and the verified saved basis.
Empty or changing reference content gives an unresolved result.

The posture review interprets one explicitly selected input of caller-supplied
redacted response metadata. It supports HTTP Location posture or a separate
set of session-cookie attribute facts and optional complete HTML. The two
original response owners already apply a narrower capture admission
contract. The observation input uses its own supplied-source identity and
exact content pin. Derived output uses closed statuses, counts and positions.
The interface exercises offline interpretation on saved inputs.

## Acceptance

Exercise shared command grammar, verified original receipts after workspace
relocation, mismatch and unresolved fallback results, HTTP downgrade,
observed cookie flags, insecure credential form controls and unsupported
static interpretation. Invalid or incomplete inputs must return fixed
diagnostics. The review output must contain only bounded derived facts and
source provenance.
