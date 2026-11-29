# ADR 0169 — Present verified saved web results for a demo audience

Accepted on 2026-11-29 for [Web Scanner NG](https://github.com/Fuzzy-Technologies/1337/issues/53)
and [functional evidence](https://github.com/Fuzzy-Technologies/1337/issues/409).

## Decision

Publish `reports/overview.html` after reopening the exact saved scan, its
evidence and the canonical model. The new `overview` field in the command
receipt names this file. The standard model exports and reduced evidence
continue to support machine consumers and independent reopening.

Present the evidence flow, flagged and unflagged assessed inputs, unknown
inputs, and findings by source position. Preserve the difference between
one finding per input and code, and multiple observed occurrences of that
code. Keep digests and revision references in expandable evidence details.

Describe the synthetic target and fixture roles only for the bundled demo
when its ordered input digests match. Keep operator-selected inputs scoped
to their saved response profiles and source positions. Publish the overview
as self-contained HTML with fixed labels and escaped text.

## Acceptance

Open both workflows through the installed commands. Verify the demo target
roles, known-answer counts and evidence links. Verify the supplied workflow
preserves its redaction and unknown observations. Re-export the canonical
reports after moving the workspace and compare their exact bytes.
