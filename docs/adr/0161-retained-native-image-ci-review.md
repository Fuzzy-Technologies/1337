# ADR 0161 — Retained native image CI review

Accepted on 2026-11-29 as a slice of [M6 task #75](https://github.com/Fuzzy-Technologies/1337/issues/75).

## Decision

Provide an explicit offline CI action over one selected native image completion
receipt and its original acknowledged model revision and SHA-256. Verify the
completion through the native evidence owner. Compare the original SCAN
detections with the exact current saved model and apply the selected severity,
status and maximum-match criterion using saved dispositions. The retention
anchor and full saved model fingerprint must agree with the caller's pins.
A later model revision requires a different eligible completion. Historical
proof grants no scan authority.

Reopen the owner model and preserve one report snapshot for the full JSON,
SARIF and JUnit artifacts. Recheck unchanged model and completion before
returning a criterion decision. Validate distinct new report destinations
outside the workspace, check each physical destination again before
publication and use the existing report publication owner. The selected
destination directories are expected to remain stable during publication.
Report acknowledgements, the selected finding criterion and interruption
remain independent. Keep scan completeness unassessed.

## Acceptance

Exercise the assembled CLI from a relocated workspace after removing the
original materials and revoking current authority. Verify exact receipt and
report identities, original detection selection, saved dispositions, criterion
satisfaction and violation. Refuse wrong or stale pins and preserve the known
artifact outcomes when a later check fails or an interruption follows a write.
