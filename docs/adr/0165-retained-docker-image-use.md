# ADR 0165 — Correlate retained Docker inspect and native image scan evidence

Accepted on 2026-11-29 for the offline correlation slice of
[M4 task #377](https://github.com/Fuzzy-Technologies/1337/issues/377).

## Decision

Expose one bounded Internal reader over an acknowledged Docker inspect raw
manifest and the exact native image completion receipt in one saved workspace.
Require a caller-selected config identity. Verify each acquisition through its
respective owner and match the selected config to the scan and original inspect
occurrences. Resolve each original occurrence through the existing Docker
normalizer and require exact source provenance on its saved observations,
host containment and configured image-use relation.

Use the current saved canonical container membership so an obsolete image-use
edge cannot justify association after a rebind. Preserve reported state from the
selected original, including when a later view of the same container reports
different state for the same config. Include both saved owner pins, source
manifest and observation references, and the original array index. Verify both
saved bases again before returning. Bound input to the existing one-MiB and
32-container profile and the canonical serialized view to 32 KiB.

## Acceptance

Exercise the installed SDK on original saved acquisitions after relocation.
Verify selected image identity, original occurrence order, source-reported
state and exact source custody. Refuse mismatched images, missing original
membership, a stale relation after a container rebind, and an observed owner
change during verification.
