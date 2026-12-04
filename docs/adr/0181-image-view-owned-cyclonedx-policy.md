# ADR 0181 — Owned CycloneDX policy in the image view

## Status

Proposed

## Context

M4 task #377 includes evidence-backed license policy for retained inventory.
The owned CycloneDX 1.6 and 1.7 SDK profiles evaluate original license
occurrences independently. The operator image view already selects an exact
image digest and kind and accepts explicit caller policy rules.

## Decision

Extend the existing opt-in `sbom image --license-policy` result with
`cyclonedx_sources` when the selected image has original product acquisitions
through `sbom import cyclonedx` or `sbom import cyclonedx-1.7`. Keep source
profiles, acquisitions, components and license occurrences separate. The
surrounding policy description applies to both the existing SPDX rows and each
new original source.

Reuse [ADR 0171](0171-owned-cyclonedx-license-acknowledgements.md) for the
owned 1.6 projection and [ADR 0179](0179-owned-cyclonedx-17-inventory.md) for 1.7.
Select original custody observations on the exact image. The saved workspace
must acknowledge the manifest and image, and the saved inventory observation
must retain the exact source provenance. Every projected package must match a
direct package-containment relation and acknowledged package on the same saved
provenance. Equal digest bytes across config and manifest domains remain separate.

Keep the same read-only saved owners and recheck both bases at the end of the
command. The CycloneDX projection admits at most 64 original sources and 4096
occurrence rows within the one-MiB overall output limit. A mismatch or exceeded
limit refuses the complete view.

## Verification

Use the installed command with owned 1.6 and 1.7 inputs and an equal-byte image
in the other digest domain. Verify exact original hashes and acquisition
coordinates after relocation and deletion of the external input. Check original
roles, omitted and empty arrays, missing saved memberships, limits and corruption.
