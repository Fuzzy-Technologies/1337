# ADR 0183 — Owned CycloneDX 1.5 inventory

## Status

Proposed

## Context

Teams may need to review archived CycloneDX 1.5 container inventories after
upgrading the software that produced them. The original source SHA-256 and its
acquisition context must survive import and subsequent review. #377 tracks
selected SBOM format compatibility.

## Decision

Add the Experimental `sbom import cyclonedx-1.5` profile for one original flat
1.5 JSON inventory. Apply the closed image envelope and versioned PURL rules
from the [supported field matrix](../SBOM_CYCLONEDX_IMPORT.md#supported-original-formats-and-fields).
If present, the schema marker must match the [official 1.5 schema](https://cyclonedx.org/schema/bom-1.5.schema.json).
Preserve the explicit selected container digest kind and exact image provenance.

Store the original bytes and record the selected `cyclonedx-1.5` custody and
`1.5` inventory version. The original owner verifies the expected source hash
before evidence publication and exact original acquisition and image context
during retained replay. Saved package containment uses the same canonical model
as the existing profiles and remains available through `sbom image`.

The profile accepts a list of license identifier strings or one expression
string when supplied in the corresponding 1.5 fields. These source strings
remain in original evidence. Role-specific and policy results for this version
remain outside the inventory profile. The public SDK and the original 1.6 and
1.7 profiles keep their current contracts.

## Verification

Use the installed command with a handwritten legacy fixture and an independent
package identity oracle. Verify exact bytes, scope and image binding, package
containment, read-only relocated replay, and refusal of wrong profile, wrong
digest kind, ambiguous fields and corrupted original bytes. An independently
written dependency-bearing original verifies the closed field boundary and
the distinct raw receipt and interpreted owner states.
