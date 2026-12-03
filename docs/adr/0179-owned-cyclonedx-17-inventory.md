# ADR 0179 - Owned CycloneDX 1.7 inventory

## Status

Proposed

## Context

The owned offline importer admits CycloneDX 1.6 and binds each acquisition to
its source, image digest domain, and profile. The 1.7 source schema allows
identifier and expression occurrences within the same license array. Its own
inventory and policy profiles preserve those occurrences and exclude fields
with semantics outside the accepted inventory.
[CycloneDX 1.7 JSON schema](https://cyclonedx.org/schema/bom-1.7.schema.json)

## Decision

Add the Experimental `sbom import cyclonedx-1.7` selection and the explicit
`specVersion="1.7"` SDK selection. Require a bounded flat container inventory
and explicit version-specific fields. The existing byte pin, read description,
original evidence, image digest/kind and model/workspace owners verify the
source and state. Preserve the selected original `cyclonedx-1.7` acquisition
in the product custody fact. Retained replay selects the same original version.
[Supported fields](../SBOM_CYCLONEDX_IMPORT.md#supported-original-formats-and-fields)

Only explicitly acknowledged declared licenses produce declaration assets in
the 1.7 inventory. The separate `cyclonedx-1.7-owned-license-policy-v1` SDK
profile reads original occurrences, classifies supplied acknowledgements and
evaluates each identifier or expression under an explicit caller policy. The
projection keeps original text, order, and roles. Decisions apply to individual
occurrences. Unconfigured license atoms, unsupported expression syntax, omitted
and empty declarations remain unknown.

## Consequences

The selected source fields bound intake without general CycloneDX 1.7 schema
support. Existing CycloneDX 1.6 and SPDX defaults, durable schemas, canonical
image/package identities and policy matcher remain available. Native production,
live runtime correlation and external publisher acceptance have separate
criteria in #377. The new profile reports source assertions and per-occurrence
policy decisions.
