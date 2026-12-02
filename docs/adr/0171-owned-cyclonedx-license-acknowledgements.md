# ADR 0171: Owned CycloneDX license acknowledgements

## Status

Proposed

## Context

[ADR 0129](0129-verified-cyclonedx-license-policy.md) projected an intentionally
small set of original occurrences. CycloneDX 1.6 also supplies an optional
`acknowledgement` on an expression or inside the license object. Reporting
that source role is useful when one canonical package appears under distinct
source aliases and the original roles or policy matches differ.

## Decision

Add the opt-in Internal `cyclonedx-1.6-owned-license-policy-v2` profile to
`EvaluateVerifiedCycloneDxLicenses`. The default v1 profile remains available
with its existing original SDK evidence contract and result semantics.

V2 requires the current saved model and an original
[`sbom import cyclonedx`](../SBOM_CYCLONEDX_IMPORT.md) acquisition retained by
the owning workspace. Reuse its exact `sbom-import-source` custody check, with
the original acquisition manifest, source bytes, provenance, image digest and
digest kind. The saved source mapping must agree with the selected image even
when the other digest domain has equal hash bytes. An SDK-only raw acquisition
can still use v1. The inventory and policy reads produce no saved transitions.

For exact expression and identifier shapes, v2 accepts the optional literal
`declared` or `concluded` acknowledgement at its corresponding coordinate in
the [CycloneDX 1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json).
On admission it emits the original role as `source_role` alongside the existing
expression result. An omitted role stays `not-classified`. Invalid or misplaced
roles, extra choice fields and a mixed or multiple-expression array yield
explicit unknown results. Invalid inventory still refuses the entire call.
The inventory profile does not perform full CycloneDX schema validation.

Each row retains original component and license indexes, source text, policy
digest and original acquisition identities. In this result a concluded role is
a statement in the supplied SBOM. The projection independently verifies custody
and evaluates syntax policy. It supplies no independent confirmation of the
publisher's conclusion, policy aggregation, legal compliance or Findings.

## Consequences

The original SDK and CLI inventory interfaces, durable model, evidence and
workspace schemas, and expression matcher are unchanged. The added profile has
the same source, row and serialized-result ceilings as v1. Original role
projection works after a complete workspace move and selected-file deletion.
Other SBOM document versions, runtime collection and correlation remain separate
from this offline slice of #377.
