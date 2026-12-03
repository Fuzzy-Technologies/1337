# Original CycloneDX license-policy projection

Internal opt-in `EvaluateVerifiedCycloneDxLicenses` reads one original CycloneDX
JSON inventory using the existing model, evidence, provenance and image
owners. It verifies original workspace, source, scope, provider version, time,
manifest and bytes, then reuses the complete existing inventory admission. Its
in-memory inventory candidate is discarded. There is no CLI, network collection,
model save or evidence publication.

The default `cyclonedx-1.6-original-license-policy-v1` result retains original
component indexes, `bom-ref` aliases and license-occurrence indexes, canonical
package references, exact source text/field, image digest kind and complete
supplied provenance. Repeated aliases sharing a package and repeated license
entries remain independent. Root license fields do not supply package assertions.

Exact expression-only choices reuse the existing caller-authored expression
policy. Exact `license.id` choices require one syntactic identifier; an operator
inside an ID is unsupported. Accepted choices with extra fields yield explicit
unknown. Omitted and empty lists produce distinct unknown information states;
malformed inventories rejected by the existing owner refuse the whole call.
Each v1 occurrence has `source_role="not-classified"`.

Select `profile="cyclonedx-1.6-owned-license-policy-v2"` to read exact CycloneDX
1.6 `declared` and `concluded` acknowledgement values alongside the policy
decision. V2 requires the current saved model and matching owned-import custody
in the workspace. It verifies the original acquisition and selected image
digest/kind before evaluation. Invalid or misplaced roles, additional choice
fields and mixed or multiple-expression arrays yield explicit unknown rows.
The source role records the publisher's claim. Each policy decision remains
independent, including when several occurrences share a canonical package.

Select `profile="cyclonedx-1.7-owned-license-policy-v1"` for the exact original
1.7 product acquisition. This profile verifies the closed 1.7 inventory and
evaluates each identifier and expression independently, including mixed 1.7
arrays. It retains original component and license coordinates, explicit source
roles, and the original evidence identity.

Existing four-MiB source and finite JSON/array limits remain in force. Additional
ceilings are 4096 projected rows and one MiB of complete canonical result JSON.
Refusal returns no partial projection. Reopening retained original evidence
works after complete workspace relocation and deletion of the selected input
file. ADR 0129 defines v1, ADR 0171 defines owned v2, and ADR 0179 defines the
owned 1.7 profile. All use the existing saved schemas and
`spdx-expression-policy-v1` matcher.

::: fuzzy1337.cyclonedx_license_policy
