# Inspect verified image packages and configured Docker use

`1337 sbom image` reads an existing image from the saved canonical model and
verifies its retained original evidence through the existing report owner.
[ADR 0112](adr/0112-read-only-image-sbom-view.md) defines this small Experimental
product interface. Its implementation module and schema-one result are Internal.

```bash
1337 sbom image /owned/workspace \
  --image-digest sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --image-digest-kind config --json
```

Supply both digest and kind explicitly. The image must already exist through an
accepted [SBOM import](SBOM_IMPORT.md), verified image scan or inventory workflow.
Config and manifest identities stay separate even when their digest bytes are
equal. No tag lookup, manifest-to-config inference, source retrieval or scanner
execution takes place.

The successful result includes:

| Field                               | Meaning                                                        |
| ----------------------------------- | -------------------------------------------------------------- |
| `model_revision`, `snapshot_sha256` | Exact observed saved model revision and canonical content hash |
| `image_reference`                   | Selected image object, with explicit digest and kind           |
| `package_references`                | Unique packages reached through original package containment   |
| `containment_relation_references`   | Original direct edges, including accepted nested containment   |
| `inventory_status`                  | `observed` package membership, otherwise `unknown`             |
| `docker_uses`                       | Existing explicit config-image/container associations          |

The terminal summary also shows `snapshot_sha256` alongside `model_revision` to
identify the same verified saved model as `--json`.

Each Docker use includes `container_reference` and `relation_reference`. These
resolve the existing [owned Docker inventory](DOCKER_INVENTORY.md) facts and their
original evidence attribution. Runtime reachability stays `unknown`, with reason
`not-evaluated`: this query does not assess runtime paths or whether a package
executes in a container. Empty `docker_uses` means no qualifying supplied
association in this snapshot. It does not prove that an image is unused.

Nested SPDX package membership is traversed without flattening or writing new
relations. Dependency claims, license declarations and OS/layer objects do not
supply package containment. `observed` is an inventory observation,
not a complete inventory, clean scan, license decision or vulnerability verdict.

In a workspace with multiple retained images, a shared package does not transfer
another image's nested containment. Each returned relation retains an exact
provenance record also present on the selected image. Original SPDX relationship
claims restrict only their own provenance context and must explicitly name the
selected image. Missing or invalid image references cannot authorize that
context. A separate canonical context attributed to the selected image remains
eligible even if another source declares the same relation for another image.

To inspect the original source of a nested SPDX relation, run the image view with `--json` and
[export a JSON report](REPORT_EXPORT.md) from the same workspace. Check that
both JSON results have the same `snapshot_sha256`. In the report's
`model.observations`, find a `spdx-relationship-claim` whose `subject_reference`
is the containment relation reference and whose `attributes.image_reference`
matches the view's `image_reference`, then resolve its own provenance. An
unclaimed canonical relation instead requires its exact provenance record to
occur on the selected image. A foreign-only record is insufficient, including
when the relation has no SPDX claim.

Known original SBOM custody and aliases retain the four-MiB source limit before
generic report reads. The existing report quotas govern all retained evidence.
Missing or corrupted originals, changed model/workspace bases and a result above
one MiB refuse the whole view. A successful query writes no owner state and
returns a pinned observed snapshot, without promising live freshness.

Exit 0 means a verified view; 2 means invalid explicit configuration; 4 means
refused state, integrity, storage or quota; 130 means interruption. Failure output
contains fixed categories and no partial inventory, raw source bytes or selected
paths. Without `--json`, the command presents a concise result with the same
inventory and correlation meanings.

## Original SBOM profiles

| Original profile                                                                       | Image and package binding                                                                                | Selected source fields                                                                             | Opt-in license policy                                                                                           |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| [SPDX 2.3 JSON flat SDK](SBOM_SPDX.md)                                                 | Caller-selected CONTAINER SHA256 and digest kind, one versioned PURL per package                         | Local SPDXRef aliases, direct root containment, separate declared/concluded fields                 | Image view returns `unknown` for this source profile                                                            |
| [SPDX 2.3 JSON local graph](SBOM_GRAPH.md)                                             | Same identity checks with original manifest-bound aliases                                                | Rooted nested containment, source-indexed dependency claims and separate declared/concluded fields | Image view matches both roles through retained [owned import](SBOM_IMPORT.md) custody                           |
| [CycloneDX 1.5 JSON](SBOM_CYCLONEDX_IMPORT.md)                                         | Explicit container SHA-256 and kind with unique component `bom-ref` and matching versioned PURL          | Flat library, application and framework components with licenses retained in original evidence     | Unknown for this inventory-only source                                                                          |
| [CycloneDX 1.6 JSON](SBOM_CYCLONEDX_IMPORT.md)                                         | Single matching container SHA-256, explicit kind, unique component `bom-ref` and matching versioned PURL | Top-level library, application and framework components and original license choices               | Image view exposes owned v2 source occurrences, including eligible source acknowledgements                      |
| [CycloneDX 1.7 JSON](SBOM_CYCLONEDX_IMPORT.md)                                         | Same explicit image and package binding within the separately selected closed 1.7 source profile         | Top-level components and independently attributed identifier or expression occurrences             | Image view exposes owned 1.7 source occurrences with separate declared, concluded and unclassified roles        |
| [Native Trivy 0.75.x container JSON schema 2](IMAGES.md#verified-native-trivy-reports) | `Metadata.ImageID` identifies the config. `RepoDigests` are separately attributed aliases                | Installed package identity, independent license occurrences and ordered config DiffIDs             | [Internal SDK](TRIVY_LICENSE_POLICY.md) matches original package license strings in retained three-role reports |

SPDX and CycloneDX imports retain their exact JSON bytes and original acquisition
manifest. For owned product replay, choose the original manifest ID and its saved
profile, workspace, image kind/digest, scope and run. The CycloneDX file mode
additionally requires the expected source SHA-256 before evidence publication.
The SHA-256 of the content and the ID of its acquisition manifest are distinct.
Native Trivy policy requires matching stdout, stderr and provider-version
manifests plus exact execution provenance. Native scan-completion replay has
its own [six-role custody contract](NATIVE_IMAGE_WORKFLOW.md).

Other document versions and serializations are outside these profiles. SPDX
file/snippet/annotation graphs and external or extracted license definitions
are refused. CycloneDX nested components are refused; dependency, vulnerability,
publisher signature and evidence-license fields are outside the selected
inventory projection. Missing or unsupported license assertions in admitted
documents stay explicitly unknown in their selected policy projection.

## Explicit license-expression policy

An optional caller-authored policy compares **source assertions** with explicit
atom decisions. The following synthetic example declares local preferences; it
does not encode a project default or choose a license for an operator:

```bash
1337 sbom image /owned/workspace \
  --image-digest sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --image-digest-kind config --license-policy owned-review-v1 \
  --allow-license MIT --deny-license Apache-2.0 --json
```

The result adds `license_policy` only when explicitly selected. It identifies
the complete normalized allowed/denied atom table, caller ID, finite
`spdx-expression-policy-v1` profile and a reproducible SHA-256 policy digest.
At least one rule is required, with at most 64 unique atoms across both sets;
conflicting, duplicate or compound rules are invalid configuration.

The selected SPDX **2.3.1** grammar supports uppercase `WITH`, `AND`, `OR`,
parentheses and an adjacent `+` suffix, with case-insensitive identifiers.
`WITH` binds before `AND`, which binds before `OR`. Configure a license/exception
pair as its own quoted atom, such as
`--allow-license 'GPL-2.0-only WITH Classpath-exception-2.0'`. A base rule does
not apply to an exception pair, `+` suffix or a different `-or-later` spelling.
No license-list membership or compatibility is inferred.

An `AND` expression is denied by any denied conjunct, allowed if every conjunct
is allowed, otherwise unknown. An `OR` expression is allowed by any allowed
alternative, denied if every alternative is denied, otherwise unknown. Every
supported atom is exposed, including unconfigured atoms, and the complete source
must parse before a result is returned. Expressions are limited to 2048 UTF-8
bytes, 128 tokens and 16 parenthesis levels, using bounded ASCII identifiers and
spaces. Scoped LicenseRef/DocumentRef, invalid/unsupported syntax or excess
complexity return `unknown` without a partial decision.

The `packages` field projects SPDX assertions from original owned SPDX 2.3
local-graph imports. It revalidates exact original custody and source context,
then reparses unchanged raw bytes with the existing graph owner.
Assertions retain original observation references, acquisition manifest IDs,
document hashes and local SPDX aliases. Shared canonical packages do not borrow
declarations from another image or an equal-byte different digest kind.

Declared and concluded assertions remain separate; conflicting results are
visible separately. Omitted, NONE and NOASSERTION source information remains
unknown. Older unsupported source profiles and packages without a selected
supported SPDX assertion also remain unknown. Native and CycloneDX license assets
represent inventory declarations. Policy evaluation needs the verified original.
Exit 0 means the view completed, regardless of an assertion's allow/deny/unknown
result. The result contains independent source-occurrence evaluations for review.

If the exact selected image has an owned CycloneDX 1.6 or 1.7 acquisition,
`license_policy.cyclonedx_sources` exposes its verified original component and
license coordinates. Each row identifies the original acquisition and custody
observation plus the exact selected image and digest kind. Saved inventory
and package containment must agree with the original's attribution. The
[Internal CycloneDX policy projection](CYCLONEDX_LICENSE_POLICY.md) retains
eligible source-supplied roles, independent occurrences, and unknown information
states. Original CycloneDX sources remain separate from the SPDX package rows.

Each source family allows at most 64 original contexts and 4096 policy rows.
The complete output has a one-MiB bound. Exceeded quotas, original source
mismatch or changed saved bases refuse the complete view. Before returning
the policy output, the view reopens the manifest for each cited source
acquisition. A missing or invalid manifest refuses the complete view. See
[ADR 0125](adr/0125-sbom-license-expression-policy.md) and
[ADR 0181](adr/0181-image-view-owned-cyclonedx-policy.md).

## Executed consumer evidence

Installed-console evidence imports original config and manifest SPDX graphs and
an owned Docker inspect document, verifies the handwritten nested-package oracle
and exact original Docker association provenance, checks equal-byte kind
separation, proves no saved bytes change, and refuses a corrupted retained raw
source. This is deterministic offline workflow evidence, not live daemon or
native scanner acceptance. The explicit policy consumer additionally preserves
conflicting declared/concluded results, exact source aliases and unknown
information states after relocation and deletion of the original selected file.

The [retained native image workflow](NATIVE_IMAGE_WORKFLOW.md) also supports
separate original-backed layer and file attribution. Broader SBOM formats,
license obligations and live Docker/Kubernetes correlation continue in
[M4 task #377](https://github.com/Fuzzy-Technologies/1337/issues/377).
