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

Offline SPDX and CycloneDX imports bind the original container SHA-256 to the
caller's explicit `config` or `manifest` digest kind. Package names and versions
must agree with their versioned PURLs. SPDX uses local SPDXRef IDs. CycloneDX
uses unique `bom-ref` values and projects top-level library, application and
framework components.

| Original JSON profile         | Select                                                                                    | Saved inventory                                                                                                                                                     | Original license evaluation                                                                                                      | Profile contract                                                                                                                                          |
| ----------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SPDX 2.3 flat                 | SDK `ApplyVerifiedSpdx`                                                                   | Direct image-to-package containment, `licenseDeclared` and `licenseConcluded` as separate source facts                                                              | Unknown for this source in the image view                                                                                        | [Flat SPDX](SBOM_SPDX.md)                                                                                                                                 |
| SPDX 2.3 local graph          | `1337 sbom import spdx-graph` or SDK `ApplyVerifiedSpdxGraph`                             | Rooted direct and nested containment with source-indexed dependency claims                                                                                          | Image view evaluates declared and concluded fields separately through original product custody                                   | [Graph fields](SBOM_GRAPH.md), [owned replay](SBOM_IMPORT.md)                                                                                             |
| CycloneDX 1.5                 | `1337 sbom import cyclonedx-1.5`                                                          | Flat inventory with a closed field set. Identifiers or a single expression remain in the original JSON                                                              | Unknown for this source in the image view                                                                                        | [1.5 fields](SBOM_CYCLONEDX_IMPORT.md#supported-original-formats-and-fields)                                                                              |
| CycloneDX 1.6                 | `1337 sbom import cyclonedx` or SDK `ApplyVerifiedCycloneDx`                              | Flat inventory and bounded `license.id` or `expression` choices. Other admitted fields stay in the original JSON                                                    | Image view uses owned v2 occurrences with eligible source roles. SDK v1 evaluates original occurrences without classifying roles | [1.6 policy](CYCLONEDX_LICENSE_POLICY.md)                                                                                                                 |
| CycloneDX 1.7                 | `1337 sbom import cyclonedx-1.7` or SDK `ApplyVerifiedCycloneDx` with `specVersion="1.7"` | Flat inventory with a closed field set. Only explicitly declared occurrences create license assets                                                                  | Image view evaluates original identifier or expression occurrences with `declared`, `concluded` or `not-classified` roles        | [1.7 fields](SBOM_CYCLONEDX_IMPORT.md#supported-original-formats-and-fields), [1.7 policy](CYCLONEDX_LICENSE_POLICY.md#owned-cyclonedx-17-source-profile) |
| Native Trivy 0.75.x, schema 2 | SDK `ApplyVerifiedTrivyImages`, adapter version 1                                         | `Metadata.ImageID` identifies the config. `RepoDigests` stay separately attributed aliases. Installed packages and ordered config DiffIDs retain source attribution | Internal SDK evaluates independent package-license strings from the original three-role report                                   | [Native import](IMAGES.md#verified-native-trivy-reports), [native policy](TRIVY_LICENSE_POLICY.md)                                                        |

The evidence store retains exact original bytes. The saved model records the
normalized inventory. Original custody identifies both the content SHA-256 and
the acquisition manifest ID. Owned product replay requires the exact original manifest and its saved
profile, workspace, image digest and kind, scope and run. CycloneDX file mode
checks the caller-supplied source SHA-256 before evidence publication. Native
Trivy policy verifies stdout, stderr and provider-version manifests with matching
execution provenance. Native scan-completion replay follows its own
[six-role custody contract](NATIVE_IMAGE_WORKFLOW.md).

The listed versions and encodings define the accepted profiles. Both SPDX
profiles refuse file, snippet and annotation graphs, external documents and
extracted-license definitions.
Only the local graph profile accepts nested containment and dependency claims.
All selected CycloneDX versions refuse nested components. Versions 1.5 and 1.7
also refuse fields outside their closed inventories, including dependencies,
vulnerabilities and signatures. CycloneDX 1.6 can retain these fields in the
original bytes without projecting them. For evaluated profiles, policy reports
omitted or unsupported license assertions as unknown.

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

| Profile                       | Accepted original                                                                                                               | Refusal or boundary case                                                                                                                | Evidence                                                                                                                                                                                             |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SPDX 2.3 flat                 | Independent expected aliases and versioned package identities for config and manifest originals                                 | Unsupported graphs and substituted or corrupted originals fail atomically                                                               | [Alias contract](../tests/contract/test_sbom_spdx_contract.py), [flat refusal tests](../tests/unit/test_sbom_spdx.py)                                                                                |
| SPDX 2.3 local graph          | Handwritten nested/inverse relationship and license oracle, with portable installed import and exact Docker source links        | Foreign-only containment is excluded. Corruption, cyclic containment and dangling endpoints are refused                                 | [Graph contract](../tests/contract/test_sbom_graph_contract.py), [graph refusal tests](../tests/unit/test_sbom_graph.py), [installed view](../tests/e2e/test_image_sbom_view_cli.py)                 |
| CycloneDX 1.5                 | Independent package oracle over original config and manifest acquisitions, with relocated replay                                | A dependency-bearing original retains raw custody and fails normalization and product replay. Changed profile or digest kind is refused | [Installed import](../tests/e2e/test_sbom_cli.py)                                                                                                                                                    |
| CycloneDX 1.6                 | Handwritten inventory and license acknowledgement inputs retain exact original bytes, digest kind and independent roles         | Wrong version, root digest or nested components refuse interpretation. Cross-profile or corrupt source custody blocks replay            | [Import contract](../tests/contract/test_sbom_import_contract.py), [refusal and replay](../tests/integration/test_sbom_import.py), [installed policy view](../tests/e2e/test_image_sbom_view_cli.py) |
| CycloneDX 1.7                 | Handwritten inventory and occurrence oracle covers declared, concluded, unclassified, empty and omitted states after relocation | Unsupported document, root, component and choice fields refuse interpretation before owner state changes                                | [Installed import](../tests/e2e/test_sbom_cli.py), [closed-profile contract](../tests/contract/test_sbom_import_contract.py)                                                                         |
| Native Trivy 0.75.x, schema 2 | Handwritten retained evidence preserves exact package and license indexes after relocation                                      | Foreign workspace, changed acquisition manifest and corrupted bytes refuse the complete policy result                                   | [Policy contract](../tests/contract/test_trivy_license_policy_contract.py), [retained policy integration](../tests/integration/test_trivy_license_policy_persistence.py)                             |

These fixtures exercise the saved evidence, installed offline command and SDK
contracts identified above. Live daemon and scanner acceptance require separate
execution evidence.

The [retained native image workflow](NATIVE_IMAGE_WORKFLOW.md) also supports
separate original-backed layer and file attribution. Live Docker/Kubernetes
correlation and remaining end-to-end acceptance are tracked in
[M4 task #377](https://github.com/Fuzzy-Technologies/1337/issues/377).

## Local runtime correlation demo

Use the installed wheel and the evidence directory from a single owned runtime
session. The directory contains the native completion summary and its reopened
`workspace/`, the selected OCI `manifest.json`, the original Pod `pods.json`,
the two-Pod reader declaration `reader.json`, the original CRI response
`cri-original.json` and its checked fields `cri.json`, and the two Docker inspect arrays
`docker-running.json` and `docker-exited.json` with `docker-oracle.json`.
For the bounded Docker provider acquisition, retain the reopened collector
`docker-workspace/`, its `docker-product-{running,exited}.json` summaries,
the `docker-provider-{running,exited}.json` inventories and the corresponding
`docker-provider-oracle-{running,exited}.json` independent inspections.
The deterministic local image carries the package metadata for
`requests==2.31.0`. Its scan reports config
`sha256:89e56a633acb307039076e916a5537a963af87ae9bcdb79981154e620087cc5b`.
The OCI manifest for that config is
`sha256:ec1c4fac32d5736e1bb2c79c989c55da65a9a7bff5b190d06d9d12000320fef5`.

```bash
FUZZY1337_RUNTIME_IMAGE_SOURCE=/owned/retained-image-evidence \
  python -m pytest -o addopts="" tests/functional/test_runtime_image_correlation.py \
    --junitxml=local-runtime-image.xml
```

The test copies the saved workspace into a temporary directory, verifies the
native completion, and imports the original runtime files through the installed
`1337 runtime import` command. The Docker historical views must return
`running` and `exited` for the same config and container. The Kubernetes view
must attribute the sampled running container to this config and leave the
waiting container's runtime use unknown. Two source tests independently reopen
the actual Docker collector receipts and verify the named Pod observations.
The CRI container ID and the original
Docker state-filter observations serve as independent checks. Omitting the
evidence directory skips the replay. A skip leaves physical acceptance open.
