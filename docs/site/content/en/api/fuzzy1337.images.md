# fuzzy1337.images

This Experimental contract interprets verified offline Trivy schema-2 image
reports and flat CycloneDX package/license inventory through the existing
Security Object Model, evidence store and Finding lifecycle. It creates no
parallel store and performs no target execution or network access.

`ImageIdentity`, `PackageIdentity`, `ApplyVerifiedTrivyImages`,
`ApplyVerifiedCycloneDx` and exported version/resource constants form the supported
surface. Other helpers remain Internal. Image config/manifest digests are distinct;
package identities include exact installed version and qualifier context.
`ApplyVerifiedCycloneDx` selects 1.6 by default. `specVersion="1.7"` selects the
bounded 1.7 field profile and creates declaration assets for explicit declared
source roles.
The Internal `TrivyCandidates` helper constructs a pure candidate batch only after
the native wrapper's unchanged evidence/version checks; it grants no acceptance
and exposes no caller-selected namespace. Synthetic ingestion uses the separate
`fuzzy1337.synthetic_images` consumer.
The Internal `SyntheticTrivyCandidates` helper constructs the closed fixture's
isolated asset, relation, observation and Finding candidates. It performs no
evidence admission, authorization, model application or persistence; the live
six-role synthetic importer has its own original-record and fresh SDK boundaries.
Manifests/bytes and their source/workspace/scope/execution attribution are verified
before returning one in-memory transition. Scanner accuracy, signature/cache
attestation, complete PURL support, SPDX and nested component profiles are outside
this delivery. See [Image normalization](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/IMAGES.md).

::: fuzzy1337.images
