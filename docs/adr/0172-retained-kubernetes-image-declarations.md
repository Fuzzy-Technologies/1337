# ADR 0172 — Retained Kubernetes image declarations

## Status

Proposed for #377.

## Context

A saved Kubernetes List can describe a Pod or workload template image. A
verified native image scan can retain the provider's original repository
aliases and its admitted config identity. A literal digest-qualified alias can
link those saved records. A digest-qualified repository reference alone leaves
the registry descriptor kind and running image identity unknown.

## Decision

Publish an Internal read-only SDK view over a caller-selected Kubernetes List
manifest, native image scan completion receipt and literal repository digest.
Reuse the current source, evidence, completion and model owners. Require the
complete repository-and-digest text to occur in both originals. Match each
original declaration and containment association through its exact current saved
membership, original provenance and observations. Recheck both saved owners
before returning a result. Bound the result to 32 KiB.

## Consequences

Output identifies only source declarations and an original provider alias. The
admitted scan config ID remains a separate identity. The SDK preserves aliases
verbatim and keeps unknown descriptor and running-image fields explicit. It can
replay from a relocated workspace with retained bytes, through local reads.
Live correlation and verification of a running image remain separate work.

## Optional original OCI manifest and Pod status

A caller may explicitly select a third acknowledged evidence record with role
`oci-image-manifest`, media type `application/vnd.oci.image.manifest.v1+json`,
source `image.oci-manifest` version `1` and the owning workspace. Its scope
must equal the artifact scope from the verified native scan. The cluster
observation keeps the scope of its own original Kubernetes List acquisition.
This record contains at most 64 KiB of original OCI single-image manifest JSON.
Its SHA-256 must equal the digest in the declared image reference. Its config
descriptor must identify the exact config admitted from the native scan.
Only plain OCI image descriptors with supported layer media types are admitted.
The producer retains its own original bytes, workspace acknowledgement and
provenance. A tag, index, synthetic translation of a manifest or registry
lookup cannot establish this match.

This path attributes a digest to the selected manifest bytes. It makes no
claim about registry publication or current reachability. A saved Running Pod
can report use of the config when a unique regular container with the original
name has a running state, a containerd container ID and the selected manifest
image ID. Missing, waiting, duplicate and mismatched observations remain unknown.
Deployment templates have configuration only. All three source records and the
saved workspace/model revisions are rechecked before returning the result.
