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
