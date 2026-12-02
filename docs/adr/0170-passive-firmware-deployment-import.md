# ADR 0170: Passive firmware deployment import

## Status

Proposed for M4 Task #176 under ADR 0011.

## Decision

An Experimental Python SDK importer accepts one finite version-one UTF-8 JSON
record from a caller-owned source. The record names its existing workspace,
source, collection time and scope attribution. It explicitly declares one
software build artifact, one firmware artifact and up to 32 deployments of that
firmware to compute units. Vendor and fleet adapters translate their own records
into this profile outside Core.

A workspace-owned key binds each artifact to a shared Asset. The software build
uses `build-artifact/<key>` and `artifact_kind: software-build`. The firmware
and compute units use the existing robotics identities. Artifact SHA-256 values
remain attributed declarations. The importer validates their syntax and verifies
the integrity of the original JSON evidence in the shared evidence store.

The build Asset points to the firmware Asset through `related-to` with the
`firmware-build-source` relationship attribute. The firmware points to each
compute unit through the existing `deployed-on` relation. The importer uses the
canonical stores and retains separate provenance for every normalized record.
A source observation names the verified evidence manifest. Existing shared
Assets and edges can join the imported identities. Conflicting identity markers,
digests, firmware version or build bindings are refused before publication.
Multiple records can attribute matching facts or add explicitly declared
relationships. An omitted deployment establishes no change to a previous fact.

Original evidence is retained and verified before the modeled facts are saved
with the shared compare-and-swap revision. A model save failure may leave
reusable evidence. A matching replay verifies the retained manifest and blob,
then returns the existing model revision. A recorded import with missing or
corrupt evidence fails. The profile only interprets supplied metadata. Evidence
verification establishes the integrity of the JSON record. Firmware contents,
signatures, permissions, current operational state and reachability remain
outside the profile.
