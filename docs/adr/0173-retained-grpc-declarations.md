# ADR 0173: Retained API protocol inventories

- Status: Proposed
- Date: 2026-12-03
- Related work: #206, #143

## Context

Some API inventories already retain protobuf descriptors as owned local
evidence. The gRPC service and method declarations have distinct identities
and streaming semantics that an HTTP request model cannot represent.

## Decision

Add a read-only review operation over one explicitly selected and acknowledged
descriptor acquisition. The profile admits bounded canonical lowerCamelCase
ProtoJSON and requires the exact recorded workspace, scope, acquisition and
blob reference before reading the blob. The existing evidence owner verifies
the manifest identity and complete bytes. The view rechecks the selected
workspace and scope after reading. It publishes only a terminal result.

Project qualified service and method identities, declared absolute message
type names and the streaming mode derived from its two flags. Preserve original JSON Pointers
alongside the original source digest and version attribution. Raw file
metadata, options, message bodies, and source comments stay in the original.

The profile describes declaration metadata. It adds no transport, execution
authority, model mutation or credential handling. The wider WebSocket,
traffic-derived, and runtime gRPC requirements remain tracked in #206.

The same retained-evidence verification serves the read-only WebSocket
metadata review. A closed schema-one JSON record contains a pre-redacted
local key, source-declared capture state, and bounded ordered frames. The
view emits only an opaque workspace-and-scope identity, the original
coordinates, direction and frame class. Complete records declare contiguous
sequences. Incomplete records explicitly preserve their state and gaps.

## Verification

Exercise the offline product command and exact evidence owners with harmless
declarations. Verify all four streaming modes, identifier stability,
workspace relocation, rejected registrations, changed originals, parser
limits, and preservation of the original workspace bytes.
