# ADR 0174: Retained GraphQL SDL declaration review

- Status: Accepted
- Date: 2026-12-03
- Decision owners: Fuzzy Technologies
- Related work: #145, #143

## Context

An operator may have an owned SDL source when the service does not provide
introspection. The retained review route already attributes declared protocol
metadata to one exact acquisition. SDL fits that route and does not require an
endpoint selection or a model write.

## Decision

Add `1337 api review-graphql-sdl` for an explicitly selected registered
manifest. Require role `graphql-sdl`, media type `text/plain` and source ID
`inventory.graphql-sdl`. Reuse the read-only workspace, scope and original-byte
verification of retained API reviews. Preserve the existing JSON media type
default for gRPC and WebSocket.

Use the optional pinned [GraphQL-core parser](https://pypi.org/project/graphql-core/3.2.14/)
to parse a complete UTF-8 SDL document. Admit at most 128 KiB, 4096 tokens and
128 definitions. Reject executable definitions, invalid schemas, more than 32
root fields in total, more than 32 arguments per root field, and type wrappers
deeper than eight in the displayed declarations. Report one-based original
name positions and whether each argument has a default. Omit literal values
and descriptions from the view. Original evidence custody retains those bytes.

Return declarations as read-only JSON with the original content digest and
acquisition identity. The route has no model, template, credential, service
introspection or transport operation.

## Additive declaration comparison

An explicit `--compare-evidence` selects a second acknowledged SDL original in
the same workspace. Apply the existing limits to each original and keep the
same workspace revision and verified acquisitions through both reads. Refuse
the whole pair when either source is invalid or its custody cannot be verified.

Match root fields by operation kind and field name. Report added and removed
fields and differences in declared root type, return type and argument shape.
Argument shape includes name, type and default presence. The result retains
both source attestations and ignores declaration order, coordinates, literal
values and descriptions. The single-source inventory retains its original
format and source coordinates.

## Verification

Compare a hand-authored SDL fixture with an independent typed and coordinate
oracle. Verify the actual product route, original registration and media-type
checks, deterministic relocation, resource refusals and an absent parser.
