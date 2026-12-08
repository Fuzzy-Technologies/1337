# Retained gRPC declaration inventory

Select one previously acknowledged descriptor acquisition in an owned workspace.
Use the exact manifest identity from its evidence record.

```text
1337 api review-grpc WORKSPACE --evidence sha256:MANIFEST --json
```

The command reads [ProtoJSON](https://protobuf.dev/programming-guides/json/)
in lowerCamelCase form from an original `google.protobuf.FileDescriptorSet`.
The profile accepts up to 256 KiB, 64 files, 128 services, and 512 methods per
selection. File-level metadata, method options, and message bodies remain in
the original. The view projects declaration names, absolute protobuf type
names, and streaming flags. It uses `unary`, `client-streaming`,
`server-streaming`, and `bidirectional-streaming` for the four flag pairs.

An empty descriptor set can omit the `file` field or supply an empty array.
Both encodings produce an empty declaration inventory and keep their own
original byte digest. A null `file` value is outside this profile.

Retain already-owned, non-secret descriptor bytes through the workspace's
existing evidence owner. Use role `grpc-descriptor-set`, media type
`application/json`, source ID `inventory.grpc-descriptor`, and the selected
workspace and scope references. The existing acknowledgement must register
both the exact evidence manifest ID and raw reference. The view records the
input's declared source version and compiler tool version independently.

Successful JSON includes the exact source SHA-256, byte length, retained
manifest identity, and original JSON Pointer for each declaration. The
qualified IDs are independent of descriptor order. The original bytes and
workspace can be moved together and reviewed again with the same manifest ID.
A single-source review describes the selected acquisition. Protobuf types are
shown as declarations without resolution. Review runs without network access
and makes no writes to the original, model, or workspace.
Before publishing a result, the command rechecks the workspace, scope and
selected acquisition manifest.

## Compare two retained acquisitions

```text
1337 api review-grpc WORKSPACE --evidence sha256:BASELINE --compare-evidence sha256:COMPARISON --json
```

Both acquisitions must be acknowledged by the same workspace. The command
verifies both original manifests and byte references and rechecks the shared
workspace, each selected scope and both manifests before publishing the
comparison. The JSON contains `baseline_source` and `comparison_source`
with the exact provenance of each original.

The comparison matches qualified method IDs. `added` and `removed` contain
the corresponding declaration and its original pointer. `changed` includes
both declarations and their pointers when an input type name, output type name,
or streaming mode differs. Entries in each list are sorted by method ID.
Pointer movement by itself yields no difference. Identical declarations yield
empty lists and zero counts, including when both selections are the same
manifest. The human output reports the three counts.

An empty comparison selection reports removal of all declarations in the
selected baseline. An empty baseline reports additions from the comparison
selection. A missing or unverified selection still fails review.

The JSON `service_changes` object shows added and removed service declarations
independently of the method counts. Service identities are qualified and kept in
sorted order. An added service points to the comparison original and a removed
service points to the baseline original. Moving the pointer alone leaves
membership unchanged. Empty service declarations participate in the comparison.

The comparison reports declaration metadata. Wire and schema compatibility
require inspecting message bodies, field descriptors, and options.

Exit `2` means the selection syntax was refused, `4` means a source or
owner check failed, and `130` means review was interrupted. The JSON
inventory is empty on refusal.

When an original contains malformed JSON or invalid UTF-8, direct Python
review and comparison calls raise a fixed `ValueError`. The exception chain
omits the decoder error, which may contain the original descriptor.
