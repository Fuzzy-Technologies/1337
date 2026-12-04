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
Output describes only the selected acquisition. Protobuf types are shown as
declarations without resolution. Review runs without network access and makes
no writes to the original, model, or workspace.

Exit `2` means the selection syntax was refused, `4` means a source or
owner check failed, and `130` means review was interrupted. The JSON
inventory is empty on refusal.
