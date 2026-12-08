# fuzzy1337.grpc_inventory

The Internal declaration view reads an acknowledged gRPC descriptor original.
It preserves the exact manifest identity, source digest, recorded source and
tool versions, and pointers into the retained descriptor. Stable qualified
service and method identities describe the selected source. Method inventory
includes the declared input and output types and streaming mode.

The optional comparison reads two acknowledged descriptor originals in the
same workspace. It compares stable method identities and their declared types
and streaming modes. The separate `service_changes` object reports added and
removed service identities, including services with no declared methods. Each
side keeps its own source coordinates. The result does not establish protobuf
message or application compatibility.

The product route is `1337 api review-grpc`. It reopens the existing workspace,
scope and evidence owners. Endpoint identities, network execution and model
publication are outside this review profile. See
[gRPC declaration inventory](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/GRPC_INVENTORY.md).

If an original contains malformed JSON or invalid UTF-8, direct Python review
and comparison calls raise a fixed `ValueError` without chaining the decoder
exception. Its message omits the original descriptor. The CLI returns exit
code 4 and publishes no declaration inventory for that refusal.

::: fuzzy1337.grpc_inventory
