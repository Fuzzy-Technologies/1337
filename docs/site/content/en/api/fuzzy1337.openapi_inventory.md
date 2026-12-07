# fuzzy1337.openapi_inventory

This Internal module powers the read-only `api review-openapi` console and shell
command. Its callers select one or two original manifests that the existing
workspace acknowledges. It verifies the recorded acquisition and projects only
the JSON specification family, known declared sections and aggregate collection
counts. Both sides of a comparison carry their own original digest and
acquisition metadata.

The projection does no reference resolution and copies no source values or
member names. A matching structural summary does not establish byte identity.
See [Review retained JSON structure](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/OPENAPI.md#review-retained-json-structure).

::: fuzzy1337.openapi_inventory
