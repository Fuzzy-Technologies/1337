# fuzzy1337.firmware_inventory

Experimental version-one SDK for importing caller-supplied JSON inventory into
an existing workspace. The import retains the original JSON as evidence and
records an attributed software build → firmware → compute unit chain in the
shared model. The exact workspace ID and stable keys come from the supplied
record. SHA-256 values for the two artifacts are source declarations. The
importer verifies the separately retained original JSON bytes.

Use `ImportFirmwareInventory(workspaceRoot, payload)` with up to 65536 bytes of
UTF-8 JSON. Its exact top-level fields are `schema_version` (integer `1`),
`workspace_id`, `source_id`, `source_version`, `scope_reference`, `observed_at`
(with a UTC offset), `build_artifact`, `firmware`, and `deployments`.
`build_artifact` contains `key` and `declared_sha256`. `firmware` also includes
`version`. Each deployment contains `compute_unit_key`. Supply one to 32 unique
compute-unit keys. Artifact and compute-unit keys use the same lowercase
identifier grammar as source IDs. Replaying a byte-identical saved source
verifies the existing evidence before returning the current model revision.

::: fuzzy1337.firmware_inventory
    options:
      members:
        - FirmwareInventoryImport
        - ImportFirmwareInventory
