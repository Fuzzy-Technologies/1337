# Offline firmware deployment inventory

`fuzzy1337.firmware_inventory` is an Experimental version-one SDK for
integrating a declared software build, firmware artifact and deployment into an
existing [Security Object Model](SECURITY_MODEL.md). It accepts authorized,
non-secret UTF-8 JSON bytes supplied by the caller. A vendor or fleet adapter
converts its data into this contract before calling the importer. See
[ADR 0170](adr/0170-passive-firmware-deployment-import.md) for the model decision.

## Source contract

The document contains these exact fields. Total size is 1 to 65536 bytes. Text
values are 1 to 160 printable characters with no outer padding. IDs and keys
start with a lowercase ASCII letter, then use lowercase letters or digits.
A dot, underscore or hyphen may separate these runs. JSON keys must be unique.

| Field             | Meaning                                                               |
| ----------------- | --------------------------------------------------------------------- |
| `schema_version`  | Integer `1` for the supported profile.                                |
| `workspace_id`    | Exact ID in the existing local workspace metadata.                    |
| `source_id`       | Machine-readable identifier of the supplying source.                  |
| `source_version`  | Version of the supplying source.                                      |
| `scope_reference` | Opaque source attribution for the supplied facts.                     |
| `observed_at`     | ISO 8601 timestamp with an explicit UTC offset.                       |
| `build_artifact`  | `key` and `declared_sha256` for the software build artifact.          |
| `firmware`        | `key`, `declared_sha256`, and `version` for the firmware artifact.    |
| `deployments`     | Array of 1 to 32 records containing a unique `compute_unit_key` each. |

Both `declared_sha256` fields contain exactly 64 lowercase hexadecimal digits.
The declarations refer to the named artifacts. The independently computed SHA-256
in the evidence receipt identifies the original JSON bytes. Artifact keys belong
to the named workspace. A distinct declared release can use a new firmware key.

## Persisted records and custody

- The build uses `build-artifact/<key>` as an Asset key with
  `artifact_kind: software-build`. An existing build Asset with this identity
  and marker lets the import join pre-existing software-supply-chain records.
- The firmware and compute unit use `robotics/firmware/<key>` and
  `robotics/compute-unit/<key>` as Asset keys. The firmware retains its
  `declared_sha256`, `version` and `build_artifact_reference` attributes.
- An attributed `related-to` edge points from build to firmware, with
  `relationship: firmware-build-source`. Each declared `deployed-on` edge
  points from firmware to one compute unit. These declarations describe
  inventory relationships. Reachability needs its own qualifying evidence.
- Every Asset and edge cites the exact original JSON evidence in its model
  provenance. A `robotics-firmware-source` observation on the firmware records
  the immutable evidence manifest ID for reopening with `LocalEvidenceStore.Get`.

Conflicting role markers, a changed digest at an occupied key, a changed
firmware version or a changed build binding are rejected before publication.
An occupied build-to-firmware edge requires the exact relationship marker.
Other attributes, provenance and edges are preserved. Compatible
subsequent records can add attribution or explicitly declare further deployments.
These are cumulative recorded facts. An omitted deployment establishes no change
in deployment state. Artifact contents, signature trust, active installation
and device state require separate evidence and are outside this profile.

The importer verifies the original manifest and blob before committing the model
with an expected revision. A failed model save can leave reusable original
evidence. Retrying the same bytes after a successful save verifies the existing
original and adds no revision. The receipt gives the model revision at that
successful call. A missing or corrupt recorded original causes replay to fail.

## Synthetic example

Create a workspace for the example with `1337 workspace create workspace --id
firmware-example --name "Firmware example"`. Save this supplied fixture as
`firmware.json`.

```json
{
  "schema_version": 1,
  "workspace_id": "firmware-example",
  "source_id": "synthetic.firmware-inventory",
  "source_version": "1",
  "scope_reference": "scope:synthetic-inventory",
  "observed_at": "2026-01-01T00:00:00Z",
  "build_artifact": {
    "key": "controller-build-1",
    "declared_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "firmware": {
    "key": "controller-firmware-1",
    "declared_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "version": "1.0"
  },
  "deployments": [{"compute_unit_key": "controller-a"}]
}
```

Run the following using the installed SDK from the parent directory of the
workspace and fixture.

```python
from pathlib import Path

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.firmware_inventory import ImportFirmwareInventory
from fuzzy1337.model import LocalModelStore

workspace = Path("workspace")
with Path("firmware.json").open("rb") as source:
    original = source.read(65537)

receipt = ImportFirmwareInventory(workspace, original)
model = LocalModelStore(workspace).Open()
evidence = LocalEvidenceStore(workspace / "evidence")
record = evidence.Get(receipt.evidence.evidence_id)
assert evidence.Read(record.reference) == original
assert model.revision == receipt.modelRevision
print(receipt.buildArtifactReference, receipt.firmwareReference, receipt.deploymentReferences)
```
