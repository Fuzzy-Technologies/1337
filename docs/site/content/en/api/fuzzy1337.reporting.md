# Evidence-linked report projections

## Inspect a saved model revision { #inspect-a-saved-model-revision }

[`ReportSnapshot`](#fuzzy1337.reporting.ReportSnapshot) projects one immutable
`ModelState` in memory. The constructor raises `ValueError` if the model's
canonical JSON exceeds 8 MiB. Use
[`LocalModelStore.Open()`](fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open)
to read an existing model. Run this example from the directory where you ran
the [saved web demo](../index.md#try-the-release), or set `root` to the directory
of your workspace.

```python
from pathlib import Path

from fuzzy1337.model import LocalModelStore
from fuzzy1337.reporting import ReportSnapshot

root = Path("portal-review/workspace")
snapshot = ReportSnapshot(LocalModelStore(root).Open())
document = snapshot.ToDict()

print("Model revision:", document["model_revision"])
print("Snapshot SHA-256:", document["snapshot_sha256"])
print("Saved findings:", document["summary"]["findings"])
print("Scan completeness:", document["scan_completeness"])
```

The digest covers the canonical model JSON, including the revision and
provenance. An empty model produces zero saved findings. The projection always
reports `scan_completeness` as `not-assessed`, and its initial
`evidence_integrity.checked_references` list is empty even when the model links
to evidence.

## Verify linked evidence { #verify-linked-evidence }

[`VerifyReportEvidence()`](#fuzzy1337.reporting.VerifyReportEvidence) takes a
`ReportSnapshot` and the owning workspace directory as a `Path`. It checks that
the workspace ID matches the snapshot. For each unique evidence reference in
the snapshot's object, relation, and observation provenance, it checks the
canonical blob locator and verifies the stored bytes against the recorded
length and SHA-256 digest. After every check succeeds, it returns a new
immutable `ReportSnapshot` that records the checked references. This read-only
check covers byte integrity at the time of verification.

An invalid input, a mismatched workspace ID, a missing workspace directory, an
unsafe workspace storage path, malformed workspace metadata, or a noncanonical
evidence locator raises `ValueError`. Missing, unsafe, unreadable, or corrupt
evidence files raise `EvidenceError`. Missing or unreadable workspace metadata
raises `OSError`.

::: fuzzy1337.reporting
