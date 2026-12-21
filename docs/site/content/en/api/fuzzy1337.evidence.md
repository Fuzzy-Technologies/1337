# Read saved evidence { #fuzzy1337evidence }

A saved acquisition has two digests. Its evidence ID identifies the manifest,
which records the collection context and a reference to the original bytes.
The reference contains the SHA-256 and size of those bytes. Two acquisitions
of identical bytes can have different IDs when their collection context differs.

Open `LocalEvidenceStore` with the existing evidence directory. Given a saved
evidence ID, [`ReadManifest()`](#fuzzy1337.evidence.LocalEvidenceStore.ReadManifest)
validates the manifest against that ID and returns an `EvidenceRecord`.
To check the artifact itself, pass `record.reference` to
[`Read()`](#fuzzy1337.evidence.LocalEvidenceStore.Read). It returns the original
bytes after checking the locator, byte count and digest. To check every linked
artifact in a saved model without retrieving the bytes yourself, use
[`VerifyReportEvidence()`](fuzzy1337.reporting.md#verify-linked-evidence).

::: fuzzy1337.evidence
