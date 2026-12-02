# Evidence-linked report projections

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
