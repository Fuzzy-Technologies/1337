# Deterministic report formats

[`RenderHtml()`](#fuzzy1337.report_formats.RenderHtml) takes a `ReportSnapshot`
and returns a deterministic, self-contained HTML report as UTF-8 bytes for
offline viewing. It renders retained findings, execution outcomes, and evidence
reference metadata with the recorded integrity status. To show verified byte
integrity, pass the snapshot returned by
[`VerifyReportEvidence()`](fuzzy1337.reporting.md#fuzzy1337.reporting.VerifyReportEvidence).
Write the returned bytes to a file when you need a saved report.

An invalid input type or output larger than 32 MiB raises `ValueError`.

::: fuzzy1337.report_formats
