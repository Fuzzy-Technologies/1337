# fuzzy1337.findings

[`Findings()`](#fuzzy1337.findings.Findings) reads a `ModelState` in memory and
returns an immutable tuple of normalized `Finding` records in canonical object
reference order. Each record retains its saved disposition and carries evidence
references in its provenance. Omit `status` or pass `None` for every disposition.
Pass a `FindingStatus` member such as `FindingStatus.OPEN` to select one
disposition. If no findings match, the result is an empty tuple.

An invalid `state` type or an invalid `status` filter, such as the string
`"open"`, raises `ValueError`.

::: fuzzy1337.findings
