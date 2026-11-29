# Experimental CVSS 3.1 Base calculation

`CalculateCvss31Base` takes one complete v3.1 Base vector. It validates the
eight metric selections, computes the Scope-sensitive score with exact
arithmetic, and returns the canonical vector and score in integer tenths.
`DisplayScore` renders one decimal digit. `ToDict` returns detached result data.

The calculation is an explicitly selected derived assessment. See
`docs/INTELLIGENCE_CVSS31_BASE.md` and ADR 0160.

::: fuzzy1337.intelligence_cvss31_base
