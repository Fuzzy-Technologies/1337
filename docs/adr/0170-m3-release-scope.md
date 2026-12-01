# ADR 0170 — Distribute the M3 workbench as Community 0.4.0

Accepted on 2026-12-01 for [milestone M3](https://github.com/Fuzzy-Technologies/1337/milestone/4).

## Decision

Publish the evidence store, canonical findings, attributed intelligence, versioned reference mappings and report exporters as a separately tested 0.4.0 release. Preserve the workspace formats needed to reopen recorded assessments. The seven-input offline example demonstrates tracing a finding to its evidence and sharing its report with another reviewer. Selected public intelligence feeds supply reference data for these reviews.

The release branch carries its own source, installed package, tests, documentation and examples. Target execution, scanner integrations and work assigned to later milestones continue on the [development line](https://github.com/Fuzzy-Technologies/1337/tree/d5aa615f35774bde7598c1121bcfcf70c80a1502). A release-scope change must be reviewed on the release branch. The release exclusions must not be merged back into development.

## Publication

Accept the wheel built from the release sdist, including a clean installation, evidence verification after relocation and the four export formats. Publish the exact approved master commit, its own annotated tag, distributions, release notes and versioned API reference. The [0.3.0 source](https://github.com/Fuzzy-Technologies/1337/tree/v0.3.0), its original GitHub assets and its PyPI files remain the historical edition.
