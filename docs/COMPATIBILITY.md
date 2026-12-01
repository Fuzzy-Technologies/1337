# Public Compatibility Contract

This is **Compatibility Contract v1** for 1337 Security Workbench. Each release has its own package version. Machine-readable schema families have independent integer versions, starting at `1`.

## Stability classes

| Class        | Promise                                                                                               |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Stable       | An explicitly documented public contract. Breaking changes follow the release and schema rules below. |
| Experimental | A documented interface under development. Changes are recorded in the release notes or changelog.     |
| Internal     | Implementation details may change between builds.                                                     |

Consumers should rely on the documented fields and statuses of a versioned schema. Human-readable terminal formatting and internal module layouts may change. The [0.4.0 Python API reference](https://fuzzy-technologies.com/1337/api/0.4.0/en/) lists the selected SDK interfaces.

## Community 0.4.0

This release packages the M3 evidence, findings, intelligence and reports workflow. For pipelines that run experimental live checks from [v0.3.0](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0), keep the earlier package pinned and use its [operator manual](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/). Agreement of schema version numbers alone does not establish that an earlier workspace's contents are supported by this release.

| Contract family            | Version | Status       | What a consumer can verify                                                                                                                                                                                    |
| -------------------------- | ------: | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Workspace and model        | 1       | Experimental | The [workspace](WORKSPACES.md) and [Security Object Model](SECURITY_MODEL.md) retain their identities, revisions and attributed relations after relocation as a complete directory.                           |
| Evidence store             | 1       | Experimental | The [evidence store](EVIDENCE.md) verifies retained content against its recorded size and SHA-256.                                                                                                            |
| Findings                   | 1       | Experimental | The [finding schema](../contracts/finding.schema.json) identifies the subject, check and location. [Detections and triage](FINDINGS.md) retain their attribution.                                             |
| Vulnerability intelligence | 1       | Experimental | Source documents have their own digests and receipts. [Local inspection](INTELLIGENCE_CLI.md) checks the selected snapshot against its source.                                                                |
| Standards mapping pack     | 1       | Experimental | Each [mapping](STANDARDS_MAPPING.md) identifies exact framework versions, its rationale, source citations and review state.                                                                                   |
| Reporting and export       | 1       | Experimental | The [model report](../contracts/report.schema.json) and [export result](../contracts/report-export-result.schema.json) have separate schemas. One verified workspace can produce HTML, JSON, SARIF and JUnit. |

### Interpreting scores and saved results

A finding keeps its recorded severity, confidence, disposition and evidence as source intelligence is inspected. A CVSS value belongs to the publisher's record. A separate [CVSS 3.1 Base calculation](INTELLIGENCE_CVSS31_BASE.md) can test a score against a supplied vector. The [five-level FuzzyRoutines interpretation](FUZZY_ASSESSMENTS.md) retains the original numeric score and the scale used to interpret it. The model represents missing information explicitly.

The [operator guide](https://fuzzy-technologies.com/1337/guide/en/) documents how to run the fixed saved-portal demo, relocate a review, export the model and compare two saved responses. Command outputs include their own revision or status fields where documented. Check the process exit status before accepting an artifact.

The [Stable schema-1 extension manifest from v0.3.0](https://github.com/Fuzzy-Technologies/1337/blob/v0.3.0/contracts/extension-manifest.schema.json) remains available with that release.

## Release and schema changes

Before 1.0, intentional breaks to Stable contracts require at least the next minor release. A patch release preserves Stable contracts. From 1.0 onward, an incompatible Stable-contract change requires a major release, compatible features may use a minor release, and compatible fixes use a patch release.

A compatible addition can keep the existing schema version if earlier valid documents retain their meaning. Removing a field or changing its meaning incompatibly requires a new schema version. Consumers must reject unknown versions explicitly. Producers review impacts, run contract tests and document externally visible changes and migrations.

Stable interfaces are deprecated before removal whenever practical. During the 0.x series, a deprecated Stable interface should normally remain available for at least one subsequent minor release. An accelerated change for a security fix must document the migration.
