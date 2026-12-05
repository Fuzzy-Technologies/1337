# Evidence-linked reports

`fuzzy1337.reporting` and `fuzzy1337.report_formats` are Experimental library
contracts implementing [ADR 0039](adr/0039-evidence-linked-report-projections.md).
They render one canonical model revision as offline HTML, schema-v1 JSON,
SARIF 2.1.0, or JUnit XML. No exporter scans, authorizes execution, saves model
state, invents paths, or establishes compliance.
The three report/context dataclasses and their methods, `VerifyReportEvidence`,
and the four documented format exporters are Experimental. Validation, escaping,
fragment, and bound helpers remain Internal despite their house-style names.

## Source and integrity

`ReportSnapshot(state, reference_bindings=())` owns an immutable view of an existing
`ModelState`, bounded by the canonical snapshot byte limit. The exact model content
SHA-256, workspace ID, revision, normalized findings, actual stored relations,
observation history, and original execution outcomes remain attached to the view.
Counts describe retained interpretations, not scanner coverage or proved
vulnerabilities. `scan_completeness` is always `not-assessed`.
`failed_execution_records` counts distinct complete provenance records whose
execution outcome is not `succeeded`. The same run attributed to different targets
can yield multiple records; this is not a count of distinct acquisitions or jobs.
Conflicting source outcome records remain visible rather than being resolved by
an inferred run identity.

Pure reports retain all linked artifact references as unverified.
`VerifyReportEvidence(report, workspace_root)` checks actual workspace ownership
and each unique reference through `LocalEvidenceStore.Read`, then returns a new
checked projection. Missing, unsafe, corrupt, or incorrectly sized bytes fail the
whole verification. The original report and all stored files remain unchanged.
Verification describes exact byte integrity at projection creation. It does not
authenticate source claims or upgrade failed execution into a successful scan.
Re-verification is explicit; a previously checked projection is not a live health
monitor of files that might later disappear.
Replacing a projection, its model, or its reference context resets its checked
markers; callers must explicitly verify the resulting projection again.

No acquired raw bytes, local workspace path, or wall-clock generation time is
embedded. Exported model/context metadata must already be authorized and non-secret
under the existing model contract; these APIs do not discover or redact secrets.
Every output is bounded to 32 MiB and oversized output fails before publication.

```python
from pathlib import Path

from fuzzy1337.model import LocalModelStore
from fuzzy1337.reporting import ReportSnapshot, VerifyReportEvidence
from fuzzy1337.report_formats import RenderHtml, SerializeJson, SerializeSarif, SerializeJunit

root = Path("owned-workspace")
report = ReportSnapshot(LocalModelStore(root).Open())
checked = VerifyReportEvidence(report, root)
html_bytes = RenderHtml(checked)
json_bytes = SerializeJson(checked)
sarif_bytes = SerializeSarif(checked)
junit_bytes = SerializeJunit(checked)
```

The caller owns file publication and downstream transport. A report JSON document
is a projection, not a second model snapshot format; only its embedded `model`
member can pass through the existing canonical model decoder.
For the explicit bounded JSON/SARIF/HTML/JUnit CLI/shell
consumer, see [Offline report export](REPORT_EXPORT.md). It reads existing saved
state through these owners and never starts a scan.

## Reading the HTML report

The report starts with a readable result and recorded execution outcomes. Saved
hosts, ports, services and web addresses appear in tables; findings explain the
subject, check, disposition, confidence attribution, available remediation and
linked evidence without requiring a reader to open JSON. Source data that was not
recorded stays unknown. Discovery records describe objects and responses; a zero
finding count does not establish that a target is secure. A resolved disposition
alone does not establish a successful repeated check.

The HTML renderer groups inventory rows by stored object kind and indexes finding
history by canonical subject reference in a single pass. Inventory follows
canonical order by default. Ports show saved integer port numbers lowest first.
Web addresses show saved integer HTTP statuses highest first so recorded HTTP
errors appear before successful responses. Equal values keep canonical order.
Rows with missing or non-integer values follow the integer rows in canonical
order. Missing values show Not recorded.

Use the Asset types links to jump to populated inventory groups. Each link and
heading show the count in the retained snapshot. Each table uses its visible
heading as its accessible name. The scroll region shares that name and supports
keyboard focus. Groups with more than 50 rows open on the first page. Row-range
links focus a page within the same table. A link to an individual asset opens
its page. While a findings filter is active, all matching rows are shown across
the group's pages. The printed report includes every retained row.

Follow a link in the inventory's Findings column to open the corresponding
finding card. Other retained objects show links when a finding names them as its
subject. Links use the exact saved subject reference and cover all dispositions.
With findings is available when the snapshot contains both objects with saved
findings and objects without them. Without findings is available for manual
review whenever at least one object has no saved findings. Security and check
coverage remain unassessed. All restores the full inventory. Group counts and
the printed report describe the full snapshot.

Use the Findings disposition links to jump to open, confirmed, dismissed or
resolved findings. Each populated group shows its count and keeps its findings
in canonical order.

When the snapshot contains several dispositions and saved severities, the
summary table shows the finding count at each intersection. Select a nonzero
count to read the corresponding cards and follow their subject or evidence
links. Zero counts describe the saved records only. Show all findings clears
the selection. Printed reports and readers without filter support retain the
counts and the full set of cards.

Expand Findings by saved severity to compare findings across dispositions.
The index lists critical through informational findings before Unknown and
keeps canonical order within each severity. Each row links to the finding card
and the saved subject. When the index exceeds 50 rows, it starts with the first
page open. A row-range link opens its page and focuses the scrollable table of
up to 50 rows. Use a page heading to open or close its table manually. The print
view uses the full finding cards for paginated indexes.

Use the saved severity filter to show matching cards, including Unknown when
present. All restores the full view, as does a link to another report section or
record. Disposition counts describe the full snapshot.

A finding's evidence link uses the number on its row in the Evidence table.
Follow the link to focus that row and read the retained reference and its
byte-integrity status. Open **View findings** on the row to return to any
finding that cites that exact evidence reference. Different roles for the
same stored bytes keep their own links. Rows without linked findings show
**None**.

The Evidence section shows totals for unique, byte-verified and unchecked
references in the saved model. Repeated citations of one reference count once.
Different roles for the same stored bytes count separately. The section shows
zeroes when the model has no retained references. A pure projection labels its
rows **Bytes unchecked**. Explicit verification labels the rows **Bytes verified**
for the bytes read at verification time. Verifying the workspace again checks
the current files.

Finding-intelligence cards keep source origin, publisher, version, date,
freshness, explicit candidate association and unmatched identifiers visible.
CVSS technical severity, KEV known-exploitation assertions and EPSS forecasts
remain separate. The report does not determine whether a target is affected from
an identifier association. Independent affected-product or CVSS2 inspection is
not inferred when those data are absent from the retained observation.

An actual retained CVSS base score also receives a
[five-level FuzzyRoutines interpretation](FUZZY_ASSESSMENTS.md). The source score,
normalized Finding severity and UFS linguistic presentation remain distinct.
Membership meters show grades from zero to one; these are not probabilities or
action priorities. Missing scores stay unknown. The full grade trace, exact
library version, scale profile and selection rule remain in technical details.

Digests, canonical identifiers, JSON, complete provenance and observation history
remain accessible through native expandable details. Stored relationship links
use readable object labels and do not infer attack paths. Open **Relationship
provenance** to follow each saved reference directly to its Evidence row. The
report needs no running target, script, CDN or external image. This presentation
decision is recorded in [ADR 0121](adr/0121-readable-offline-assessment-reports.md).

## Reference context

`ReportReference(family, external_id, catalog_version)` produces fixed publisher
HTTPS links for `cve`, `cwe`, `capec`, `attack`, `atlas`, and `owasp-top10`.
Identifier/version fields may come from existing Intel or standards identities;
the report creates no reference catalog. ATT&CK sub-technique IDs receive canonical
path navigation. OWASP Top 10 currently supports the exact 2021 catalog; other
OWASP editions/frameworks need an explicit additional link contract.

Except for the versioned OWASP route, the link opens the publisher's current page;
the caller's historical catalog version remains visibly separate. Syntax acceptance
does not prove upstream membership, pin the remote content, or acquire that page.
Arbitrary source/remediation URLs remain inert text; credentials, query injection,
traversal, unsupported families, controls, and invalid UTF-8 cannot enter fixed
link identity fields.

`FindingReferences(finding_reference, references, rationale, provenance)` associates
explicit contextual links with a finding that exists in the same report snapshot.
Attribution must contain evidence already linked to that finding. A rationale is
required, no more than 32 unique references may be supplied per finding, and the
report permits at most 1024 unique finding bindings within a 1-MiB context bound.
Context is labelled `attributed-context`; it is not a verified classifier match,
approved mapping, observed technique, or fulfilled control. Reports never infer
relations by parsing finding summaries or traversing a mapping pack.

## Format semantics

| Output | Contract                                                                                                                                                                                                                                                                                         |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| HTML   | Self-contained report with light and dark themes, readable findings and five-level UFS meters. Native disclosures expose recorded operations, inventory and evidence links. The report works offline without scripts or remote assets.                                                           |
| JSON   | Exact schema-v1 projection at `contracts/report.schema.json`, including original model content and integrity/context metadata.                                                                                                                                                                   |
| SARIF  | Version `2.1.0`; only open/confirmed findings become results. Dismissed/resolved findings remain in run properties. Snapshot, context, outcomes, and byte-integrity metadata stay attached. No passed checks, physical source coordinates, successful invocation, or fixed baseline is inferred. |
| JUnit  | One case per retained finding; open/confirmed dispositions fail, dismissed/resolved dispositions skip. Zero findings mean zero cases, not a completed clean scan. Snapshot, context, outcomes, and integrity properties accompany the XML.                                                       |

HTML opens in dark mode. The moon or sun at the top switches the current
document's appearance. The dark theme follows the
[Fuzzy Technologies site palette](https://github.com/Fuzzy-Technologies/fuzzy-technologies.github.io/blob/3fe02cccada207a1326be4dbebc6d67694cc4ec6/static/style.css).
Membership colors follow the `Min`, `Low`, `Med`, `High`, `Max` order of the
[FuzzyRoutines scale figure](https://github.com/Fuzzy-Technologies/FuzzyRoutines/blob/e57fc720068743b24d667d3d0e3e4cc3012c963c/tools/generate_guide_figures.py#L110-L129).
The light palette uses darker versions of those hues. Finding severity uses
the same sequence from informational to critical, with a neutral unknown.

SARIF severity adapts unknown/medium to `warning`, informational/low to `note`, and
high/critical to `error`; original normalized severity/confidence remains in result
properties. These are presentation levels, not recalculated risk. The adapter is
validated against the pinned official
[OASIS SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json).
JUnit is a documented interoperability adapter rather than a claim of a universal
JUnit schema or actual test execution duration.

HTML/XML rendering displays controls and bidirectional formatting characters as
visible escapes before encoding. JSON preserves exact canonical normalized strings.
DOM tests verify tag/attribute safety, fixed hyperlink targets, unique/resolved
fragments, native interaction, and the dark default without executing a browser.

## Verification

```bash
uv run --locked --extra dev pytest -q -o addopts='' \
  tests/unit/test_reporting.py tests/contract/test_reporting_contract.py \
  tests/integration/test_reporting_integration.py
```

The tests include hostile serialization, dispositions, failure attribution, byte
bounds, strict schema checks, four golden artifacts, real artifact reads,
corruption/ownership failures, workspace relocation, and unchanged stored files.
The bounded JSON/SARIF/HTML/JUnit product command has its own
[consumer verification](REPORT_EXPORT.md#verification). Live jobs, mature graph analysis, source catalog synchronization and automatic
standards conclusions remain separate capabilities. Installed guided-assessment
acceptance exercises the assembled renderer through the product export command.
