# Local intelligence commands

`1337 intel import` reads one local CVE, CWE, KEV or EPSS document. It retains the original file, a normalized snapshot and the terminal receipt in an existing workspace. The file's declared publisher URL is attribution. Local inspection reads the retained bytes.

Follow the [training CVE walkthrough](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) to inspect a separate CVSS 3.1 source score alongside the fixed portal demo. The workspace keeps source assertions, finding severity and target applicability separate.

Dedicated profiles also support selected publisher data. The [local selected EPSS gzip workflow](INTELLIGENCE_EPSS_SELECTION.md) accepts explicit CVE IDs. The pinned HTTPS profiles for [CVE](INTELLIGENCE_CVE_HTTPS.md), [CWE](INTELLIGENCE_CWE_HTTPS.md) and [EPSS](INTELLIGENCE_EPSS_HTTPS.md) contact a catalog publisher only when the corresponding fetch command is selected. Their receipts have their own inspection commands.

Create a workspace first with `1337 workspace create`. Import requires all source
attribution to be supplied explicitly. For an owned synthetic EPSS fixture:

```bash
1337 intel import ./workspace ./owned-scores.csv \
  --feed first-epss-csv --catalog-version synthetic-1 --origin synthetic \
  --publisher 'Owned synthetic fixture' --source-url https://example.invalid/scores.csv \
  --license-name 'Apache-2.0 synthetic fixture' \
  --license-url https://example.invalid/LICENSE --scope scope:owned \
  --max-bytes 1048576 --json
```

Supported feed names are `cve-record-5`, `cwe-xml-7`, `cisa-kev-json` and
`first-epss-csv`. `--catalog-version` must match the selected parser's version
contract. `--origin` is `synthetic` or `external`; attribution is caller-declared
and does not authenticate a publisher. `--expected-sha256` optionally pins the
exact selected file bytes. The positive `--max-bytes` ceiling defaults to 16 MiB
and cannot exceed that bound. An oversized file produces a failure receipt and
at most the selected ceiling of retained original bytes. Receiver timestamps are
observed during import and cannot be supplied by the operator.

Keep the successful output's `snapshot_id` and `receipt_id`. Both are immutable
acquisition manifest identifiers of the form `sha256:<64 lowercase hex digits>`.
Select both explicitly to verify the original source and receipt:

```bash
1337 intel inspect ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --json
```

Replace the placeholders with the complete reported digests. Inspection checks
the owning workspace, exact raw manifests/bytes and source reparse, as well as
the selected successful local receipt. It writes no state. Moving the whole
workspace preserves these identities; copying its artifacts to a different
workspace does not transfer ownership. Failed imports report their terminal
state and retained record identifiers; they do not provide a successfully
verified selection for `inspect`, `preview` or `apply`.

`inspect`, `preview` and `apply` first select and read the snapshot and receipt through
the existing byte-bounded store. Before explicitly retrieving the original raw
record with `Get` or invoking the SDK's original-source reparse, selection checks
the receipt's integer byte ceiling (1 through 16 MiB), finite receiver timeout
(0.05 through 60 seconds), optional expected SHA-256 pin and the snapshot's
declared original-reference size against that ceiling. These preliminary checks
do not replace the owning raw manifest, byte-integrity and exact reparse checks.

## Selected source details

Default inspection keeps its existing bounded terminal summary. Select one or
more exact CVE/CWE identifiers to inspect source assertions without dumping the
whole catalog:

```bash
1337 intel inspect ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --identifier CVE-1900-9999 --json
```

Repeat `--identifier` for up to 64 unique identifiers. IDs are case-sensitive;
malformed, duplicate or excessive selections fail before source verification.
The complete selected detail document has a 1 MiB ceiling; excessive output
fails with `inspection-limit` rather than silently truncating records. No
identifier is inferred from a product, banner, description or another record.

Only selected inspection adds the Experimental `details` profile `1` to terminal
JSON. It retains the original snapshot reference, source/license/import
attribution once, requested and unmatched identifiers, and selected normalized
records. `target_applicability="not-evaluated"` and
`publisher_authentication="not-assessed"` remain explicit. Missing catalog
membership is not evidence of no vulnerability, exploitation or risk. Omit
`--json` for a source summary that explains each feed's meaning.

When at least one identifier matches, the text summary shows the verified
SHA-256 of the retained original source bytes, also available as
`source_sha256` in JSON. The `raw_id` identifies the retained evidence manifest.

For a matched EPSS record, the text summary shows the publisher's score
timestamp normalized to UTC alongside its probability and percentile. This
timestamp comes from the record's `effective_at` field.
For a matched KEV record, the text summary shows the catalog's remediation due
date alongside the required action. The date comes from the record's `due_date`
field.

For a selected CVE Record `5.2`/`5.2.0`, `cve_source_profiles` exposes the existing
independent inspection results without repeating snapshots:

- `applicability.containers` retains ordered CNA/ADP providers and source product
  declarations, including exact `affected`, `unaffected` and `unknown` statuses.
  These are source statements about versions, not a verdict about the target.
- `cvss2.assessments` retains source wrappers and asserted scores;
  `cvss2.base_calculations` separately links the existing exact base arithmetic
  through `assessment_index`, `algorithm` and integer `base_score_tenths`.
  A calculated score never overwrites or corrects the source's score.
- CVSS 3/4 source assessments remain separate in `records[].data.cvss`, retaining
  each version, vector, source base score and assessor. They are not combined.

Older supported CVE formats keep their ordinary assertions and report the extra
profiles as `unsupported-format`. A strict additional reader may report
`unsupported-content` without declarations when the source exceeds that reader's
supported structure; the independent other reader and verified base assertions
remain available. This does not declare the whole publisher document invalid.
Rejected CVEs expose no positive product or scoring assessments. An unmatched
CVE selection discloses no unrelated product/scoring profile.

Inspection writes no model state and grants no applicability review or execution
approval. It works after relocating the owning workspace and needs no network.

Preview a selected snapshot against an existing evidence-linked finding before
saving its candidate observation:

```bash
1337 intel preview ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --finding object:FINDING_DIGEST \
  --identifier CVE-1900-9999 --identifier CWE-89 --expected-revision 3 \
  --as-of 2026-10-15T00:00:00Z --max-age-seconds 86400 \
  --scope scope:owned --run run:explicit-review --json
```

Preview verifies the original source/receipt, selected saved finding and expected
revision, then runs the same proposal owner as apply. Its `preview` profile lists
new candidate observations with exact source/evidence links, explicit unmatched
IDs, age and staleness. EPSS freshness uses its score timestamp; the other feeds
use source acquisition time. This read-only result keeps `model_commit` at
`not-attempted` and `model_revision` at the saved revision; `proposed_revision`
describes the unsaved proposal. A repeated unsaved preview is deterministic.
An identical already-saved interpretation reports `already_applied=true` and no
new observations. Excessive output fails without partial printing.

Preview accepts the same original local snapshot family as apply. It works with
retained sources after relocation and never refreshes a source. Its revision
check reserves no future write: apply verifies the revision again before saving.

Apply a selected snapshot only to an existing evidence-linked finding, with
explicit interpretation and model concurrency inputs:

```bash
1337 intel apply ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --finding object:FINDING_DIGEST \
  --identifier CVE-1900-9999 --expected-revision 3 \
  --as-of 2026-10-15T00:00:00Z --max-age-seconds 86400 \
  --scope scope:owned --run run:explicit-review --json
```

Replace the identifiers, interpretation time and revision with actual selected
values. Repeat `--identifier` for additional exact identifiers, up to the existing
64-selection bound. `--as-of` needs a full timestamp with an explicit UTC offset
and cannot precede source acquisition. The freshness budget is explicit, from
zero to ten years in seconds. Stale and unmatched identifiers remain visible in
the saved observation; they do not become exploit applicability or reviewed
associations. Applying preserves finding severity, confidence, disposition and
original evidence. An identical interpretation replay is a no-op.

The same commands work in `1337 shell`, with complete explicit arguments. Shell
selection never supplies a workspace, finding, source or approval implicitly.
History retains only the `intel` namespace. Use `1337 intel import --help`,
`inspect --help`, `preview --help` or `apply --help` for the action's required arguments.

JSON mode prints one schema-v1 terminal document. Successful commands exit zero;
invalid setup exits two; failed acquisition, integrity or model storage exits
four; interruption exits 130. Output includes acquisition record IDs, source
digest/count and actual timestamps, and a confirmed model revision when saved.
It omits source bodies and filenames. A model save can finish before its
acknowledgement fails: `model_commit: unknown` means reopen the saved model before
retrying. A reported failure never implies that all evidence publication was
rolled back.

See [ADR 0069](adr/0069-explicit-local-intelligence-cli.md) and the
[acquisition contract](adr/0060-bounded-intelligence-snapshot-acquisition.md).
[ADR 0123](adr/0123-selected-intelligence-inspection.md) defines selected details
and their finite source/output boundaries.
[ADR 0149](adr/0149-read-only-finding-intelligence-preview.md) defines the unsaved
finding preview and its equality with the apply proposal.
