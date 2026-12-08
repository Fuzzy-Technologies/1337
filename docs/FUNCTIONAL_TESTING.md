# Functional testing

## Purpose

Functional tests execute an assembled 1337 behavior against repository-owned,
isolated targets. They do not use Internet demo systems or authorize testing of
any target outside the repository synthetic lab.

## Running the suite

Run the suite from the repository root:

```bash
uv run --locked --extra dev pytest tests/functional
```

Docker Compose is required for target-backed scenarios. When Docker Compose is
not available, target-backed tests are explicitly skipped; they are not reported
as passed. Ubuntu CI must run the same tests with Docker available.

## Scenario contract

Each container-backed scenario is declared in `tests/functional/scenarios.py`. It records:

- target identifier, provenance, version, and Compose service;
- required capabilities;
- setup and cleanup commands;
- deterministic health check;
- assessment command and impact profile;
- expected observations and findings;
- timeout.

`web-safe.health` proves the harness against the safe M0 target. It is not a
scanner-accuracy claim. `web-micro.contract` is the first known-answer pack:
its routes and simulation markers supply a finite TP/FP/FN/TN oracle for the
contract probe. Its canaries never execute commands, access files, make outbound
requests, or persist uploads.

`attack-path-mini` keeps a data-only graph scenario as its versioned contract and
adds a repository-owned executable lab. Five isolated containers realize the exact
Internet-to-business-event identifiers through controlled HTTP service hops. The
functional suite confirms the canonical path, proves the signing-key path remains
policy-blocked, applies identity hardening, verifies the resulting path break, and
resets the state. No host port or external target is used. This proves the lab and
oracle boundary without claiming that the later production graph engine is already
implemented.

Target-backed tests own a shared Compose lifecycle and are marked `serial`.
They execute after the independent pytest worker pool rather than competing for
containers, ports, or generated functional evidence.

## Lifecycle and evidence

Pytest fixtures own startup, health checks, teardown, and raw command evidence.
Each Compose command writes a JSON record under `functional-evidence/`; this is
generated local state and must not be committed. CI retains the directory when
available so a failed lifecycle can be investigated from its actual stdout,
stderr, argv, and exit status.

## Oracle metrics and capability matrix

`fuzzy1337.functional_metrics` is a Development-stability report contract,
schema version 1, defined by [ADR 0018](adr/0018-oracle-derived-functional-metrics.md).
`ScenarioOracle` declares check identifiers, capabilities, positive/negative
expectations, applicability, target provenance/version, and required evidence
roles. `FunctionalRun` preserves scanner/release identity, measured duration,
terminal state, normalized detections/discovered objects, and exact textual raw
evidence. Multiple scanner or release results reuse the same target oracle.

`BuildReport` derives metrics and matrix cells from those declarations;
`SerializeReport`, `RenderMarkdown`, and `RenderHtml` expose the same report as
JSON, an aligned Markdown table, and escaped standalone HTML. Each matrix cell
retains expected and detected state per check, including unknown expectations,
non-applicability, missing runs, crashes, and timeouts. Reports are generated,
ignored evidence rather than hand-maintained capability claims.

Completed runs against a complete oracle use unique check identifiers: TP and
FN come from declared positives; FP comes from detected declared negatives;
TN comes only from declared negatives that were not
detected. Duplicate detections do not inflate counts. FPR is `FP / (FP + TN)`,
recall/TPR is `TP / (TP + FN)`, precision is `TP / (TP + FP)`, and accuracy is
`(TP + TN) / (TP + FP + FN + TN)`. Unexpected detections are retained separately
as a count and identifier list; they never alter the fixed oracle denominator
between scanner releases. Undefined denominators produce JSON `null`. Empty
oracles withhold accuracy with an explicit reason. Evidence completeness is the
fraction of
required roles actually preserved; empty stderr is present evidence.

Crashes/timeouts and incomplete target oracles withhold confusion counts and
accuracy ratios while retaining observations, duration, failure counts, and
evidence completeness. Realistic apps without a complete oracle therefore stay
qualitative regression targets.

The Docker web-micro contract writes `report.json`, `matrix.md`, and `matrix.html`
under `functional-evidence/web-micro-metrics/`. Existing CI retains these files
alongside raw lifecycle commands. Its four safe simulation markers and one
missing-route negative control validate the target/report pipeline; these are
contract-probe results, not production scanner accuracy. A contract test starts
the actual repository HTTP handler on an ephemeral localhost port and exercises
the same mapper/scorer when Docker is unavailable:

```bash
uv run --locked --extra dev pytest tests/contract/test_functional_metrics.py \
  tests/contract/test_web_micro_metrics.py
```

## Summarizing selected saved functional coverage

The checkout [profile catalog](../labs/scope-coverage.v1.json) tracks the
bounded native web check profiles and the separate reviewed provider tracks.
It selects case identifiers and expectations from versioned oracle files.
Each selected group must be an array of case objects, and each selector
must match at least one case. A case with a declared `expected_error`
remains unassessed and must use a lowercase machine-readable error
identifier. Setting `assessed` to `true` for that case causes inventory
generation to fail.
Historical reviews, the applicable profile limits, deferred packs and gaps
remain visible alongside those declarations.

```bash
uv run --locked --extra dev python -m tools.functional_coverage --inventory
```

An inventory evidence link records historical acceptance or review at the
linked scope. It carries no current byte verification. The pinned Juice Shop
cohort records exact CI run, job, head, tree and archive digest. To verify a
retained copy of that original archive, follow the
[offline original-evidence procedure](../labs/external/benchmark/README.md#reproduce-the-shared-ci-comparison).
If the original archive is unavailable, the inventory preserves the historical
reference and the evidence result stays unverified. The benchmark envelope uses
its own schema and verifier.

The [first-party directory-index oracle](../labs/targets/directory-index/oracle.v1.json)
includes separate positive, fixed, decoy and broken-target case identities.
The installed native check classified the positive, fixed and decoy controls
in [PR #419](https://github.com/Fuzzy-Technologies/1337/pull/419).
It also preserved four separately identified protocol failures as crashed runs,
with zero Findings and original worker evidence verified after relocation,
in [PR #469](https://github.com/Fuzzy-Technologies/1337/pull/469).

| Oracle case class  | Case identities                                                               |
| ------------------ | ----------------------------------------------------------------------------- |
| Positive           | `listed`                                                                      |
| Fixed              | `fixed`                                                                       |
| Decoy and controls | `tutorial`, `comment`, `hidden`, `wrong-media`, `redirect`, `unfinished-html` |
| Broken transport   | `truncated`, `overrun`, `oversized`, `ambiguous-framing`                      |

These are historical acceptance references for the directory-index profile.
The historical Git comparison records the failed repeat under its original
exposed case ID. The catalog retains that gap alongside the separate historical
directory-index cases. A new review treats unavailable original records as
unverified and scores only complete, compatible, selected reports.

Run the checkout tool with a saved `functional_metrics` v1 catalog and one to
eight saved v1 report selections. Pick a catalog produced from the independent
target and oracle declarations for the scope being reviewed. The tool uses
only its scenario declarations. A catalog can contain planned scenarios with
no run records. Each selection includes the original report, declared track
(`native`, `provider`, or `contract`), scanner ID, release ID and declared profile.

```bash
uv run --locked --extra dev python -m tools.functional_coverage catalog.json \
  --selection native/report.json native native.web-check release-1 owned.synthetic.v1 \
  --selection provider/report.json provider provider.example release-2 owned.synthetic.v1
```

The JSON binds the exact SHA-256 of the catalog, each selected report and both
oracle identities for every matched scenario. Each match uses the full oracle,
including target version, provenance, check definitions and evidence
roles. Scenario IDs keep positive, fixed, decoy and broken cases separate when
declared separately in the oracle. Extra source declarations are listed outside
the selected catalog. Each input uses the same bounded file and record limits
as the two-report comparison below.

Each case retains oracle compatibility, execution state and evidence role
presence independently. A compatible declaration without a selected run
remains `not-run`. A missing declaration leaves execution and detection
unknown. Crashed and timed-out runs preserve recorded observations. An absent
observation from a partial run or incomplete oracle remains unknown. Saved
observations on non-applicable checks appear in `detected_checks` and
`unexpected_detections`. Their per-check coverage value remains `null`. Only a
completed run on a compatible, complete and nonempty applicable oracle yields
finite scores. Evidence role presence describes retained report fields. Track
and profile are caller declarations, and the original v1 records do not
authenticate them. The output always sets `acceptance_verified` to `false`.
Provider and contract selections carry their own observations and receive no
native acceptance credit.

Use `--compare` with exactly two selections to compare releases within the
same declared track and scanner. The first selection is the baseline and the
second is the candidate. Their original reports supply the oracle declarations
for this mode.

```bash
uv run --locked --extra dev python -m tools.functional_coverage --compare \
  --selection baseline/report.json native native.web-check baseline-1 owned.synthetic.v1 \
  --selection candidate/report.json native native.web-check candidate-2 owned.synthetic.v1
```

The output includes the declared track, `acceptance_verified: false`, and the
exact result of the [two-report comparison](#comparing-two-saved-1337scope-functional-reports).
The comparator decides whether profiles, targets, oracles and runs can be scored.
Failed and absent runs retain their own execution states. Invalid inputs and
pairs that cross tracks or scanners leave stdout empty and exit with status 2.

Use the original CI evidence and its acceptance gates for execution, identity
and custody verification. WebGoat and crAPI remain deferred. Benchmark is a
separate evaluation. See
[ADR 0021](adr/0021-pinned-optional-external-target-pack.md).

## Comparing two saved 1337Scope functional reports

The repository tool compares two explicit local `functional_metrics` version 1
JSON files. Select the same scanner ID and declare the release and versioned
profile for each file. The profile is a caller declaration because the input
schema does not carry it. Run the tool from the repository checkout.

```bash
uv run --locked --extra dev python tools/compare_functional_reports.py \
  baseline/report.json candidate/report.json --scanner native.web-check \
  --baseline-release baseline-1 --candidate-release candidate-2 \
  --baseline-profile owned.synthetic.v1 --candidate-profile owned.synthetic.v1
```

The tool writes JSON to stdout with the SHA-256 of each input and a row for each
scenario ID. It derives per-check changes and finite counts from the original
run and oracle records when both runs completed on the same declared profile
and exact complete oracle with at least one applicable check. Missing,
incompatible, crashed or timed-out cases retain their own state and available
scanner durations. A declared scenario without a selected run is `not-run`.
An absent scenario declaration is `absent-scenario`. This report format cannot
distinguish a skipped case from other unexecuted cases and does not measure
operator effort.

Each input is limited to 8 MiB, 256 scenarios, 512 runs and 4,096 total checks,
with up to 128 checks per scenario and 128 entries in each run item or evidence
role list. The final path component must be a regular file. Explicit parent
directory aliases are allowed. The tool reads no embedded paths, contacts no
targets and leaves the reports intact. The separate native benchmark report
with `pack_id` and `cells` uses a different schema.

If a saved file is invalid or unreadable, stderr identifies the baseline or
candidate without displaying the path or report contents. An invalid release
or profile declaration identifies the side's selection without displaying its
value. An invalid shared scanner selection produces a generic diagnostic. All
of these refusals exit with status 2 and leave stdout empty.

The [first-party Git acceptance](../tests/functional/test_native_web_checks.py)
exercises this tool with reports from real, policy-approved scanner jobs on the
same [version 1 target oracle](../labs/targets/web-vulnerable/oracle.v1.json).
The baseline executes all four Git cases. The candidate executes the fixed
control and repeats the exposed check after removing the owned `HEAD` file.
Only the fixed pair is scored (unchanged true negative). The exposed candidate
retains its failed execution and duration as `crashed`; the decoy and redirect
remain `not-run`. None of those three rows receives finite counts. Generated
`report.json`, `candidate-report.json`, and `comparison.json` are retained under
`functional-evidence/native-web-checks/`. This exercises reproducibility within
one scanner build and does not establish performance relative to other scanners.

```bash
uv run --locked --extra dev pytest tests/functional/test_native_web_checks.py \
  -k FirstPartyGitChecksMatchIndependentOracleAndDurablyReopen
```

## Genuine reviewed web checks

The separate [reviewed web-check acceptance](NUCLEI_WEB_CHECKS.md) executes actual
Nuclei against owned file reads, SQLite query behavior and HTML insertion, with
fixed variants, decoys and a redirect control. Its twelve-case matrix comes from
persisted canonical Findings and the independent target oracle. The genuine
provider CI retains original streams, invocation/template attribution and
reopen checks under `functional-evidence/nuclei-web-checks/`. Target-only or
local matcher checks do not substitute for this provider run.

## Optional pinned external pack

[The external target pack](../labs/external/README.md) provides opt-in Juice Shop
20.2.0 regression smoke with immutable image/source provenance, a fixture-owned
internal network, bounded container-loopback HTTP through Docker exec, and verified
cleanup. `FUZZY1337_EXTERNAL_TARGETS=juice-shop` enables its ordinary pytest test;
the dedicated CI job sets that value and requires actual Docker execution.
Its incomplete oracle produces qualitative observations and matrix cells while
withholding accuracy. WebGoat, crAPI, and the separate Benchmark oracle candidate
were evaluated in [ADR 0021](adr/0021-pinned-optional-external-target-pack.md).

## Checking saved showcase recording custody

For an already captured `attack-path-mini` handoff, the internal
`tools/verify_showcase_recording.py` checks only local artifact bytes and
reported timings. Use a schema-version `1` JSON manifest that records
`source_commit`, `scenario_sha256`, `run_id`, `outcome`, `durations_ms`, and
`artifacts`. The `outcome` records `completed`, `failed`, or `unknown`. Timing
keys `startup`, `discovery`, `graph`, and `complete` record integer milliseconds
from the same run. Use `null` or omit an unmeasured phase. The measured phase
durations exclude overlap and cannot sum to more than the complete run.

The `artifacts` object maps the roles `recording`, `transcript`, `graph_before`,
and `graph_after` to records containing `name`, `size_bytes`, and `sha256`.
Use portable names for these files, which sit beside the manifest and are
verified as opaque bytes. The explicitly selected manifest can have a local
filename with spaces or Unicode. Its filename must differ from the artifact
names without regard to case. An omitted or missing artifact stays `missing`.
Invalid metadata or altered bytes produce `invalid`. Distinct files can have
identical bytes. Reusing the same physical file for two roles fails the custody
check.

Review a quiescent, owner-controlled directory. The verifier compares initial
and final physical observations for the directory, manifest and selected files.
A changed observation invalidates the set. These checks do not provide an atomic
filesystem snapshot.

Run the verifier with the manifest path and independently obtained
`--manifest-sha256`, `--source-commit`, `--scenario-sha256`, and `--run-id` pins.
Supply separate reviewer limits with `--startup-ms`, `--discovery-ms`,
`--graph-ms`, and `--complete-ms`. Supply each pin and limit once. A repeated
option is an argument error before the verifier reads the handoff files.
The output preserves each reported duration and its supplied threshold in
`durations_ms` and `budgets_ms`. A zero exit code means that custody checks
passed, the manifest records completion, and all four durations fall within
those limits. The JSON always leaves `canonical_acceptance` as `unassessed`.
The verifier cannot establish what an opaque recording shows or whether the
underlying run met the showcase's behavioral acceptance criteria.
