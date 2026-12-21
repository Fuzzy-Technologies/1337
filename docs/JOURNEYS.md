# Synthetic journey declarations

`fuzzy1337.journeys` is an Experimental Python library and scenario JSON schema at
version `1`, defined by [ADR 0034](adr/0034-bounded-synthetic-journey-contract.md).
It validates hand-written browser/API scenario declarations and prepares
membership evidence against existing [scope](SCOPE.md) records. No browser or
workload engine runs, no session/data reference is resolved, and no executor
authorization is issued.

## Supported API

The Experimental surface consists of `JourneyOperation`, `JourneyAssertionKind`,
`JourneyHttpMethod`, `JourneyAssertion`, `WorkloadLimits`, `JourneyStep`,
`JourneyScenario`, `PreparedJourney`, `PrepareJourney`, `JOURNEY_SCHEMA_VERSION`,
`MAX_JOURNEY_BYTES`, `MAX_JOURNEY_STEPS`, and `MAX_JOURNEY_ACTIONS`.
Supported serialization operations are:

- `JourneyAssertion`, `WorkloadLimits`, and `JourneyStep`: `ToDict` and `FromDict`;
- `JourneyScenario`: `ToDict`, `FromDict`, `ToJson`, `FromJson`, and `Digest`;
- `PrepareJourney(scenario, scope, at=<aware datetime>)`: offline scope preparation.

Other helpers are Internal. Frozen slotted records copy accepted list inputs into
tuples; caller mutation of those collections or serialized output cannot change
the record. Construction and preparation have no filesystem/network side effects.

## Scenario schema and units

Every schema-v1 object requires all its declared fields, including explicit null
for absent optional bindings. Extra fields are rejected at every boundary.
Identifiers are lowercase existing adapter-style identifiers, at most 128
characters. Scenario fields are `schema_version`, `scenario_id`, `workspace_id`,
`scope_id`, `allowed_targets`, `steps`, `workload`, `test_data_reference`, and
`session_reference`.

`allowed_targets` is a nonempty ordered tuple of at most 64 unique existing
`Target(TargetKind.URL, ...)` records. It restricts a scenario to exact URLs and
does not expand scope. Every step target must occur in this list. Existing target
normalization, canonical persisted spelling, and `target:<SHA-256>` identity are
reused without a new target namespace. Schemes, ports, paths, queries, redirects,
and subresources remain separate exact targets; domain or IP allow rules do not
grant URL authority.

Each step requires `step_id`, `operation`, `target`, `assertions`, `think_time_ms`,
`selector`, `method`, and `test_data_key`. Step identifiers must be unique within
the ordered nonempty scenario of at most 64 steps.

| Operation     | Target meaning           | Selector | HTTP method | External test-data key |
| ------------- | ------------------------ | -------- | ----------- | ---------------------- |
| `navigate`    | Exact requested page URL | Null     | Null        | Null                   |
| `click`       | Exact current page URL   | Required | Null        | Null                   |
| `fill`        | Exact current page URL   | Required | Null        | Required               |
| `api_request` | Exact requested API URL  | Null     | Required    | Optional               |

Supported HTTP methods are `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, and
`OPTIONS`. Method declaration does not classify impact or authorize a request.
A selector is one lowercase tag, `#id`, `.class`, or `[data-test="identifier"]`;
combinators, XPath, executable expressions, and templates are unsupported.

Every step has 1–16 assertions, each with exactly `kind` and `expected`:

| Kind              | Expected value                                       |
| ----------------- | ---------------------------------------------------- |
| `http_status`     | Integer HTTP status from 100 through 599             |
| `text_contains`   | Nonempty single-line literal text, at most 256 chars |
| `element_present` | One supported simple selector; unsupported for API   |

Literal assertion text and selectors reject control characters, braces, and
angle brackets; nothing is substituted or evaluated. Text assertions describe
literal containment, without regex, XPath, or arbitrary JavaScript semantics.
`think_time_ms` is an integer from 0 through 60000. Its declared meaning is a
delay after successful assertions for that step, before advancing or finishing
an iteration; it counts toward elapsed duration. This library does not wait.

`test_data_reference` is null or `test-data:<identifier>`; `session_reference` is
null or `session:<identifier>`. Any step data key requires a non-null external
test-data reference. Keys select synthetic values held by the caller for fill or
API input. Request headers, raw bodies, cookies, tokens, usernames/passwords,
credential material, and session state are never embedded in the scenario. A
reference is neither an identity credential nor proof of an authenticated session.
Callers must keep all metadata non-secret; syntax cannot prove that a supplied
reference or URL query does not disclose a secret.

All workload fields are required, with positive integer values and these ceilings:

| Field                  | Meaning                                             | Ceiling |
| ---------------------- | --------------------------------------------------- | ------- |
| `iterations`           | Total complete scenario attempts across all users   | 1000    |
| `concurrency`          | Maximum simultaneously active iterations            | 16      |
| `requests_per_second`  | Aggregate request-rate ceiling across all users     | 100     |
| `max_requests`         | Aggregate request-count stop ceiling                | 100000  |
| `max_duration_seconds` | Total elapsed run-duration stop ceiling, in seconds | 3600    |

Concurrency cannot exceed total iterations. `len(steps) * iterations` cannot
exceed 10000 declared actions. Iterations do not multiply the rate/concurrency
ceilings. An actual provider must stop at any exhausted request/duration ceiling,
even before requested iterations finish, and report partial completion. A browser
action may generate several requests, so action count is not an HTTP request
budget. There is no runtime measurement or enforcement in this initial task.

## Parsing and content binding

The standalone [JSON schema](../contracts/journey-scenario.schema.json) checks
finite structural fields. `JourneyScenario.FromDict` is also required: it checks
canonical existing Target spelling, duplicate step IDs, exact target declarations,
external data bindings, concurrency/iteration relationships, aggregate actions,
and document size. Python rejects booleans/floats in integer fields even though
JSON Schema defines an integral floating-point number as an integer.

`FromJson` additionally rejects duplicate keys, non-finite numeric constants,
malformed UTF-8-compatible text, excessive nesting, and oversized input. Use it
for untrusted serialized JSON; `FromDict` assumes its upstream parser has already
rejected duplicate keys. Unsupported versions fail closed without fallback.
Serialized scenarios are limited to 65536 UTF-8 bytes on input and after canonical
serialization. No file loading, imports, source evaluation, or network resolution
occurs.

`ToJson()` is sorted-key compact `json.dumps(..., ensure_ascii=False,
separators=(",", ":"))`, without a newline. `Digest()` is `sha256:` plus the
lowercase SHA-256 of those UTF-8 bytes. This identifies scenario content; it is
not a signature, authenticity assertion, or executor approval.

## Scope preparation

`PrepareJourney` requires matching `scenario.workspace_id` and `scope.workspace_id`
plus matching scope IDs and explicit timezone-aware time. It calls existing
`ScopeSnapshot.Check` for every exact declared URL, including unused declarations.
Unknown/revoked/invalid-time consent, unregistered URLs, exclusions, denies, and
missing exact allow rules raise `PermissionError` with the existing reason.
Invalid types, owner binding, or time raise `ValueError`. Targets are never
registered, rules rewritten, or consent added during preparation.

The returned `PreparedJourney` retains the immutable scenario, its content digest,
exact checked scope revision, UTC normalized `checked_at`, and ordered decisions.
Direct record construction checks these fields for consistency, but cannot prove
scope/consent authenticity. Membership is preflight evidence only. A later scope
change cannot mutate existing evidence; subsequent preparation must consume the
new snapshot and can be denied.

A future provider must obtain governed invocation-bound authorization, apply
impact/workload policy, and recheck current scope plus every actual destination.
Redirects, subresources, popups, navigation caused by clicking/filling, DNS answers,
and session credentials need separate runtime handling. Prepared records cannot
be treated as persistent permission to send traffic. This library introduces no
workspace or Security Object Model schema, relations, or persisted truth store.

## Replay a local browser QA journey

The Experimental browser profile in [ADR 0185](adr/0185-owned-browser-qa.md)
runs a selected scenario against a new in-process test service. It requires
Linux with owned-process support, the pinned Playwright 1.65.2 extra, and its
Chromium 159.0.8154.6 build installed alongside Playwright. Minimal Linux
images need the standard browser libraries and fonts. Install the browser with `PLAYWRIGHT_BROWSERS_PATH=0 python -m playwright install --only-shell chromium`
inside the installation's Python environment.

Select the repository's [owned browser plan](../tests/contract/fixtures/browser-journey.owned.v1.json)
and supply its exact lowercase SHA-256, an existing evidence directory, a
new output path outside that directory, and explicit confirmation.

```bash
1337 --json report browser-journey browser-journey.owned.v1.json \
  --sha256 "${PLAN_SHA256}" --evidence-dir owned-results \
  --output browser-run.json --confirm-owned-fixture
```

The plan selects named actions, exact fixture paths, order, assertions and
budgets. The placeholder origin `http://127.0.0.1:1` is replaced by the
newly allocated fixture port. File, caller-supplied service, arbitrary
selectors, user scripts, persistent credentials and workload concurrency
are outside this profile.

The sample visits a protected fixture endpoint before sign-in, fills an
owned HTML form, follows the resulting document, runs two ordinary
JavaScript fetch actions and checks a saved preference. It then signs out
and verifies the protected endpoint refuses the same browser context.
The provider supplies an ephemeral test passphrase through a one-use,
owner-only Unix socket. The fixture issues and revokes its own session cookie.
The temporary worker configuration holds the selected origin, scope and
scenario. The plan carries only opaque references.

The fixture's candidate actions and upstream requests are separate
allowlists. Each permitted request must also match the current step,
exact URL, verb, resource type and declared request format, and pass scope
again before forwarding. Only fixed same-origin fixture requests can
leave the interception boundary. Browser evidence contains selected
request and response metadata. The independent fixture record shows
session state and the actual responses. Both omit request and response
bodies, cookies, headers and credentials. Original records can be reopened
by their manifest IDs. The receipt includes independent scope and
invocation evidence and the exact original/effective scenario digests.

In the receipt, `session_closed` records teardown of the isolated browser
and its fixture. The separate fixture log records whether the plan
explicitly revoked its synthetic application session.

A completed run returns 0. A missing confirmation or invalid command
returns 2. A denied action, partial result or unverifiable observation
returns 4. Cancellation returns 130 and retains verified fixture evidence
once the owned process has exited. The retained metadata describes the
selected QA actions through the Playwright-scoped forwarding boundary.
No scanner is invoked and offline rendering still uses its separate profile.

### Review a saved browser QA receipt offline

Keep the `receipt_sha256` from the run's command output. To review the
saved receipt, point the review command at that exact file and its original
evidence directory. The directory can be moved as a unit.

```bash
1337 --json report browser-journey-review browser-run.json \
  --sha256 "${RECEIPT_SHA256}" --evidence-dir owned-results
```

The review verifies the receipt pin, each linked manifest and original, and
their shared run provenance. It displays the recorded outcome, termination,
fixture HTTP status codes and number of verified originals. The command
reads saved files only and works without Playwright or Chromium.

Exit code 0 means the saved artifacts were verified. Check `run_outcome`
separately for the QA result. A cancelled or failed QA run can have intact
artifacts. Exit code 2 indicates incorrect command options and exit code 4
indicates an unreadable receipt or missing, mismatched or modified evidence.
Use the SHA-256 captured at publication, since a digest computed from a changed
receipt cannot establish that it came from the selected run.

### Compare two saved browser QA runs offline

Select a baseline and candidate from separate runs of the same original plan
with the same request limit. Supply the two published receipt digests and each
run's retained evidence root.

```bash
1337 --json report browser-journey-compare baseline.json candidate.json \
  --baseline-sha256 "${BASELINE_SHA256}" --baseline-evidence-dir baseline-evidence \
  --candidate-sha256 "${CANDIDATE_SHA256}" --candidate-evidence-dir candidate-evidence
```

The command verifies both inputs and compares their outcomes, termination,
ordered fixture HTTP status codes, verified original counts and presence of
verified browser observations. JSON lists differences in `changed_fields`.
Exit code 0 means the comparison was verified, even if the candidate outcome
changed. Exit code 4 indicates an integrity failure, a different plan or
request limit, or two selections from the same run. Moving or copying a
receipt does not create an independent run. Exit code 2 indicates incorrect
command options.

## Verify the browser journey

Focused local units use the locked `dev` extra. They replay fixed browser
responses, scope times, and deadlines using in-process doubles.

```bash
uv run --locked --extra dev pytest tests/unit/test_browser_journey.py --no-cov -q
```

The release PR into `master` runs the full owned journey from an installed
wheel and preserves its JUnit report. To reproduce the native journey suite
locally on Linux with owned-process support, opt in explicitly.

```bash
uv sync --locked --extra dev --extra browser --no-editable
PLAYWRIGHT_BROWSERS_PATH=0 .venv/bin/python -I -m playwright install chromium --only-shell
FUZZY1337_RUN_BROWSER_JOURNEY_ACCEPTANCE=1 .venv/bin/python -I -m pytest \
  tests/integration/test_browser_journey_acceptance.py --no-cov -n 0 -q \
  --junitxml=functional-evidence/browser-journey.xml
```

## Review a saved JMeter plan

`1337 report jmeter-plan` reads one explicit digest-pinned UTF-8 JMX original
with the JMeter 5.6.3 save format. The profile admits one enabled test plan and
thread group, up to 10 threads, 20 iterations, eight HTTP GET/HEAD samplers and
200 configured samples. It requires one constant timer, a one-to-30-second
ramp-up, bounded connection and response timeouts and one literal loopback
HTTP destination. Only the closed property and component vocabulary in
[ADR 0175](adr/0175-saved-jmeter-plan-review.md) is supported.

```bash
1337 report jmeter-plan saved-plan.jmx \
  --sha256 "${PLAN_SHA256}" --output saved-jmeter-plan-review.json
```

The report records the selected content digest, declared format version and
aggregate plan facts. Configured samples are threads × iterations × samplers.
That count describes the saved plan. A runtime may send a different number of
requests based on provider behavior and execution outcomes. The JSON omits raw
plan text, request paths and destinations. `run_completeness` remains
`not-assessed`. The repository's
[ten-thread fixture](../tests/contract/fixtures/jmeter_plan.owned.jmx) declares
40 samples and can be reviewed without installing JMeter.

## Run a JMeter workload against the owned fixture

`1337 report jmeter-run` runs the subset of reviewed JMX plans that select the
built-in catalog and status fixtures. The route requires the exact original
SHA-256, an explicit fixture confirmation, the unmodified official Apache
JMeter 5.6.3 binary `.tgz` archive, and a Java runtime on PATH. The adapter binds
an available local port for each run. Its effective JMX contains the selected
sample counts and that private fixture port. A run label and thread ordinal
identify which test session a fixture request belongs to.

```bash
1337 --json report jmeter-run saved-plan.jmx \\
  --sha256 "${PLAN_SHA256}" --provider-archive apache-jmeter-5.6.3.tgz \\
  --evidence-dir owned-results --output jmeter-run.json --confirm-owned-fixture
```

Provide an existing directory for content-addressed evidence and a new receipt
path outside that directory. The receipt binds the input and effective plan
digests, verified provider, request limit, actual executor termination and
fixture session counts. It identifies the original native CSV manifest when
JMeter produces one. Separate local evidence records preserve the exact
invocation and fixture scope using the same execution provenance. The native
output has four columns, including the fixture thread name. The separate
saved-summary route below retains its three-column contract.

The optional timeout accepts one through sixty seconds and defaults to thirty.
A partial, failed, timed-out or output-limited run exits with status 4.
Cancellation exits with status 130 and retains original results after stopping Java. The example
[ten-thread plan](../tests/contract/fixtures/jmeter_plan.owned.jmx) produces 40
observed samples across ten independent completed fixture sessions. See
[ADR 0176](adr/0176-owned-jmeter-qa.md) for the execution and evidence boundaries.

Run the opt-in native acceptance with the path to the exact official archive
in `FUZZY1337_JMETER_563_ARCHIVE`. Use the test environment's installed
`1337` entry point and run
`python -m pytest --no-cov tests/integration/test_jmeter_owned_qa_acceptance.py`.

## Review saved JMeter sample metadata

`1337 report jmeter-summary` accepts one explicitly selected, pre-redacted
JMeter CSV or JTL file. Select comma-separated ASCII data, include the header
`timeStamp,elapsed,success` in that order, and omit all other columns. The
profile accepts up to 1 MiB and 10,000 sample rows. A header-only file describes
zero recorded samples. Timestamp and elapsed fields are nonnegative decimal
milliseconds. They are bounded at 253402300799999 and 2147483647 respectively.
The success field is lowercase `true` or `false`. [JMeter field reference](https://jmeter.apache.org/usermanual/listeners.html#csvlogformat)

```bash
1337 report jmeter-summary saved-results.jtl \
  --sha256 "${CSV_SHA256}" --jmeter-version 5.6.3 \
  --plan-sha256 "${PLAN_SHA256}" --declared-outcome partial \
  --request-limit 100 --output saved-jmeter-summary.json
```

Supply lowercase SHA-256 digests of the exact selected CSV and original plan.
The command verifies the selected CSV pin and records its digest and byte size.
It retains the plan digest, JMeter version, request limit and declared outcome
as separate operator metadata. The version uses two or three dot-separated
decimal components of one to five digits. Outcome choices are `completed`, `partial`,
`cancelled`, `failed` and `unknown`. A publication succeeds with any of these
declarations. The request limit accepts integers from 1 through 100000.

The derived JSON report preserves source row order, success/failure counts and
timestamp and elapsed ranges. The sum of sample elapsed times can include
overlapping samples. Sample counts and timings do not establish HTTP request
counts, run duration or completion. `run_completeness` remains `not-assessed`.
The command reads the selected file offline and publishes to a new file without
clobbering. It accepts no request, session or credential data.

## Reproducible offline example

[`synthetic-journey.v1.json`](../tests/contract/fixtures/synthetic-journey.v1.json)
is an independently schema-tested, hand-written mixed browser/API fixture. Its
loopback URLs are declarations only; no target service is needed for these checks.

```python
from datetime import datetime, timezone

from fuzzy1337.journeys import JourneyScenario, PrepareJourney
from fuzzy1337.scope import (
    AuthorizationState, ScopeAuthorization, ScopeSnapshot,
)

# scenario_json is the synthetic fixture text, supplied by the caller.
scenario = JourneyScenario.FromJson(scenario_json)
scope = ScopeSnapshot(
    scenario.scope_id, scenario.workspace_id,
    ScopeAuthorization(
        AuthorizationState.GRANTED, "operator:synthetic", "consent:synthetic",
    ),
    targets=scenario.allowed_targets,
    allow=scenario.allowed_targets,
)
prepared = PrepareJourney(
    scenario, scope, at=datetime(2026, 10, 11, tzinfo=timezone.utc),
)
assert prepared.scenario_digest == scenario.Digest()
# Preparation is membership evidence only; it does not run or approve traffic.
```

The declarations also support future UI/AI authorship, persisted scenarios and
other execution providers. External session storage and general workload runtime
remain separate from the documented owned fixtures.
