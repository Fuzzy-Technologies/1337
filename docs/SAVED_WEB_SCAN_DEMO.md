# Saved web response scan demo

Use this offline demo to assess seven pre-redacted inputs that depict a
synthetic account portal. The recorded redirect and form sources use
`account.invalid`. One sign-in form declares an HTTPS POST to `identity.invalid`.
The cache fixtures supply sensitivity and cache directives only.

## Run the demo

With `1337` available, create the parent directory and select a new output root.

```sh
mkdir -p artifacts
1337 demo saved-web artifacts/saved-web-demo --json
```

Use a fresh output root for each run. On success, the CLI JSON includes an
`overview` key with the relative path `reports/overview.html`.

## Walk through the results in 1–2 minutes

1. Open `artifacts/saved-web-demo/reports/overview.html` locally. Read
   **Scope** and **Outcomes**. Three inputs were assessed with policy
   observations, three with zero observations, and one remains unknown.
   The seven policy observations produce seven informational Findings.
   Use the moon or sun at the top to switch themes for the room or screen.
2. In **Scenarios**, compare redirect inputs 1 and 2, sign-in inputs 3 and 4,
   and cache inputs 6 and 7. Check why input 5 stays unknown. The Findings
   describe posture in the saved fixtures, including form actions from the
   recorded markup.
3. Pick a result in **Findings** and note its input position. Expand the
   **Evidence** details to check the input SHA-256 digest. Use the position
   and digest to find the input in `scan-summary.json` and its Findings in
   the model report.

| Input | Saved case                                                   | Result                                                                                                    |
| ----- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| 1     | HTTPS redirect to HTTP                                       | HTTPS downgrade                                                                                           |
| 2     | Same-origin HTTPS redirect                                   | Assessed, zero policy observations                                                                        |
| 3     | Applicable cookie and cross-origin credential-form POST      | Three missing attributes (`Secure`, `HttpOnly`, explicit `SameSite`) and one declared cross-origin action |
| 4     | `Secure`, `HttpOnly`, `SameSite=Strict` and same-origin POST | Assessed, zero policy observations                                                                        |
| 5     | Unresolved cookie applicability                              | Unknown, zero Findings                                                                                    |
| 6     | Sensitive response with `public, max-age=60`                 | Explicit shared caching and missing `no-store`                                                            |
| 7     | Sensitive response with `private, no-store`                  | Assessed, zero policy observations                                                                        |

| Path                                      | Contents                                                                         |
| ----------------------------------------- | -------------------------------------------------------------------------------- |
| `reports/overview.html`                   | Standalone browser entry point for reviewing the saved inputs and their Findings |
| `reports/model.html`                      | Standard HTML report with the saved model and evidence references                |
| `reports/model.json`                      | Standard JSON report for automated model and evidence review                     |
| `scan-summary.json`                       | Derived scan result with per-input status, policy observations and counts        |
| `workspace/`                              | Canonical workspace, model and retained derived evidence                         |
| `inputs/01.json` through `inputs/07.json` | Exact bundled synthetic inputs in scan order                                     |

## Assess your own saved observations

Supply 1 to 16 pre-redacted UTF-8 JSON observation files, up to 512 KiB each,
in the order you want them assessed. This example reuses two demo inputs.
Replace those paths with your own pre-redacted files.

```sh
1337 response scan-saved artifacts/saved-web-review \
  artifacts/saved-web-demo/inputs/01.json \
  artifacts/saved-web-demo/inputs/03.json --json
```

Use schema version 1 and supply only the fields for the selected profile. The
[saved response review guide](SAVED_RESPONSE_REVIEW.md) documents redirect and
session fields. The cache profile accepts `schema_version`, `profile` set to
`cache`, `sensitive` as a boolean and `cache_control_values` as an array of
strings, one per recorded field value. Supply cookie attribute facts without
cookie names or values. Remove credentials, tokens and personal data from
URLs, headers and HTML before running the command.

The command creates the overview, workspace, scan summary and standard model
reports in the new root. Its CLI JSON also includes `overview`. The overview
identifies selected inputs by position and SHA-256 digest. The command persists
redacted derived facts. The original files stay at their supplied locations.

Both commands identify the inputs as `operator-supplied` and record the
exact-byte SHA-256 digest as `input_sha256`. The saved model records each input
as a source observation. The command identifiers `demo.saved-web` and
`response.scan-saved` identify which workflow ran. The workspace uses the
`saved-web-inputs` scope for local provenance.

## Review in a browser, with an AI assistant or in CI

- Open `reports/overview.html` for input statuses and Findings. Use
  `reports/model.html` to inspect the associated model and evidence references.
- Give an AI assistant the derived JSON summary and model report. Ask it to
  cite input positions, digests and Finding references from the same saved
  evidence and to preserve unknowns in its answer.
- In CI, check the command's exit status before reading the JSON. For the fixed
  demo, check `counts.assessed == 6`, `counts.unknown == 1` and
  `counts.observations == 7` in `scan-summary.json`, and `finding_count == 7`
  in the CLI outcome. Match input positions and digests to the model report
  when checking the corresponding Findings. Apply your own policy to the
  reported unknowns and Findings for supplied observations.

## Show how CI can compare two observations

Use input 02 as the baseline and input 01 as the candidate. The comparison
records the change from a same-origin redirect to an HTTPS downgrade.
Open `reports/comparison.html` to see the two observations side by side.
The input digests in the comparison match the overview's **Evidence** section.

```sh
1337 response compare-posture artifacts/saved-web-demo/inputs/02.json \
  artifacts/saved-web-demo/inputs/01.json \
  --output-html artifacts/saved-web-demo/reports/comparison.html --json
```

Inputs 06 and 07 both designate sensitive responses. Compare the public-cache
example with the no-store example to see the missing no-store and explicit
shared-cache observations change from Yes to No.

```sh
1337 response compare-posture artifacts/saved-web-demo/inputs/06.json \
  artifacts/saved-web-demo/inputs/07.json \
  --output-html artifacts/saved-web-demo/reports/cache-comparison.html --json
```

CI receives the same JSON result with or without the HTML option. Use a new
filename in an existing directory for each report.

Reopen the demo workspace or export its saved model again without rerunning
the scan. Copy the complete `workspace/` directory to move the model and
evidence together. Use a new filename for the export.

```sh
1337 workspace open artifacts/saved-web-demo/workspace --json
1337 report export artifacts/saved-web-demo/workspace --format json \
  --output artifacts/saved-web-demo/reports/reopened-model.json --json
```

<a id="offline-session-handoff"></a>

## Hand a saved form review to a colleague

Start in a checkout of the M4 development source with Python 3.13 and uv. The
first command installs the candidate as a wheel into the project environment.
The remaining commands run offline. Use a fresh directory for each rehearsal.

```sh
uv sync --locked --no-editable --python 3.13
uv run --no-sync python -c "from pathlib import Path; Path('artifacts/session-handoff').mkdir(parents=True)"
uv run --no-sync 1337 response scan-saved artifacts/session-handoff/review docs/examples/session-handoff/01-form.json docs/examples/session-handoff/02-hidden-field.json docs/examples/session-handoff/03-unknown.json --json
```

Open `artifacts/session-handoff/review/reports/overview.html`. The inputs
describe the same synthetic settings form on `account.invalid`. The first
two records declare that the session context applies. The third leaves its
applicability unknown.

| Input                  | What to show in the report                                                                                                     |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `01-form.json`         | The saved HTML declares a same-origin HTTPS POST with no recognized hidden token field. It produces one informational finding. |
| `02-hidden-field.json` | The form includes a hidden field named `_csrf`. The review reports zero observations for this input.                           |
| `03-unknown.json`      | The markup matches input 1. Its status is `unknown` because the operator could not establish the session context.              |

Follow the finding to input 1 in **Evidence** and compare its SHA-256 with
`inputs[0].input_sha256` in `review/scan-summary.json`. The counts are
`assessed: 2`, `unknown: 1` and `observations: 1`. The comparison establishes
what changed in the saved markup. Whether the server validates tokens remains
unassessed. The original form JSON stays with the sender. The portable
workspace contains the derived results and the digests of the selected inputs.

Copy just the workspace. From the recipient's copy, reopen the saved model
and export a fresh HTML report.

```sh
uv run --no-sync python -c "from shutil import copytree; copytree('artifacts/session-handoff/review/workspace', 'artifacts/session-handoff/received')"
uv run --no-sync 1337 workspace open artifacts/session-handoff/received --json
uv run --no-sync 1337 report export artifacts/session-handoff/received --format html --output artifacts/session-handoff/received.html --json
```

The reopen result reports `verified_evidence_records: 1`. The export reports
`status: completed`, `output_published: true` and `scan_completeness: not-assessed`.
Open `artifacts/session-handoff/received.html` to read the finding. Run the
following command and compare both printed values with `report_sha256` in
the export result. All three SHA-256 digests should match.

```sh
uv run --no-sync python -c "from hashlib import sha256; from pathlib import Path; root = Path('artifacts/session-handoff'); print(*(sha256((root / name).read_bytes()).hexdigest() for name in ('review/reports/model.html', 'received.html')), sep='\n')"
```

### Check a damaged copy

Make a separate copy of the received workspace and append one byte to its
retained evidence blob. Run the three commands individually. The export should
exit with code 4 and return `failure: integrity` and `output_published: false`.
The last command checks that no HTML file was written.

```sh
uv run --no-sync python -c "from pathlib import Path; from shutil import copytree; root = Path('artifacts/session-handoff'); damaged = copytree(root / 'received', root / 'damaged'); blob, = (damaged / 'evidence' / 'blobs' / 'sha256').glob('*'); blob.write_bytes(blob.read_bytes() + b' ')"
uv run --no-sync 1337 report export artifacts/session-handoff/damaged --format html --output artifacts/session-handoff/refused.html --json
uv run --no-sync python -c "from pathlib import Path; assert not Path('artifacts/session-handoff/refused.html').exists()"
```
