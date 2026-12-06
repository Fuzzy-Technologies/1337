# Local rehearsal on the M4 development wheel

Copy the three files from [the example directory](examples/) into `docs/examples/session-handoff/` in a checkout of commit `8733e6fc1b160245426d51c327a96a32117fef26`. The rehearsal uses a fresh artifacts directory.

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
