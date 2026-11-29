# Saved web response scan demo

Use this offline demo to assess redirect, session-cookie, credential-form and
sensitive-cache posture from seven synthetic, pre-redacted response
observations. The command interprets saved metadata and HTML form declarations
locally.

## Run the demo

With `1337` available, create the parent directory and select a new output root.

```sh
mkdir -p artifacts
1337 demo saved-web artifacts/saved-web-demo --json
```

The root contains the seven JSON inputs, a canonical workspace and reports
derived from the saved model. Use a fresh output root for each run.

| Path                                      | Contents                                               |
| ----------------------------------------- | ------------------------------------------------------ |
| `inputs/01.json` through `inputs/07.json` | The exact bundled synthetic observations in scan order |
| `workspace/`                              | Canonical workspace, model and derived evidence        |
| `scan-summary.json`                       | Saved scan result and assessment counts                |
| `reports/model.json`                      | Model report for automated review                      |
| `reports/model.html`                      | Model report for reading in a browser                  |

## Read the results

The demo assesses six inputs and leaves one unknown. It records seven policy
observations and produces one informational Finding for each. The saved model
also records each input as a source observation.

| Input     | Saved evidence                                                | Result                                                                      |
| --------- | ------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `01.json` | HTTPS response with an HTTP Location                          | One HTTPS downgrade observation                                             |
| `02.json` | HTTPS response with a same-origin Location                    | Assessed with no policy observation                                         |
| `03.json` | Applicable cookie and a declared cross-origin HTTPS POST      | Three missing cookie attributes and one cross-origin credential-form action |
| `04.json` | Secure, HttpOnly, SameSite Strict cookie and same-origin POST | Assessed with no policy observation                                         |
| `05.json` | Cookie with unknown applicability                             | Unknown with no policy observation                                          |
| `06.json` | Sensitive response with `public, max-age=60`                  | Two cache observations for missing `no-store` and explicit shared caching   |
| `07.json` | Sensitive response with `private, no-store`                   | Assessed with no policy observation                                         |

For `03.json`, the omitted attributes are `Secure`, `HttpOnly` and an
explicit `SameSite` policy. The form observations describe the recorded markup.
For `06.json`, sensitivity is a supplied fact. The Findings describe posture
within the selected data, and the unknown input identifies a gap in the evidence.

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

The command creates a workspace, scan summary and both model reports in the
new root. It persists redacted derived facts. The original files stay at their
supplied locations.

Both commands identify the inputs as `operator-supplied` and record the
exact-byte SHA-256 digest as `input_sha256`. The command identifiers
`demo.saved-web` and `response.scan-saved` identify which workflow ran. The
workspace uses the `saved-web-inputs` scope for local provenance.

## Review in a browser, with an AI assistant or in CI

- Open `reports/model.html` locally and use `scan-summary.json` to review
  totals and unknowns. Use the recorded source position and digest to identify
  the corresponding saved input.
- Give an AI assistant the derived JSON summary and model report. Ask it to
  cite input positions and Finding references as it explains the results and
  to preserve unknowns in its answer.
- In CI, check the command's exit status before reading the summary. For the
  fixed demo, check `counts.assessed == 6`, `counts.unknown == 1`,
  `counts.observations == 7` and `finding_count == 7`. For supplied observations,
  apply your own policy to the reported unknowns and Findings.

Reopen the demo workspace or export its saved model again without rerunning
the scan. Copy the complete `workspace/` directory to move the model and
evidence together. Use a new filename for the export.

```sh
1337 workspace open artifacts/saved-web-demo/workspace --json
1337 report export artifacts/saved-web-demo/workspace --format json \
  --output artifacts/saved-web-demo/reports/reopened-model.json --json
```
