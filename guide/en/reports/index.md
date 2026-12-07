---
layout: guide
lang: en
title: Export and share a report
translations: "/reports/"
---

# Export and share a report

For a first read, open `portal-review/reports/overview.html` from the [saved demo](../saved-web/). Select a finding and follow its input number and digest. Use the model report for the related subject and evidence references.

## Export from a saved workspace

Once the [workspace](../workspaces/) has been copied to another machine, you can still generate new reports. The destination directory must exist and the filename must be new.

```sh
python -m fuzzy1337 report export portal-review/workspace --format html --output review.html --json
```

Open `review.html` in a browser. Keep the command's JSON result alongside it to record the export outcome and file digest. The HTML report lets the reader follow evidence references. Retain the workspace as well when the recipient needs to verify the original evidence independently.

| Format  | Use it for                                                        |
| ------- | ----------------------------------------------------------------- |
| `html`  | Read a report in a browser without connecting to the target.      |
| `json`  | Inspect the stored model or compare two exports programmatically. |
| `sarif` | Pass supported finding data to a SARIF consumer.                  |
| `junit` | Give a [CI job](../ci/) a test-report artifact.                   |

For another format, change both the value of `--format` and the output filename. Check the exit status before publishing a report.

## Verify the evidence behind a report

The JSON returned by the export command describes the export. For evidence
references, use the JSON report itself. Keep three items with a handoff that
requires independent verification.

1. The original workspace directory with its evidence store.
2. The JSON report used to select the complete entry under
   `evidence_integrity.linked_references`.
3. The original evidence record ID, `sha256:<digest>`, when the recipient needs
   to verify which acquisition produced the bytes.

The content SHA-256 checks the bytes. Multiple acquisitions can record those
same bytes, so their attribution requires the original record ID. If the
workspace or original ID is missing, record the corresponding verification
as unresolved. Follow the [retained evidence verification procedure](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/EVIDENCE.md#verify-a-retained-evidence-handoff)
or [walk through a handoff with three saved forms](../saved-web/#offline-session-handoff).

For Python integrations, the [offline API overview]({{ '/api/latest/en/' | relative_url }}#choose-an-interface)
links to the workspace, model, findings, evidence and reporting interfaces.
Use the evidence reference to check original bytes and the reporting reference
to check all artifacts linked to a model snapshot.
