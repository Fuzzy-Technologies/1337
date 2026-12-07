---
layout: guide
lang: en
title: Export and share a report
translations: "/reports/"
---

# Export and share a report

For a first read, open `portal-review/reports/overview.html` from the [saved demo](../saved-web/). Select a finding and follow its input number and digest. Use the model report for the related subject and evidence references.

[Verify a handoff with three saved forms](../saved-web/#offline-session-handoff).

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

For Python integrations, the [offline API overview]({{ '/api/latest/en/' | relative_url }}#choose-an-interface)
links to the workspace, model, findings, evidence and reporting interfaces.
Use the evidence reference to check original bytes and the reporting reference
to check all artifacts linked to a model snapshot.
