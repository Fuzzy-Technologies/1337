---
layout: guide
lang: en
translations: "/ci/"
title: Read a saved assessment in CI
---

# Read a saved assessment in CI

Start with the complete `portal-review/` directory from the [offline quickstart](../quickstart/). Retain the original command's exit status alongside the artifact. A report left by an interrupted job does not establish that the job finished successfully.

From the directory containing the restored artifact, verify the workspace and save a new export. Choose a new output filename for each export.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

For the bundled example only, check the following recorded values in `portal-review/scan-summary.json` before passing them to a dashboard.

| Field                 | Expected value |
| --------------------- | -------------- |
| `counts.assessed`     | 6              |
| `counts.unknown`      | 1              |
| `counts.observations` | 7              |

Apply your team's policy to the findings and unresolved inputs. To compare saved inputs within this example, follow the [redirect comparison](../saved-web/#show-how-ci-can-compare-two-observations).

For a reusable CI job, use the [GitHub composite action](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/github-retained-report/action.yml) with `saved_workspace` and a unique `report_key`, or extend [the GitLab job template](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/gitlab-retained-report.yml) and set `F1337_SAVED_WORKSPACE`. Both examples run with an installed 0.4.0 package and export JSON and JUnit with their original receipts.
