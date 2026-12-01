# Review saved evidence in CI

Use CPython 3.13 or newer and install `1337==0.4.0` in the job's virtual environment. Run the fixed demo in an unused directory, retain the command exit status, and save the complete result as an artifact.

```sh
python -m fuzzy1337 demo saved-web portal-review --json
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

The bundled example records `counts.assessed == 6`, `counts.unknown == 1` and `counts.observations == 7` in `portal-review/scan-summary.json`. Read the JSON only after the producing command succeeds. A team can set separate rules for findings and unknown inputs.

Keep `review.junit.xml` for the CI report viewer and `portal-review/` for the next reviewer. A fresh export needs an unused filename. You can also export the saved model to HTML, JSON or SARIF. [Export formats](https://fuzzy-technologies.com/1337/guide/en/reports/)

For a reusable CI job, use the [GitHub composite action](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/github-retained-report/action.yml) with `saved_workspace` and a unique `report_key`, or extend [the GitLab job template](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/gitlab-retained-report.yml) and set `F1337_SAVED_WORKSPACE`. Both examples run with an installed 0.4.0 package and export JSON and JUnit with their original receipts.

[English CI guide](https://fuzzy-technologies.com/1337/guide/en/ci/) · [Инструкция для CI](https://fuzzy-technologies.com/1337/guide/ru/ci/) · [CI 指南](https://fuzzy-technologies.com/1337/guide/zh-cn/ci/)
