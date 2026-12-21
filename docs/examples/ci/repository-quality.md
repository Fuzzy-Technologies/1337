# Check a repository with 1337

The [workflow](../../../.github/workflows/1337-repository.yml) runs on pull
requests to `develop`, `main` and `master` in 1337 itself. For another project,
copy that file to `.github/workflows/1337-repository.yml`. Replace the value of
`ALLOWED_LICENSE` with the project's chosen SPDX identifier before enabling
the copy. The 1337 repository uses `Apache-2.0`.

Alternatively, use this job in an existing workflow. Replace `REVIEWED_SHA`
with the full commit ID containing the reviewed workflow.

```yaml
permissions:
  contents: read
jobs:
  repository-quality:
    uses: Fuzzy-Technologies/1337/.github/workflows/1337-repository.yml@REVIEWED_SHA
    with:
      allowed-license: Apache-2.0
```

The runner uses Python 3.13 and a separate pinned checkout of the 1337 tools.
Tracked Python files are compiled in memory without execution. Tracked Markdown
tables are checked for alignment. The root `pyproject.toml` license expression
is compared with the explicitly allowed atom. Missing declarations are marked
`not_assessed`. The report covers these quality checks only. It makes no claim
about vulnerabilities or legal compliance.

Download `1337-quality-<run ID>-<attempt>` from the run summary. The JSON file
records file counts, issue locations and license status. A mismatch fails the
job after upload. No supported input, invalid metadata, an unreadable file or
a tool error fails the job without a new report. Use a clean Git checkout
and real directory paths without symbolic links.
