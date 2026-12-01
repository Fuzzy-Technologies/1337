# Develop and verify the M3 edition

Use CPython 3.13 or later. Run the following in a clean checkout of the release branch.

```sh
uv sync --locked --extra dev
uv run --locked --extra dev ruff check .
uv run --locked --extra dev mypy
uv run --locked --extra dev pytest
```

For a functional check, install the built wheel in a fresh environment and follow the [operator quickstart](QUICKSTART.md). Open its HTML overview, copy the complete review directory and compare the JSON report after reopening it. The [CI quickstart](CI_QUICKSTART.md) explains how to retain a machine-readable result.

The [development protocol](../DEVELOPMENT_PROTOCOL.md) covers contributions to the integration branch. The [release workflow](RELEASE_WORKFLOW.md) covers protected gates, package delivery and release provenance.
