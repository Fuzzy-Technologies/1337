# Grouped explanations in saved HTML

An installed 1337 wheel generated and rendered the selected offline fixture. The three JUnit files record 65 presentation units, one installed CLI and two Chromium integration tests, and two independent browser tests of the relocated artifact. All 70 cases passed. The original CLI export and source workspace were verified by the installed-interface test. The browser test for a 320-pixel viewport used 20 synthetic objects with no computed paths. It exercised the grouped cards with JavaScript enabled and disabled, including repeated activation of the same fragment, direct links, keyboard focus, and byte-identical JSON and SVG downloads.

The source revision, its tree, its two parents, test counts and checks are in [receipt.json](receipt.json). The actual local Python installation used 3.13.5. Playwright 1.65.2 drove Chromium 159.0.8154.6, the matching upstream headless shell for browser revision 1255.

## Reproduce the local tests

Use a clean checkout of the recorded revision. Copy the supplied `test_standalone_groups.py` into `_build/acceptance/`. The last test writes its two browser receipts next to that file.

```bash
uv sync --locked --extra dev --no-editable --python 3.13
uv pip install --python .venv/bin/python playwright==1.65.2
.venv/bin/python -m playwright install chromium --only-shell
.venv/bin/python -m pytest -o addopts='' -q --cov=fuzzy1337.path_rendering --cov-branch --cov-fail-under=80 tests/unit/test_path_rendering.py tests/unit/test_path_comparison.py
FUZZY1337_RUN_PLAYWRIGHT_ACCEPTANCE=1 .venv/bin/python -m pytest -q --no-cov tests/e2e/test_path_rendering_cli.py tests/integration/test_path_rendering_browser.py
PYTHONPATH="$PWD" .venv/bin/python -m pytest -q --no-cov _build/acceptance/test_standalone_groups.py
```

Here the standard browser CDN refused the initial download. The exact upstream archive was obtained from Google Chrome for Testing, extracted locally and selected through `PLAYWRIGHT_BROWSERS_PATH`. Its SHA-256 is recorded in the receipt. The installed browser reported the expected version.
