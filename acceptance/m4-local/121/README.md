# Local saved-report acceptance for #121 and draft PR #664

At PR head `9935cf39dca05f7f1a8334d4d7eef35c07eabdfa`, 24 renderer unit tests and two real Chromium checks passed locally. All three original JUnit reports have zero skips, failures and errors. The test process imported the installed wheel. Its SHA-256 is `baa08d9473074be99ff06620d5f99f5787c9c71ae20c36345ebe10e530d1a1d1`.

| Local check | Result |
| --- | --- |
| Keyboard and grouping, JavaScript disabled | At 320 pixels the report fit without horizontal page scrolling. A repeated group contained 18 companion explanations. Enter collapsed the group. Both the SVG object link and the index link reopened the group and focused the original card. Section navigation, the scrollable proof panel and the native downloads worked. |
| Saved report after relocation, JavaScript enabled | The fixture contained 20 synthetic assets and 19 predeclared, unassessed relationships. After serializing both inputs, rendering the HTML, moving it and deleting the input copies, the file reopened offline. Zoom and Reset worked. Opening a relationship retained its UNKNOWN label. The browser downloaded byte-exact JSON and SVG and recorded zero page errors and zero external requests. |

The tests establish offline presentation, grouping, keyboard focus and repeatable exports. End-to-end acceptance of the canonical typed showcase and its before/after evidence still depends on the original records from #119. The fixture contains no calculated paths.

## Repeat locally

Use Debian 13 amd64, Python 3.13.5, Playwright 1.65.2 and Chrome for Testing headless shell 159.0.8154.6. Set `PLAYWRIGHT_BROWSERS_PATH` to an isolated directory and install Playwright's pinned Chromium headless shell there. This run used the identical browser from Google's Chrome for Testing distribution. Its archive checksum is in the receipt. Set `EVIDENCE` to the absolute directory containing this file.

```bash
uv sync --locked --extra dev --no-install-project --python /usr/bin/python3.13
.venv/bin/python -m build --wheel --no-isolation --outdir ../121-check/wheel
uv pip install --offline --python .venv/bin/python --no-deps ../121-check/wheel/*.whl
uv pip install --python .venv/bin/python playwright==1.65.2
.venv/bin/python -m pytest -n0 --no-cov -o addopts= -q tests/unit/test_path_rendering.py
FUZZY1337_RUN_PLAYWRIGHT_ACCEPTANCE=1 .venv/bin/python -m pytest -n0 --no-cov -o addopts= -q \
  tests/integration/test_path_rendering_browser.py::test_RequiredActualChromiumFollowsSingleReportShortcutsWithNoScript
PYTHONPATH="$PWD" .venv/bin/python -m pytest -n0 --no-cov -o addopts= -q "$EVIDENCE/test_relocated_report.py"
```
