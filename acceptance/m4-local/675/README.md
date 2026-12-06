# Saved-form handoff verification for #675

At commit `2438770cad1f5a39756d0200ca02c687331a3f0c`, operators followed the English and Russian guides from three saved synthetic inputs to a portable workspace and a readable HTML report. Each run identified one informational observation, assessed two inputs, and kept the third input's session provenance unknown. The recipient reopened one verified evidence record. The original sender HTML and the recipient's export matched byte for byte within each run. Each fresh workspace has its own identity and snapshot.

| Local result | Passed | Evidence |
| --- | ---: | --- |
| Installed-wheel operator runs, including refusal | 2 | [JUnit](junit-operator.xml), [input outcomes](scan-summary.json), [refusal](refusal.json) |
| English and Russian report-guide links in Chromium | 2 | [JUnit](junit-guide-browser.xml) |
| Locale, Markdown and product-site regressions | 145 | [JUnit](junit-documentation.xml) |

The [receipt](receipt.json) records the source tree, wheel, commands, exit codes, input and report hashes, and browser results. Open a received report from the [English](en/received.html) or [Russian](ru/received.html) run. The report UI is English in both. The [sender's overview](overview.png) shows the finding linked to its first input. In the damaged copy, export returned code 4 with `failure: integrity`. The destination file did not exist.

## Reproduce

Use Python 3.13 and uv at the candidate commit. Run the commands from the checkout root. Use a fresh checkout for each language or move the previous `artifacts/session-handoff` directory aside. Follow the ten commands in the [English procedure](https://github.com/Fuzzy-Technologies/1337/blob/48eb105305c2438e80eb92dd0bd59ea6155cfbb2/docs/SAVED_WEB_SCAN_DEMO.md#offline-session-handoff) or the [Russian procedure](https://github.com/Fuzzy-Technologies/1337/blob/48eb105305c2438e80eb92dd0bd59ea6155cfbb2/guide/ru/saved-web/index.md#offline-session-handoff). Run the last three individually so the expected refusal can be inspected. In a Chromium browser, open the sender's overview, follow the finding to input 1, and open the recipient's exported HTML.

The recorded runs each installed the built wheel with `uv pip install --require-hashes`, checked its origin and compared the installed package files with the wheel. Both guides ran with the same wheel, and all product commands processed only local saved files. To repeat the documentation checks, run these commands from the tested checkout.

```bash
uv sync --locked --extra dev --python 3.13
uv run --no-sync python tools/locale_documentation.py validate --output _build/675/locale.json
uv run --no-sync python tools/markdown_tables.py
uv run --no-sync pytest -n 2 -q -o addopts='' tests/unit/test_locale_documentation.py tests/unit/test_markdown_tables.py tests/unit/test_product_site_preparation.py
```

The [independent replay](published-head.json) ran all ten commands in each language on the published head `48eb105305c2438e80eb92dd0bd59ea6155cfbb2`. It has the same source tree as the author commit.
