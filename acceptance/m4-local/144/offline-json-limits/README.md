# Offline OpenAPI input budgets

The JSON importer counts keys, values and containers before calling the standard tree decoder. It rejects a shape outside the existing node or depth budget. Quoted and escaped punctuation remains string data. JSON syntax and number validation still use the standard decoder. The YAML profile already checks these budgets during event processing.

| Check | Local result |
| --- | --- |
| New controls on 313b482 | Both failed because the standard decoder was called on documents beyond the application limit. |
| Targeted unit, contract, integration and installed CLI checks | 278 passed, zero skips or failures. |
| Module coverage | 96.81% statement and branch coverage of fuzzy1337.openapi. |
| 9 independent installed-console invocations | Five succeeded: OpenAPI, Swagger, depth 32, 20,000 nodes, quoted and escaped punctuation. Four returned exit 4 during normalization: depth 33, 20,001 nodes and two external references. Model and workspace were identical before and after each refusal. |
| Source custody and I/O | All nine acquisitions retained the exact input bytes. A process audit hook observed zero attempts to open the external fixture or perform network resolution or connection. |
| Punctuation and scalar controls | An independent tree counter matched 906 admission decisions for 302 finite documents. |
| Maximum byte limit | Four 1-MiB documents with ASCII text, quoted punctuation, escaped quotes or multibyte Unicode all kept their exact decoded string. [Measured inputs](max-byte-inputs.json) |
| Static and documentation checks | Ruff, mypy, source documentation, naming, locale inventory, Markdown tables and git diff --check passed. |

The full source commit and tree are listed in [receipt.json](receipt.json). The baseline JUnit contains only the fact that the decoder was called on the two over-budget inputs. The published JUnit files omit the local hostname.

## Repeat the repository checks

Use Python 3.13 and the locked development dependencies. The E2E tests invoke the installed CLI. Run these commands from the recorded checkout.

```bash
uv sync --locked --extra dev --no-editable --python 3.13
.venv/bin/python -m pytest -n 2 --dist loadfile -q --no-cov tests/unit/test_openapi.py tests/unit/test_openapi_yaml.py tests/unit/test_openapi_commands.py tests/contract/test_openapi_contract.py tests/integration/test_openapi_model.py tests/e2e/test_openapi_product_cli.py
```

[Suite JUnit](suite-junit.xml) · [Baseline controls](baseline-junit.xml) · [Installed CLI results](installed-checks.json) · [Independent node and depth counts](structure-parity.json).

## Repeat the supplementary observations

Copy the three scripts from this packet into the verified checkout's `_build/acceptance/` directory, then run them from the repository root with its installed virtual environment. They create temporary synthetic workspaces below `_build` and write the observed JSON results in `_build/acceptance/`.

```bash
.venv/bin/python _build/acceptance/installed_checks.py
.venv/bin/python _build/acceptance/structural_boundaries.py
.venv/bin/python _build/acceptance/max_bytes.py
```
