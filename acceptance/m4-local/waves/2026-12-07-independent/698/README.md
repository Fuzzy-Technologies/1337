# Rejected OpenAPI source data in SDK exceptions

The public offline SDK keeps the existing ValueError diagnostics while discarding input-bearing decoder exceptions. Eight regression cases cover malformed JSON/YAML, duplicate fields, raw invalid Unicode and invalid Unicode decoded from escape sequences. All eight failed on the recorded base. With the fix, all passed on the installed wheel within the 286 selected unit, contract, integration and CLI cases.

Three additional CLI cases exercised both an explicitly selected file and its retained evidence identifier. Invalid JSON, duplicate keys and malformed raw UTF-8 each returned exit 4 during normalization. The original acquisition and SHA-256 were preserved, operator output omitted the synthetic private marker, and neither model nor workspace revision advanced. Re-selecting that rejected original returned exit 4 and `source-context`, as expected without a prior admitted context. These controls passed before and after the change. YAML remains an explicit SDK input format.

The final candidate passes the repository naming and source documentation checks. Against the base, the AST style inventory dropped one previous private-function finding, with zero findings on all four touched Python files. Source documentation has zero changed findings on the canonical 860-file audit. [Full inventory comparison](source-and-style.json).

## Reproduction

Run in a checkout of the recorded revision with the project development dependencies and PyYAML 6.0.3. Build the wheel and install it in a fresh test environment. Make the project dev test tools available there as well. The commands below run in the checkout, with the fresh environment active. Keep the receipt and local test helper outside the product tree.

```sh
python -m build --no-isolation --wheel
python -m pytest -o addopts= --strict-config --strict-markers -n 2 \
  --cov=fuzzy1337.openapi --cov=fuzzy1337.openapi_yaml --cov-branch \
  tests/unit/test_openapi.py tests/unit/test_openapi_yaml.py tests/unit/test_openapi_commands.py \
  tests/contract/test_openapi_contract.py tests/integration/test_openapi_model.py \
  tests/e2e/test_openapi_product_cli.py
python -m pytest --no-cov /path/to/this/report/test_installed_custody.py
ruff check src/fuzzy1337/openapi.py src/fuzzy1337/openapi_yaml.py \
  tests/unit/test_openapi.py tests/unit/test_openapi_yaml.py
mypy src/fuzzy1337/openapi.py src/fuzzy1337/openapi_yaml.py
```

[Measured revision, wheel checksum, test counts and coverage](receipt.json). The baseline JUnit records eight expected failures and omits the traceback body. The other JUnit files record passing runs. Each exported JUnit omits the local hostname.
