# Local verification for #700

The public Docker and Kubernetes SDK apply methods were exercised with saved, synthetic inputs. The nine confidentiality regressions returned source-bearing parser exceptions before the fix. On the candidate they retain their diagnostic messages and leave the underlying cause and context empty. The CLI continues returning status 4 for normalization failures. Model and workspace snapshots remain unchanged. The scope-authorized original bytes remain available to their evidence owner.

The installed acceptance script checks 15 inputs through both the SDK and CLI. Its valid controls also replay from retained originals after the source file is removed. It includes duplicate-field and JSON-null compatibility controls. Every call is local and uses a newly created workspace. The script takes the checkout path and evidence output directory as arguments.

Run from the commit recorded in summary.json using CPython 3.13 and the locked project development dependencies.

```sh
python -m pytest -o addopts='' -q tests/unit/test_docker_inventory.py tests/unit/test_kubernetes_inventory.py tests/contract/test_runtime_import_contract.py tests/integration/test_runtime_import.py --cov=fuzzy1337.docker_inventory --cov=fuzzy1337.kubernetes_inventory --cov-branch --junitxml=targeted.xml
ruff check src/fuzzy1337/docker_inventory.py src/fuzzy1337/kubernetes_inventory.py tests/unit/test_docker_inventory.py tests/unit/test_kubernetes_inventory.py
mypy --follow-imports=silent src/fuzzy1337/docker_inventory.py src/fuzzy1337/kubernetes_inventory.py
python -m build --no-isolation --wheel --outdir _build/wheels
```

Install that wheel and pytest 9.2.0 in a fresh virtual environment. Run its Python with `installed_cases.py /path/to/checkout /path/to/evidence`. The output directory must exist. The script verifies that the product comes from that environment before running SDK and console acceptance. In the author environment the installed wheel and its runtime dependency were isolated; pytest for the test harness was supplied from the local test environment. No external targets or services were contacted.
