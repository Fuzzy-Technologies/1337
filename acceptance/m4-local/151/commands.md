# Local verification for issue 151

The author ran the installed wheel on Linux amd64 with CPython 3.13.5. The native test starts etcd v3.5.17 and a Kubernetes v1.32.0 API server, creates synthetic resources and reads them using a dedicated mTLS identity. The fixture has no kubelet. The server audit is checked before the fixture is removed. All commands below run from the final source checkout.

## Build and install

```bash
git checkout 2fa194d491e241827653d310f596a2a1340f8e17
out="$PWD/_build/issue-151"
mkdir -p "$out"
bash tools/prepare_owned_kubernetes.sh "$out/bin"
uv sync --locked --extra dev --no-install-project --python 3.13
uv build --wheel --out-dir "$out/wheel"
sha256sum "$out"/wheel/*.whl
uv pip install --reinstall --offline --no-deps --python .venv/bin/python "$out"/wheel/*.whl
```

## Inventory, CLI and evidence contracts

```bash
COVERAGE_FILE="$out/.coverage" .venv/bin/python -m pytest -n0 -o addopts="" -q \
  tests/e2e/test_kubernetes_rollout_cli.py tests/e2e/test_runtime_cli.py \
  tests/unit/test_kubernetes_inventory.py tests/unit/test_kubernetes_observation.py \
  tests/unit/test_kubernetes_rollout.py tests/unit/test_kubernetes_runtime_view.py \
  tests/unit/test_retained_runtime_custody.py tests/unit/test_runtime_commands.py \
  tests/unit/test_runtime_input_budget.py \
  --cov=fuzzy1337.kubernetes_inventory --cov=fuzzy1337.runtime_commands \
  --cov=fuzzy1337._kubernetes_observation --cov-branch --cov-fail-under=80 \
  --cov-report=term --cov-report=json:"$out/coverage.json" --junitxml="$out/author.xml"
```

## Disposable API server

```bash
FUZZY1337_KUBERNETES_TEST_BIN="$out/bin" \
  FUZZY1337_KUBERNETES_TEST_RECEIPT="$out/receipt.json" \
  .venv/bin/python -m pytest -n0 --no-cov -o addopts="" -q \
  tests/functional/owned_kubernetes_inventory.py --junitxml="$out/native.xml"
```

UIDs, source digests and resource versions come from each disposable server instance. Evidence in this directory records the values from the author's run.

## Source and documentation

```bash
.venv/bin/python -m pytest -n0 -o addopts="" --no-cov -q \
  tests/unit/test_documentation_publication_policy.py tests/unit/test_documentation_render.py \
  tests/unit/test_locale_documentation.py tests/unit/test_markdown_tables.py \
  tests/unit/test_python_naming.py tests/unit/test_python_style.py \
  tests/unit/test_source_documentation_audit.py tests/unit/test_source_documentation_headers.py \
  --junitxml="$out/style.xml"
.venv/bin/1337-dev typecheck
.venv/bin/python tools/source_documentation_audit.py --check
.venv/bin/python tools/locale_documentation.py validate
```

For the deterministic EN/RU API reference and offline browser check, set `CHROMIUM` to an installed Chromium executable. This run used Chrome for Testing 158.0.8127.107.

```bash
uv pip install --python .venv/bin/python --require-hashes -r docs/requirements-api.lock
.venv/bin/python tools/build_api_reference.py
.venv/bin/python tools/verify_documentation_render.py --browser "$CHROMIUM" --output "$out/render.json"
```
