# Local replay

Use Python 3.13 and the verified GitHub candidate recorded in
`receipt.json`. Check it out before installing the wheel.

```bash
git checkout --detach e38ec8b55d0f5d14cc0a5b3c037d87ffbdf419cc
```

Download `runtime-replay.zip` beside the checkout’s `pyproject.toml`. From the
checkout root, with the installed wheel active, run the four offline checks:

```bash
python -m zipfile -e runtime-replay.zip _build/377-replay
FUZZY1337_RUNTIME_IMAGE_SOURCE="$PWD/_build/377-replay/retained-image-evidence" \
  python -m pytest -n0 -o addopts="" tests/functional/test_runtime_image_correlation.py
```

The full local command set follows. The input contract is documented in
`docs/IMAGE_SBOM_VIEW.md` under “Local runtime correlation demo”.

```bash
uv sync --locked --extra dev --no-editable
uv build --wheel --out-dir _build/acceptance-wheels --offline
uv pip install --reinstall --no-deps --offline --python .venv/bin/python _build/acceptance-wheels/*.whl
export PATH="$PWD/.venv/bin:$PATH"

python -m pytest -n 2 --dist loadfile -o addopts="" \
  --cov=fuzzy1337.kubernetes_runtime_view --cov=fuzzy1337.image_package_layer_view \
  --cov=fuzzy1337.docker_runtime_view --cov-branch --cov-report=json:coverage.json \
  --junitxml=inventory.xml -q $(cat test-paths.txt)

python -m pytest -n 2 --dist loadfile -o addopts="" \
  tests/unit/test_python_style.py tests/contract/test_trivy_license_policy_contract.py \
  tests/unit/test_native_image_workflow.py \
  -k 'test_DockerScanCorrelation or test_ExactDockerScanCorrelation or Python or Naming or LicensePolicy' \
  --junitxml=contracts.xml

python -m pytest -n 2 --dist loadfile -o addopts="" tests/unit/test_native_image_workflow.py \
  -k 'Cancelled or Cancellation or DurableSaveFailures or NativeCompletionReplayRefusesChangedOriginalsAndBasis or NativeCompletionPublicationFailure or FailedOriginalVersion' \
  --junitxml=state.xml

FUZZY1337_RUNTIME_IMAGE_SOURCE="$PWD/_build/377-replay/retained-image-evidence" \
  python -m pytest -n0 -o addopts="" tests/functional/test_runtime_image_correlation.py \
  --junitxml=runtime.xml
```

Copy `test-paths.txt` from this report into the command directory before
running the inventory command. The source oracle is
`tests/fixtures/trivy/runtime_image_oracle.json`. The package advisory boundary
uses the two inert Docker-save archives from `tests/fixtures/trivy/native_archive.py`
and original source expectations in `tests/fixtures/trivy/native_oracle.json`.
Both direct runs used the pinned official `trivy image --input` with JSON,
`--scanners vuln --list-all-pkgs --offline-scan --skip-db-update` and all
Java, check, VEX and version updates disabled. The controlled API path called
`ScanNativeImage(..., approve_safe_image=True, timeout_seconds=30, retainCompletion=True)`
with a current explicit artifact grant and an approved local SAFE policy.
`VerifyNativeImageScanCompletion` reopened its original terminal acquisition.

`SHA256SUMS` covers the public reports. The JUnit files retain every test case
and outcome. Machine hostnames were removed. Both original and published
JUnit SHA-256 values appear in `receipt.json`. Synthetic source record hashes
and provider receipts appear in `runtime-receipt.json`.
