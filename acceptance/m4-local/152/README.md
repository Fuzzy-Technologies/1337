# Effective authorization for named Kubernetes Pod reads

Product source: `bf18b4f98fa5aab8e984d268c316f2c91f700074`. The local candidate
`0d1ab1248ace9e48e5e572a4de5ac0848cc745b8` adds the test and instructions.
The candidate and base built the same product wheel, SHA-256
`791d4ab667590a8c5956b3da360081fd1ceb87c911bdfa01d011711ea6bccfc6`.

The #151 loopback fixture runs Kubernetes v1.32.0 and etcd v3.5.17. It provisions
two named Pods, a dedicated mTLS reader, and a namespaced RoleBinding. The named
configuration command runs with an explicitly authorized local policy and both
exact URLs in the scope. An admin confirms both Pods exist. A SubjectAccessReview
checks the selected name and verb before each CLI invocation; the audit of the
actual reader contains exactly three GETs. After the binding is removed, the CLI
reuses the same kubeconfig and unchanged local policy and scope. Every read
preserves all six workspace files, including the original evidence.

| Selection | API audit | CLI exit | Observation |
| --- | ---: | ---: | --- |
| Named Pod in the grant | 200 | 0 | Matching UID and configured image |
| Existing second Pod outside the named grant | 403 | 4 | null |
| First Pod after removal of its RoleBinding | 403 | 4 | null |

Both denials use the public CLI category `resource-observation`. The server
audit supplies the HTTP status. The evidence covers one identity and two Pod
names at the time of this test. Workload connectivity and other permissions
require separate evidence.

## Reproduce locally

On Linux amd64 with OpenSSL, curl, Git, Python 3.13 and uv, run from the
repository root. Set `EVIDENCE` to the absolute path of this checkout’s `acceptance/m4-local` directory.
Choose fresh destinations for binaries and each JSON receipt.

```bash
reader_test="$EVIDENCE/152/owned_kubernetes_reader.py"
out="$PWD/_build/verify-reader"
mkdir -p "$out"
bash tools/prepare_owned_kubernetes.sh "$out/bin"
uv sync --locked --extra dev --no-install-project --python 3.13
uv build --wheel --out-dir "$out/wheel"
sha256sum "$out"/wheel/*.whl
uv pip install --offline --no-deps --reinstall --python .venv/bin/python "$out"/wheel/*.whl
FUZZY1337_KUBERNETES_TEST_BIN="$out/bin" \
FUZZY1337_KUBERNETES_TEST_RECEIPT="$out/receipt.json" \
  .venv/bin/python -m pytest -n0 --no-cov -o addopts="" -q \
  "$reader_test" --junitxml="$out/native.xml"
.venv/bin/python -m pytest -n0 --no-cov -o addopts="" -q \
  tests/unit/test_kubernetes_observation.py tests/unit/test_kubernetes_inventory.py \
  tests/unit/test_kubernetes_runtime_view.py --junitxml="$out/units.xml"
uv pip install --python .venv/bin/python --require-hashes -r docs/requirements-api.lock
.venv/bin/python -m pytest -n0 --no-cov -o addopts="" -q \
  tests/unit/test_documentation_publication_policy.py tests/unit/test_documentation_render.py \
  tests/unit/test_locale_documentation.py tests/unit/test_markdown_tables.py \
  tests/unit/test_python_naming.py tests/unit/test_python_style.py \
  tests/unit/test_source_documentation_audit.py tests/unit/test_source_documentation_headers.py \
  --junitxml="$out/style.xml"
.venv/bin/ruff check .
.venv/bin/python tools/python_naming.py
.venv/bin/1337-dev typecheck
.venv/bin/python tools/source_documentation_audit.py --check
.venv/bin/python tools/locale_documentation.py validate
```

[author.json](author.json) and [reviewer.json](reviewer.json) contain only the fixture details selected by the test after
teardown. The exported JUnit files omit runner hostnames; testcase outcomes
and timings are preserved. A rerun creates fresh Kubernetes UIDs, resource
versions, and a different original source digest.

The author ran 399 runtime units, 290 documentation and style checks, and the native exercise. A second local execution of the native exercise independently confirmed all three server decisions. [Runtime units](runtime-units.xml) · [Documentation and style](style.xml) · [Author run](author.xml) · [Reviewer run](reviewer.xml)
