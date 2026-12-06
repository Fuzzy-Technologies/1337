# Local HTTPS and reverse-proxy acceptance for #97 and PR #668

On 6 December 2026 the installed CLI passed all 11 end-to-end cases on Debian 13 amd64 and CPython 3.13.5. A further 150 tests passed for the transport contract, input validation and header handling. All three original JUnit reports show zero skips, failures and errors.

| Check | Local observation |
| --- | --- |
| Source in develop | `6e2c09ca7f410f1e0db9d2fe19c164eb73e2b957` |
| Wheel SHA-256 | `2bea15379d80d91f9f8707c5589a2e6f09732d5a55c461c7b9504b76f60ba84e` |
| Installed package | 217 package files matched the wheel byte for byte |
| Private-CA HTTPS | All 10 cases passed. Trusted, gzip and keep-alive responses retained HTTP 200. Invalid or incomplete responses produced protocol errors. Four certificate or trust failures stopped before HTTP. Denied consent made zero connections. |
| Reverse proxy | Apache 2.4.71, ModSecurity 2.9.11 and CRS 3.3.7. The test verified all eight package hashes against the repository oracle. |
| Requests | The backend received `/open-sample` once and returned 200. The fixture's access rule returned 403 for `/held-sample` before it reached the backend. The test confirmed the CRS version in the runtime log and zero vulnerability findings. |

## Reproduce

From the exact source commit, prepare the eight Debian packages listed in `labs/targets/proxy-regression/crs-oracle.v1.json` in a local directory. Set `FUZZY1337_CRS_DEBS` to its absolute path. The test validates SHA-256 before extraction and starts both services on loopback under the current unprivileged user.

```bash
uv sync --locked --extra dev --no-install-project --python /usr/bin/python3.13
.venv/bin/python -m build --wheel --no-isolation --outdir ../97-local/wheel
uv pip install --offline --python .venv/bin/python --no-deps ../97-local/wheel/*.whl
mkdir -p ../evidence/97
.venv/bin/python -m pytest -n0 --no-cov -o addopts= -q \
  tests/e2e/test_quick_https_private_ca.py --junitxml=../evidence/97/https-junit.xml
.venv/bin/python -m pytest -n0 --no-cov -o addopts= -q \
  tests/e2e/test_pinned_crs_transport.py --junitxml=../evidence/97/crs-junit.xml
.venv/bin/python -m pytest -n0 --no-cov -o addopts= -q \
  tests/unit/test_native_http.py tests/unit/test_scan_input_boundaries.py \
  tests/integration/test_native_discovery.py::test_InstalledWorkerChecksCompleteHeaderFields \
  --junitxml=../evidence/97/transport-junit.xml
```

The machine-readable receipt lists the ten HTTPS outcomes, the paths recorded by the independent backend request handler and checksums for the JUnit files.
