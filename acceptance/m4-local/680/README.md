# Runtime fixture naming check

The repository naming command reported two local variables on the base commit.
The candidate renames the current namespace UID and the certificate-signing-request
UID. Reversing the six references restores the original source bytes and the
original Python syntax tree.

The full repository naming and Ruff commands passed. The 33 pytest cases cover
the repository style rules, naming baseline, Kubernetes owner scope and two
focused fixture checks. An interrupted certificate approval on a synthetic command
transport preserves the replacement namespace during the stale deletion attempt,
then cleans up the current CSR and namespace in order.

Run from the candidate checkout with the project development environment.
Set `EVIDENCE` to this evidence directory.

```bash
python tools/python_naming.py
python -m ruff check .
python -m pytest -n0 --no-cov -o addopts= -q \
  tests/unit/test_python_style.py tests/unit/test_python_naming.py \
  tests/unit/test_kubernetes_inventory.py::test_KubernetesExportedOwnerUidCannotBypassNamespaceOrClusterScope \
  "$EVIDENCE/test_fixture_contract.py"
```

[Candidate and syntax-tree digest](summary.json) · [Local JUnit](tests.junit.xml)
