# Offline URL validation and credential confidentiality

The baseline at `bf18b4f98fa5aab8e984d268c316f2c91f700074` failed the new regression. A synthetic userinfo marker was visible in a formatted exception traceback. The malformed URL is now rejected with a fixed message. The parser exception is absent from both exception links. This check covers standard tracebacks and standard exception logging.

The two local commits and the two published commits have the same respective Git trees. The published candidate `e13ed0fe4e854aa7a288b745ba012935d06c88d8` and verified squash `8871fca2abe5870fc0d64879f9e80fdddf731f6e` have tree `c8ecb88d2ac0e889200639207fa62475e0eeec5a`. Both independent runs passed all 280 targeted tests on CPython 3.13.5, with 97.76% branch-inclusive coverage in the modified module. JUnit retains the original testcase names, outcomes and timings. Runner hostnames were removed.

The installed-package exercise imported five operations, checked four invalid URLs, reviewed two saved forms and compared the before/after cookie facts. The synthetic credential was absent from standard exception logging, tracebacks, metadata and exported JSON/HTML. The audit hook recorded zero socket events. [Candidate](installed.json) · [Landed result](landed.json) · [Candidate JUnit](targeted.xml) · [Landed JUnit](landed.xml) · [PR #684](https://github.com/Fuzzy-Technologies/1337/pull/684)

From a checkout at either published revision with Python 3.13 and uv, set `EVIDENCE` to the absolute path of this report directory.

```bash
uv sync --locked --extra dev --no-editable --python 3.13
mkdir -p _build
.venv/bin/python -I -m pytest --strict-config --strict-markers -q -o addopts='' --cov=fuzzy1337.scope --cov-branch --cov-report=term --cov-fail-under=80 tests/unit/test_graphql_import.py tests/unit/test_scope.py tests/contract/test_api_import_contract.py tests/contract/test_scope_contract.py tests/unit/test_response_commands.py::test_ResponseCliReviewsSavedPostureWithoutDisclosingInput tests/unit/test_response_commands.py::test_ResponseCliComparesSavedPostureWithIndependentCoverage
.venv/bin/python "$EVIDENCE/check_report_privacy.py"
```
