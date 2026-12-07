# Saved session review confidentiality

The Python saved-response review used to echo repeated field names in its exception message. A malformed JSON document or invalid UTF-8 could leave the original text or bytes attached to the raised exception. The repair returns a fixed ValueError after leaving the parser handler. Source fields and parser exceptions no longer appear in the ordinary traceback.

All three added regression cases failed at the original baseline. The targeted and coverage suites run locally and overlap. The installed-wheel exercise covers both success and refusal across review, saved declaration selection, comparison and batch export. Observable expiry refers to the operator-supplied state. A saved declaration remains unverified.

[Tree, wheel identity and totals](receipt.json) · [Local JUnit](junit.xml) · [Installed-wheel check results](installed.json)

Reproduce from the recorded candidate on Python 3.13 after installing the locked developer dependencies and the API documentation lock.

```bash
PYTHONPATH=src python -m pytest --no-cov -q tests/unit/test_saved_session_forms.py tests/unit/test_saved_session_cookies.py tests/unit/test_saved_session_url_posture.py tests/unit/test_saved_web_scan_integrity.py tests/unit/test_response_commands.py tests/unit/test_requests.py tests/unit/test_python_naming.py tests/unit/test_markdown_tables.py tests/unit/test_source_documentation_audit.py
uv build --wheel --out-dir _build/session-dist
uv venv --python 3.13 _build/session-venv
uv pip install --python _build/session-venv/bin/python _build/session-dist/*.whl
_build/session-venv/bin/python -I accept.py
```
