# Retained protocol record diagnostics

The pre-change public Python interfaces raised a fixed outer ValueError when presented with malformed JSON or invalid UTF-8. Its decoder cause still exposed the original text or bytes through JSONDecodeError.doc or UnicodeDecodeError.object and repr. Duplicate keys produced a fixed cause without the input marker. The previous failure and final verification use only synthetic retained files.

The focused suite includes the protocol modules, evidence storage and repository style checks. The independent installed-wheel exercise covers both valid profiles, both malformed encodings, duplicate keys, either side of gRPC comparison, and two modified evidence blobs. It checks ordinary Python tracebacks, exception arguments and chaining, both console formats, process status and the saved owners. Editing just the installed-wheel acceptance file or changing working directories does not alter which installed package it exercises when called with the wheel environment Python and -I.

Use a clean checkout of the recorded revision with Python 3.13. Run the following reproducible steps. Replace PACKET with the extracted evidence directory.

```bash
uv sync --locked --extra dev
.venv/bin/python -m pytest --no-cov -n 2 --dist loadscope -q tests/unit/test_grpc_inventory.py tests/unit/test_websocket_inventory.py tests/unit/test_python_style.py tests/unit/test_python_naming.py tests/unit/test_markdown_tables.py tests/unit/test_evidence.py
.venv/bin/python -m pytest -q -o addopts='' --cov=fuzzy1337.grpc_inventory --cov=fuzzy1337.websocket_inventory --cov-branch --cov-fail-under=80 tests/unit/test_grpc_inventory.py tests/unit/test_websocket_inventory.py
.venv/bin/ruff check src/fuzzy1337/grpc_inventory.py src/fuzzy1337/websocket_inventory.py tests/unit/test_grpc_inventory.py tests/unit/test_websocket_inventory.py
.venv/bin/python -m mypy src/fuzzy1337/grpc_inventory.py src/fuzzy1337/websocket_inventory.py
uv build --wheel --out-dir _build/dist
uv venv --python 3.13 _build/installed
uv pip install --python _build/installed/bin/python _build/dist/*.whl
_build/installed/bin/python -I PACKET/verify_installed.py
```

All test runs were local. This packet covers the confidentiality criterion for the existing saved views in #206. The live protocol and session workflows belong to the remaining acceptance in that task.
