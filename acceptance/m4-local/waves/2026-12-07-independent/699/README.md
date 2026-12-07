# GraphQL SDK error privacy

The six negative controls reproduce the original rejected-source retention on the base commit. The tests cover malformed JSON or SDL, duplicate JSON names or unknown SDL types, and invalid UTF-8. Both API routes return the same fixed ValueError after the fix. Its cause and context are empty. The CLI continues to return status 4 for each invalid input.

The installed positive controls exercise real imports, typed operations, retained evidence, and inventory. The malformed introspection command retains its physical acquisition and leaves the model/workspace commit unattempted. The invalid SDL review leaves every saved file unchanged.

Run from the tested repository checkout with Python 3.13, the development dependencies and the optional graphql-sdl extra.

```text
python -m pytest -q --no-cov tests/unit/test_graphql_import.py tests/unit/test_graphql_sdl.py tests/integration/test_api_import.py tests/integration/test_graphql_import_model.py tests/contract/test_api_import_contract.py
python -m build --wheel --no-isolation
```

Install the resulting wheel, graphql-core 3.2.14 and pytest in a new virtual environment. From that environment run:

```text
python -I installed.py /absolute/path/to/checkout installed.xml
```

Each installed check imports the delivered wheel. The script reuses the repository-owned fixture builders to create temporary workspaces and original acquisition records.
