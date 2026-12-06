# Local verification for #672

Tested commit `64c62f7a457d9a9a89e3e6ebefd83b49ad5e254f`, tree `33ad10cb458f24ba5ae072c7e85ca5eb2242cc16`. Both runs used synthetic release metadata and local workflow files.

| Local series | Passed | Failed | Skipped | Time |
| --- | ---: | ---: | ---: | ---: |
| [Author](junit-author.xml) | 757 | 0 | 0 | 16.413 s |
| [Independent review](junit-independent.xml) | 668 | 0 | 0 | 11.355 s |

The independent reviewer repeated 668 of the author's cases. The two runs cover 757 distinct pytest node IDs. The event matrix reads all 18 workflow files. Release tests exercise PR identity, the tested parents and tree, original Pages artifacts, and the original push evidence for the 0.3.0 and 0.4.0 tags. Branch-inclusive coverage reached 93.27% in `release_delivery.py` and 98.25% in `documentation_publication_policy.py`. The [receipt](receipt.json) includes the artifact hashes and static results.

## Reproduce

From a clean checkout at the tested commit, set `evidence` to the directory containing these two XML files. Install Python 3.13 and the locked development dependencies. The following Linux commands reconstruct both original selections from their case IDs.

```bash
uv sync --locked --extra dev --python 3.13
mkdir -p _build/checkpoint-672
for series in author independent; do
  .venv/bin/python - "$evidence/junit-$series.xml" > "_build/checkpoint-672/$series.txt" <<'PYTHON'
import sys
import xml.etree.ElementTree as ET

for case in ET.parse(sys.argv[1]).iter("testcase"):
    print(case.get("classname").replace(".", "/") + ".py::" + case.get("name"))
PYTHON
  .venv/bin/python -m pytest -n 0 -q -o addopts='' \
    "@_build/checkpoint-672/$series.txt" --junitxml="_build/checkpoint-672/$series.xml"
done
```

The author also used `--cov=tools.release_delivery --cov=tools.documentation_publication_policy --cov-branch --cov-config=/dev/null --cov-report=json:_build/checkpoint-672/coverage.json`. To reproduce the static checks, use actionlint 1.7.7 and the locked development environment.

```bash
base=8733e6fc1b160245426d51c327a96a32117fef26
actionlint -color=false -shellcheck='' -pyflakes='' .github/workflows/*.yml
.venv/bin/ruff check $(git diff --name-only "$base" HEAD -- '*.py')
.venv/bin/python tools/markdown_tables.py
.venv/bin/python tools/documentation_publication_policy.py .github/workflows/documentation.yml
.venv/bin/python tools/source_documentation_audit.py --check
git diff --check "$base" HEAD
```
