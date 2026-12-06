# Local documentation acceptance for issue 598

The local candidate `68659ef4907b2fa063e138a8741b5be505e0653e` builds on `8733e6fc1b160245426d51c327a96a32117fef26`. It keeps the guided-assessment link in the reader's locale when the API overview displays the English fallback. The Russian source page also describes the current language policy.

| Check | Local result |
| --- | --- |
| Documentation tests | 662 passed, zero skipped |
| Chromium UI and navigation | 10 passed, zero skipped |
| Reproducible current API | Both wheel-based renders produced the same 259 files per language, including 212 HTML pages each |
| Composed site | 1,712 files and 249,341 internal references verified |
| Retained release inputs | All 544 API files from 0.3.0 and all 361 from 0.4.0 matched the published archives byte for byte. All 25 retained operator-guide inputs matched the custody receipt. |
| Public site observation | 18 of 24 sampled URLs returned HTTP 200. The six HTTP 404 responses are listed in [public-routes.json](public-routes.json). All six routes opened in the local build. |

The full release language check found 3,370 missing Russian units and 72 awaiting review. Candidate package metadata and the lock file select 0.3.0. The stable master package selects 0.4.0. The 0.5.0 snapshot check refused the candidate version. These results leave issue 598 open.

[receipt.json](receipt.json) records the source trees, three changed file hashes, build manifests, release archive hashes and test totals. The [documentation JUnit](junit-docs.xml) and [browser JUnit](junit-browser.xml) retain the original test names, verdicts and timings. Their raw and published SHA-256 values are in the receipt. The only omitted XML field is the runner hostname.

## Repeat the local checks

Use a clean checkout of the candidate tree identified in the receipt. Set `EVIDENCE` to this evidence directory. Use Python 3.13, Node.js, Jekyll 3.10.0, CommonMarkGhPages 0.5.1 and a local Chromium executable. The portable browser check below accepts the executable through `CHROMIUM`. The recorded run used Debian Chromium Headless Shell 156.0.8078.79 and Playwright 1.65.2.

```bash
git rev-parse HEAD 'HEAD^{tree}'
uv sync --locked --extra dev --no-editable --python 3.13
uv pip install --python .venv/bin/python --require-hashes -r docs/requirements-api.lock
uv pip install --python .venv/bin/python playwright==1.65.2
mkdir -p _build/checkpoint598 _build/pages
.venv/bin/python -m pytest -n 2 --dist=loadscope -o addopts='' --no-cov -q \
  tests/unit/test_api_reference.py tests/unit/test_locale_documentation.py \
  tests/unit/test_compose_documentation.py tests/unit/test_documentation_custody.py \
  tests/unit/test_source_documentation_audit.py tests/unit/test_product_site_preparation.py \
  tests/unit/test_documentation_publication_policy.py tests/unit/test_documentation_render.py \
  tests/unit/test_markdown_tables.py tests/unit/test_python_naming.py tests/unit/test_pages_source.py \
  --junitxml=_build/checkpoint598/junit-docs.xml
.venv/bin/python tools/build_api_reference.py
.venv/bin/python tools/prepare_product_site.py --output _build/product-source \
  --guide-compatibility --local-api-version 0.3.0 --local-api-version 0.4.0
(
  cd _build/product-source
  JEKYLL_ENV=production ruby -e 'gem "jekyll", "3.10.0"; require "jekyll"; require "jekyll-commonmark-ghpages"; load Gem.bin_path("jekyll","jekyll","3.10.0")' \
    -- build --source "$PWD" --destination "$PWD/../product-site"
)
```

Obtain the two original API archive and manifest pairs from the repository's tagged releases. The local run used the public HTTPS release asset URLs through the configured proxy. The project's isolated acquisition subprocess could not access that proxy. Verify the independently pinned checksums in `tools/compose_documentation.py` and the tag identities before using either pair.

```bash
mkdir -p _build/checkpoint598/archives
for v in 0.3.0 0.4.0; do
  git fetch --no-tags origin "refs/tags/v$v:refs/tags/v$v"
  stem="1337-$v-api-docs"
  p="_build/checkpoint598/archives/$stem"
  for ext in tar.gz manifest.json; do
    curl -fsSL "https://github.com/Fuzzy-Technologies/1337/releases/download/v$v/$stem.$ext" -o "$p.$ext"
  done
  .venv/bin/python - "$v" "$p" <<'PY'
import hashlib, sys
from pathlib import Path
from tools.compose_documentation import PUBLISHED_DIGESTS
version, prefix = sys.argv[1:]
for extension, role in (("tar.gz", "archive"), ("manifest.json", "manifest")):
    with Path(f"{prefix}.{extension}").open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == PUBLISHED_DIGESTS[version][role]
PY
  .venv/bin/python tools/compose_documentation.py --verify-version-archive "$p.tar.gz" \
    --archive-manifest "$p.manifest.json" --expected-revision "$(git rev-parse "v$v^{commit}")" \
    --expected-tree "$(git rev-parse "v$v^{tree}")" --expected-version "$v" \
    --expected-epoch "$(git log -1 --format=%ct "v$v")"
done
p=_build/checkpoint598/archives
.venv/bin/python tools/compose_documentation.py --product-site _build/product-site \
  --api-root _build/api-reference --output _build/pages/1337 --base-path /1337 \
  --revision "$(git rev-parse HEAD)" --require-published-archives \
  --retained-api-archive "$p/1337-0.3.0-api-docs.tar.gz" \
  --retained-api-sha256 cb6be49340862ff2fef1319124f17962299b162fc0e83b6b2f5d480b3016ebca \
  --retained-api-archive "$p/1337-0.4.0-api-docs.tar.gz" \
  --retained-api-sha256 59bea4f4bae01ee616d96b8f1885f92a6e462a55ec228081e2651fb431e3988c
```

The browser harness runs the repository's eight desktop, mobile, light and dark UI/search cases and opens the guided assessment and the Versions links in both languages on loopback. Select the local executable or its distribution wrapper before running it.

```bash
mkdir -p _build/checkpoint598/toolchain
ln -s "$(command -v "${CHROMIUM:?Set CHROMIUM to the local executable}")" \
  _build/checkpoint598/toolchain/owned-chromium
cp "$EVIDENCE/browser-checks.py.txt" _build/checkpoint598/test_local_pages.py
FUZZY1337_RUN_API_REFERENCE_BROWSER=1 PYTHONPATH="$PWD" .venv/bin/python -m pytest \
  -n0 --no-cov -o addopts='' -q _build/checkpoint598/test_local_pages.py \
  --junitxml=_build/checkpoint598/junit-browser.xml
.venv/bin/python tools/locale_documentation.py validate-release
```

The last command is a separate release-readiness check. It returned exit status 1 on this candidate. No release or deployment was performed.
