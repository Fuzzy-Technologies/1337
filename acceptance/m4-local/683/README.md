# Localized guide navigation and release validation

The Russian API overview now links to the Russian guided assessment when the development overview shows a marked English fallback. Strict release validation detects an unchanged English sentence inside a Russian paragraph. Deliberately quoted examples, code, short protocol names and elements marked as literal retain their original content. Explicit fallback markers still fail validation.

[PR #685](https://github.com/Fuzzy-Technologies/1337/pull/685) was tested on `866e9fe4529ce02650d6e45e8212cae136df1954`, Git tree `6ab4da8a298b1e12dfdc6bab4e420e3c03645e71`. The implementation and reviewer used independent local checkouts.

| Check | Observed result |
| --- | --- |
| Initial mixed-language fixture | On the original implementation the two tests for mixed paragraphs failed. The two tests for an entirely English paragraph passed. [Baseline](baseline.json) |
| Assembled guide pages | The English and Russian overview links both led to matching-language guide pages with HTTP 200. [Independent check](links-reviewer.json) · [Chromium navigation](clicked-guide.json) |
| Served mixed-language pages | Chromium received HTTP 200 with Russian language metadata. Strict validation returned 1 for mixed paragraphs on latest and on a synthetic versioned route. Both corrected controls returned 0. [Latest](http-mixed-latest.json) · [Versioned fixture](http-mixed-0.5.0.json) |
| Documentation and browser tests | 676 documentation tests and 15 browser/HTTP cases passed with zero skips. The reviewer separately repeated 142 affected tests on the published candidate. [Docs JUnit](docs.xml) · [Browser JUnit](browser.xml) · [Reviewer JUnit](published.xml) |
| Wheel-based renders and archives | Two local builds matched across 260 files per locale, including 213 HTML pages per locale. All 905 original archive files across 0.3.0 and 0.4.0 matched. The composed site contained 1,715 files and passed verification of 250,349 internal references. [Detailed verification bundle](local-verification.zip) |

## Reproduction

Run these commands in a checkout of the recorded candidate or its verified squash on Python 3.13. The supplementary browser checks, build manifests, exact archive identities and selected rendered pages are in the verification bundle (SHA-256 `8e3a5f767f3d95dea442e8eae229b1f33496cca0f6e3af77c2aeafc23fd14337`).

```bash
uv sync --locked --extra dev --no-editable --python 3.13
uv pip install --python .venv/bin/python --require-hashes -r docs/requirements-api.lock
.venv/bin/python -m pytest -n 2 --dist=loadscope --no-cov -o addopts='' -q \
    tests/unit/test_documentation_render.py tests/unit/test_api_reference.py
```

The separate release-wide inventory for #598 still reported **3,363 missing Russian translations and 95 pending review**. The development package metadata selected 0.3.0, so the actual 0.5.0 snapshot check refused that version. On the publicly deployed site 18 of 24 sampled routes returned 200 and six returned 404 at the recorded time. [Public route results](public.json) · [Release acceptance task](https://github.com/Fuzzy-Technologies/1337/issues/598).

The verified squash on develop was `379b5b98e57268d8c26d8dce89c148f2b8d47500`. Its tree matched the approved candidate exactly. All 142 affected tests passed again, without skips. [Landed JUnit](landed.xml).
