# Offline reporting and operator navigation

[Task #686](https://github.com/Fuzzy-Technologies/1337/issues/686) · [PR #689](https://github.com/Fuzzy-Technologies/1337/pull/689) · [Verified develop commit](https://github.com/Fuzzy-Technologies/1337/commit/7f388a6fd2718e54c93dce11d2131e9b889a3f55)

Download [the standalone English and Russian reading copy](review.html) and open it in a browser to read the complete texts. The translations are available for human review. The ordinary release renderer uses the marked English fallback until approval.

| Local verification | Result |
| --- | --- |
| Author tests | 743 passed. [Author receipt](author-verification.json) |
| Independent tests on the reviewed Git tree | 239 passed. [JUnit](reviewer-junit.xml) |
| Tests on the integrated develop commit | 239 passed, zero skipped. [JUnit](landed-junit.xml) |

[Commit and tree identities](landed.json) bind each run to its source. The landed tree equals the Git merge of the accepted candidate with its actual develop parent. The author, reviewer and integrated runs overlap.

Run the independent checks on Python 3.13 with the locked development and API documentation dependencies installed.

```bash
python -m pytest -q --no-cov tests/unit/test_api_reference.py tests/unit/test_locale_documentation.py tests/unit/test_documentation_render.py
```
