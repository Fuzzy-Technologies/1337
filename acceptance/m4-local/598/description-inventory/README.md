# Generated API descriptions and Russian review copy

[Documentation task #598](https://github.com/Fuzzy-Technologies/1337/issues/598) · [PR #692](https://github.com/Fuzzy-Technologies/1337/pull/692) · [Verified develop commit](https://github.com/Fuzzy-Technologies/1337/commit/313b48239da3a5dbea2d9feeb2ee0c3bdcac99d5)

Six descriptions already displayed by the installed-wheel reference now have translation identifiers. The Russian texts are in editorial review. The complete current Russian reference maps all 3,308 rendered API descriptions to the translation ledger.

| Local check | Result |
| --- | --- |
| Installed package and static site | Two reproducible builds, 213 HTML routes per locale. The four affected Russian pages changed only the identifiers for the six descriptions. Anchor, link and article text comparisons passed for all 426 pages. [Author receipt](author-verification.json) |
| Targeted tests | [247 author tests](author-junit.xml), [239 independent tests](reviewer-junit.xml), [239 tests on the develop squash](landed-junit.xml). Zero skips, failures or errors in each run. The selections overlap. |
| Release language coverage | 3,466 units, including 3,122 missing Russian translations and 344 awaiting editorial sign-off. No approved units. The release validation returned exit 1, as recorded on the integrated revision. [Landed results](landed.json) |

[Six pairs from this patch](review.html) · [All 288 EN/RU pairs from this and the three related PRs in a single offline archive](../russian-reference-review.zip).

To repeat the landed checks on Python 3.13, install the locked development and documentation dependencies, then run the following commands in the verified checkout.

```bash
python -m pytest -q --no-cov tests/unit/test_api_reference.py tests/unit/test_locale_documentation.py tests/unit/test_documentation_render.py
python tools/locale_documentation.py validate
python tools/locale_documentation.py validate-release
```
