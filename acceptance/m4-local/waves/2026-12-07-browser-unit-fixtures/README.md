# Browser unit fixtures for #717

[Pull request #718](https://github.com/Fuzzy-Technologies/1337/pull/718)

The reviewed tree is `fbfdf95581fe7d3f78e54bf12186809816e30fd9` and the published head is `1a7d95ed83f34c59363646a80d75b1db13f51ed7`.

The developer checks use canned responses, fixed scope and deadline clocks, and an in-process wait double. Each renderer mode injects one fault and asserts its own refusal, source evidence and the cleanup it needs. In the previous fixture, the manager raised on cleanup in every mode.

| Check | Result |
| --- | --- |
| [Base tests](baseline.xml) | 121 passed in 0.61 s. |
| [Reviewed published head](exact.xml) | 121 passed in 0.74 s, zero skips. |
| Ruff and git diff check | Passed on the reviewed tree. |
| Environment | CPython 3.13.5, pytest 9.2.0, installed 1337 wheel. The developer extra was synchronized offline from `uv.lock`. |
| Native-browser tests | Scheduled for a ready release PR into `master`. |

Playwright was absent in the reviewer environment. The audit guard recorded zero DNS, network, socket bind or connect, and child-process attempts in both runs. [Audit script](audit.py)

| Module | Baseline covered lines / branches | Reviewed covered lines / branches |
| --- | ---: | ---: |
| `browser_journey.py` | 241 / 48 | 241 / 48 |
| `browser_journey_worker.py` | 171 / 46 | 171 / 47 |
| `browser_page_worker.py` | 140 / 21 | 140 / 21 |

Combined coverage rose from 88.70% to 88.83%. Execution of all previously covered lines and branches was verified. The change removes 55 net lines. [Author audit](author-audit.json)

The squash `d952ae208715b574636da770e3404bf679487197` passed all 121 checks again in 0.78 s in the locked developer environment. Its tree matched the expected merge tree. [Landed JUnit](landed.xml) · [Timings and revision](landed.json)

In the locked environment the reviewer ran the following command at the repository root with the script from this evidence directory.

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/python -I audit.py /tmp/browser-unit-fixtures.xml
```
