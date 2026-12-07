# M4 verification on `develop` · 7 December 2026

[Русский](README-ru.md) · [M4 milestone](https://github.com/Fuzzy-Technologies/1337/milestone/5)

| Completed issues | Result | Evidence |
| --- | --- | --- |
| [#177](https://github.com/Fuzzy-Technologies/1337/issues/177) and [#174](https://github.com/Fuzzy-Technologies/1337/issues/174) | Separate ROS 2 Jazzy processes observed the virtual indicator before, during and after a control change. Four views used the same eleven steps and original records. | Six author cases and 29 checks each during independent review and after squash. [PR #712](https://github.com/Fuzzy-Technologies/1337/pull/712) · [Local receipts and JUnit](177/) |
| [#152](https://github.com/Fuzzy-Technologies/1337/issues/152) and [#148](https://github.com/Fuzzy-Technologies/1337/issues/148) | An isolated K3s VM retained the same workload identities across an authorization change. Ingress remained available. The same service account's selected ConfigMap read changed from 200 to 403 after RoleBinding removal. CNI enforcement for that ingress evidence is `UNKNOWN`. | 606 author checks and 209 documentation checks. 36 checks each during review and after squash. [PR #713](https://github.com/Fuzzy-Technologies/1337/pull/713) · [Original observations and JUnit](152/) |
| [#155](https://github.com/Fuzzy-Technologies/1337/issues/155) | A known ten-action flow in Playwright 1.65.2 and Chromium 159.0.8154.6 passed with six native cases. Eight browser rows matched the fixture's independent HTTP log. Session and cancellation boundaries were checked. | 287 author checks, 219 independent checks and 219 after squash. The landed wheel matched the native-test wheel byte for byte. [PR #714](https://github.com/Fuzzy-Technologies/1337/pull/714) · [Native retest](155/README-ipc.md) · [Landed JUnit](155/landed.xml) · [Wheel receipt](155/wheel-check.json) |

CodeQL initially found that #714 wrote a synthetic credential to the worker configuration. The final revision uses a one-use, owner-checked local socket. All required checks passed on the reviewed revision. [CodeQL](https://github.com/Fuzzy-Technologies/1337/actions/runs/47825224403)

The single assembled local regression passed **2,735 tests across 49 files in 28.8 seconds** on [`97585883c95844a624c1bf05fcef849d677ce032`](https://github.com/Fuzzy-Technologies/1337/commit/97585883c95844a624c1bf05fcef849d677ce032), with zero failures, errors or skips. [Run receipt](assembled/regression.json) · [JUnit](assembled/regression.xml) · [Reproduction script](assembled/regress.py)

| Task | Author work and local checks, min | Wait to first review, min | CodeQL, min | Final CodeQL to Reviewed, min |
| --- | ---: | ---: | ---: | ---: |
| #177 | ~19.0 | 0 | 2.6 | 0.5 |
| #152 | ~41.0 | 0 | 3.0 | 0.2 |
| #155 | ~66.2 | 0 | 4.7 | 4.0 |

Review started as material became available. The CI column covers observed CodeQL job spans and includes both runs for #155. [UTC measurements](timings.json)

## Remaining release criteria

- The canonical showcase needs an original endpoint, scope and run-bound Finding, complete before/after graph evidence and the full recording from target startup through validation and shutdown. [#118](https://github.com/Fuzzy-Technologies/1337/issues/118) · [#120](https://github.com/Fuzzy-Technologies/1337/issues/120) · [#124](https://github.com/Fuzzy-Technologies/1337/issues/124)
- Web Scanner NG, the API scanner and attack graph integration retain active assessment, authenticated execution and end-to-end sensor acceptance. The journey-to-scanner handoff remains open. [#52](https://github.com/Fuzzy-Technologies/1337/issues/52) · [#53](https://github.com/Fuzzy-Technologies/1337/issues/53) · [#143](https://github.com/Fuzzy-Technologies/1337/issues/143) · [#157](https://github.com/Fuzzy-Technologies/1337/issues/157)
- Documentation candidates cover 17 pages and 317 API descriptions. The exact branch inventory lists 791 entries under review and 2,675 missing. The release requires completed adaptation, recorded human editorial and technical review, and verification of the deployed current pages and archived versions. [Local documentation receipts](598/README-combined-ru.md) · [#598](https://github.com/Fuzzy-Technologies/1337/issues/598)
