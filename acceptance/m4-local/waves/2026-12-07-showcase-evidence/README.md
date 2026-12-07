# Local synthetic showcase evidence · 7 December 2026

[Русский](README-ru.md) · [Tested revision `9758588`](https://github.com/Fuzzy-Technologies/1337/commit/97585883c95844a624c1bf05fcef849d677ce032)

All tests ran locally. Native network observations were limited to fixed anonymous loopback health requests in private network namespaces. Graph and report checks ran offline without Chromium. Each ZIP contains SHA-256 checksums for its original records, receipts or JUnit.

| Issue | Local evidence | Open acceptance criterion |
| --- | --- | --- |
| [#118](https://github.com/Fuzzy-Technologies/1337/issues/118) | Four tests against the original Portal, Identity and Billing handlers produced six verified acquisitions, 10 objects and nine relations. A separate 34-test package verifies seeded Finding identity, exact source replay, tamper refusal and identical relocated CLI and SDK reports. [Health records](118-120-125-native-health-and-policy.zip) · [Finding replay](118-offline-finding-evidence.zip) | A native confirmed Finding from the canonical run, bound to its original evidence. |
| [#119](https://github.com/Fuzzy-Technologies/1337/issues/119) | The installed solver consumed original synthetic graph inputs. One selected transition changed from `CONFIRMED` to `BLOCKED`, two detours remained and three independent candidates stayed `UNKNOWN`. [Originals and solver output](showcase-graph-offline.zip) | Canonical evidence-backed graph from #118. |
| [#120](https://github.com/Fuzzy-Technologies/1337/issues/120) | The 93 offline policy and oracle cases cover denied targets, changed inputs and expired authorization. [JUnit and receipt](118-120-125-native-health-and-policy.zip) | Active validation in the canonical run. Status `NOT RUN`. |
| [#121](https://github.com/Fuzzy-Technologies/1337/issues/121) | Paired installed CLI JSON, HTML and SVG retain both source selections. Artifact bytes matched on offline replay. [Renderer evidence](showcase-graph-offline.zip) | Canonical #119 input and the release browser check. |
| [#122](https://github.com/Fuzzy-Technologies/1337/issues/122) | An installed Purple Team projection retains the same model with 10 objects, 10 relations and 32 observations. Its after state has a named control proof. [Projection](showcase-graph-offline.zip) | Canonical Red, Blue and Purple views and attributable MITRE and Business Event overlays. |
| [#123](https://github.com/Fuzzy-Technologies/1337/issues/123) | Three local launches started all five stock role processes and returned 15 health responses. All 15 listeners closed. [Lifecycle records](m4-canonical-readiness.zip) | One full product-runner invocation and evidence handoff. |
| [#124](https://github.com/Fuzzy-Technologies/1337/issues/124) | Original startup and teardown receipts, before/after graph exports and offline replay are available for rehearsal. [Lifecycle](m4-canonical-readiness.zip) · [Graph and report](showcase-graph-offline.zip) | A complete recording including the actual run results. Attach the final recording to an issue or PR comment. |
| [#125](https://github.com/Fuzzy-Technologies/1337/issues/125) | All five processes were ready in 0.153–0.202 seconds. Their complete passive lifecycle took 0.205–0.250 seconds. Four native health tests took 3.478 seconds. 37 graph tests took 12.66 seconds. [Lifecycle receipt](m4-canonical-readiness.zip) · [Graph JUnit](showcase-graph-offline.zip) · [Test receipt](health-policy-receipt.json) | End-to-end canonical timing and acceptance budget. |

The health-derived workspace and the seeded Finding workspace have distinct acquisition owners, scopes and runs. The graph archive provides a replay of its own original data, including its non-live before and after selections.

[Archive SHA-256 checksums](SHA256SUMS)
