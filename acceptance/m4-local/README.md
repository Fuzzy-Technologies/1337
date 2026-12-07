# M4 local verification

[Local synthetic evidence for showcase issues #118–125](waves/2026-12-07-showcase-evidence/README.md).

[ROS 2, Kubernetes and browser journeys: completed tasks, assembled regression and M4 blockers](waves/2026-12-07-full-tasks/README.md).

[Seven closed tasks, 2,407 local checks, timings and remaining M4 criteria](waves/2026-12-07-independent/README.md).

## Local verification on 7 December 2026

Six PRs landed in [develop](https://github.com/Fuzzy-Technologies/1337/commit/a71879966deb5c834caf239799fce465f0b7057b). Each integrated commit was tested locally. The Kubernetes report covers separate runs in local virtual machines.

| Task | Report and results |
| --- | --- |
| [#121](https://github.com/Fuzzy-Technologies/1337/issues/121) | [Group saved HTML explanations](121/grouped-explanations/README.md) |
| [#144](https://github.com/Fuzzy-Technologies/1337/issues/144) | [OpenAPI JSON input bounds](144/offline-json-limits/README.md) |
| [#146](https://github.com/Fuzzy-Technologies/1337/issues/146) | [Saved session diagnostic privacy](146/saved-session-privacy/README.md) |
| [#152](https://github.com/Fuzzy-Technologies/1337/issues/152) | [Pod network isolation and Kubernetes read authorization](152/workload-policy/README.md) |
| [#206](https://github.com/Fuzzy-Technologies/1337/issues/206) | [gRPC and WebSocket decoder privacy](206/decoder-diagnostics/REPRODUCE.md) |
| [#598](https://github.com/Fuzzy-Technologies/1337/issues/598) | [Report export and SARIF reference](598/report-export/README.md) |
| [#598](https://github.com/Fuzzy-Technologies/1337/issues/598) | [Retained gRPC and WebSocket reference](598/retained-protocols/README.md) |

## Russian reference review on develop

Three local acceptance reports include the reviewed texts, author checks and repeat runs on the merged commits. Project-wide release approval is tracked in #598.

- [Offline reporting (#686)](686/README.md)
- [SBOM and image evidence (#687)](687/README.md)
- [Saved-response posture (#688)](688/README.md)

## Verified on 6 December at develop 379b5b98

- [Offline URL diagnostic confidentiality](682/README.md) covers the affected SDK, installed-product exercise and squash verification.
- [Localized guide links and release validation](683/README.md) includes the browser controls, original archive checks, public route observations and remaining translation work for #598.
- [Named Pod authorization](152/README.md) reproduces a grant, a denial and a revocation for the same Kubernetes client.
- [Offline handoff acceptance comment](https://github.com/Fuzzy-Technologies/1337/issues/124#issuecomment-7459122944) records the transfer and integrity check. The canonical recording remains open in #124.

[Ведомость приёмки на русском](README-ru.md)

Use the per-task reports to reproduce a result on its recorded source revision. Test counts belong to each run. Some independent runs repeat the same cases. The issue threads track acceptance and integration.

| Task                                                          | Local verification                                                                                                                          | Results                                                                                               |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| [#97](https://github.com/Fuzzy-Technologies/1337/issues/97)   | HTTPS trust, proxy and server-side request logs from a disposable Apache/ModSecurity fixture                                                | [Commands and JUnit](97/README.md)                                                                    |
| [#417](https://github.com/Fuzzy-Technologies/1337/issues/417) | Assess saved session forms, verify evidence after moving the workspace and check for accidental disclosure                                  | [Receipt](417/receipt.json)                                                                           |
| [#121](https://github.com/Fuzzy-Technologies/1337/issues/121) | Open saved reports in Chromium, follow a grouped explanation and download its original data                                                 | [Browser and local checks](121/README.md)                                                             |
| [#124](https://github.com/Fuzzy-Technologies/1337/issues/124) | Rehearse a saved-form handoff across two workspaces and verify that the recipient rejects a damaged copy                                    | [English demo](124/en.md) · [Демо на русском](124/ru.md) · [Observed output](124/receipt.json)        |
| [#149](https://github.com/Fuzzy-Technologies/1337/issues/149) | Docker inventory, governed collection, configured posture and original evidence                                                             | [Unit and contract checks](149/receipt.json) · [Real Docker Engine run](149/docker-verification.json) |
| [#150](https://github.com/Fuzzy-Technologies/1337/issues/150) | Check declared runtime relationships against Docker, named Kubernetes API reads and the independent CRI identity                            | [Local results](150/)                                                                                 |
| [#151](https://github.com/Fuzzy-Technologies/1337/issues/151) | Installed CLI and independent Kubernetes API audit for named resources, namespace lists and Deployment scale                                | [Commands](151/commands.md) · [Published source verification](151/published-head.json)                |
| [#377](https://github.com/Fuzzy-Technologies/1337/issues/377) | Match saved SBOM and native image evidence to observed Docker and Kubernetes workloads                                                      | [Source matrix, receipts and provider limits](377/README.md)                                          |
| [#598](https://github.com/Fuzzy-Technologies/1337/issues/598) | Rebuild both API locales, verify the original release archives and compare the local site with its public routes                            | [Build, Chromium and route results](598/README.md)                                                    |
| [#672](https://github.com/Fuzzy-Technologies/1337/issues/672) | Development and release workflow routing, pre-merge evidence and Pages artifact verification                                                | [Commands and coverage](672/README.md) · [Published source verification](672/published-head.json)     |
| [#675](https://github.com/Fuzzy-Technologies/1337/issues/675) | Run the ten-step saved-form procedure in English and Russian from the installed wheel and again after squash                                | [Reports and commands](675/README.md) · [Landed replay](675/landed.json)                              |
| [#676](https://github.com/Fuzzy-Technologies/1337/issues/676) | Restore seven failure messages and check the repository style and release-delivery contracts                                                | [Local results](676/README.md) · [Landed JUnit](676/landed.xml)                                       |
| [#680](https://github.com/Fuzzy-Technologies/1337/issues/680) | Verify the two local UID renames with the standalone repository naming check and exercise cleanup after an interrupted certificate approval | [Results](680/README.md) · [Landed JUnit](680/landed.xml)                                             |
