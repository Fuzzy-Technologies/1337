# 1337 Security Workbench Changelog

1337 Security Workbench Changelog — a chronological record of product development, documenting key features, fixes, architectural changes, optimizations, limitations, security boundaries, and release-relevant results for each version.

# Major 0

Major 0 — the pre-stable 1337 Security Workbench line, establishing the Community foundation, development contracts, security boundaries, core workbench experience, and the path toward the first stable release.

## Minor 0.4

### Patch 168 — v0.4.168 — 2026-12-27

#### Digest

- Run 1337 Code Pulse v1.1.0 on Workbench pull requests.
  [#801](https://github.com/Fuzzy-Technologies/1337/issues/801)

#### Changed

- The read-only workflow keeps the original blocking checks and adds a separate
  HTML, JSON and SARIF report. Extended findings are advisory.

### Patch 167 — v0.4.167 — 2026-12-27

#### Digest

- Update the English and Russian 1337 Code Pulse setup guides.
  [#618](https://github.com/Fuzzy-Technologies/1337/issues/618)

#### Changed

- The example uses the released action defaults and links to the HTML report,
  opt-in gates and a tested workflow run.

### Patch 166 — v0.4.166 — 2026-12-27

#### Digest

- Add optional 1337 Code Pulse analysis to the local repository quality CLI.
  [#799](https://github.com/Fuzzy-Technologies/1337/issues/799)

#### Added

- The extended JSON report includes isolated Ruff checks, a configurable McCabe
  complexity limit and locations of identical Python function bodies.
  The original CLI keeps its original report shape.

#### Security

- Check tracked Python and supported configuration files for possible embedded
  secrets. Report the rule and location without recording the matched value.
  The tool never tries a credential or executes the checked project.

### Patch 165 — v0.4.165 — 2026-12-22

#### Digest

- Document the standalone repository quality action and its downloadable reports.

#### Added

- The English and Russian READMEs include a checked pull request workflow for
  Python syntax, Markdown tables and license metadata.
  [#618](https://github.com/Fuzzy-Technologies/1337/issues/618)

### Patch 164 — v0.4.164 — 2026-12-21

#### Digest

- Check repository quality on pull requests without running project code.

#### Added

- The reusable workflow checks tracked Python syntax, Markdown tables and the
  project license declaration. It retains a JSON report for completed checks,
  including mismatches. [#790](https://github.com/Fuzzy-Technologies/1337/issues/790)

### Patch 163 — v0.4.163 — 2026-12-21

#### Digest

- Identify unavailable features before interpreting coverage.

#### Added

- CLI and interactive help show which planned features have no result.
  `help availability` lists them separately from runnable commands.
  [#791](https://github.com/Fuzzy-Technologies/1337/issues/791)

### Patch 162 — v0.4.162 — 2026-12-08

#### Digest

- Reuse one saved response snapshot for identical comparison selections.

#### Fixed

- `response compare-posture` reads the same saved input once when both roles
  select the same absolute path. Both digests describe that original snapshot.
  [#779](https://github.com/Fuzzy-Technologies/1337/issues/779)

### Patch 161 — v0.4.161 — 2026-12-08

#### Digest

- Open original proof directly from saved comparison shortcuts.

#### Fixed

- The Before and After proof links reopen collapsed original proof panels
  and focus their scrollable content without JavaScript.
  [#778](https://github.com/Fuzzy-Technologies/1337/issues/778)

### Patch 160 — v0.4.160 — 2026-12-08

#### Digest

- Keep declared capture completeness visible in retained WebSocket comparisons.

#### Fixed

- The human comparison summary shows the independently declared capture state
  for each selection. Frame counts and original JSON results retain their
  existing contracts. [#777](https://github.com/Fuzzy-Technologies/1337/issues/777)

### Patch 159 — v0.4.159 — 2026-12-08

#### Digest

- Check declared top-level metadata types in retained OpenAPI reviews.

#### Fixed

- The saved OpenAPI and Swagger review rejects known metadata with an invalid
  JSON type before it can appear in a structural comparison.
  [#776](https://github.com/Fuzzy-Technologies/1337/issues/776)

### Patch 158 — v0.4.158 — 2026-12-08

#### Digest

- Verify showcase recording manifests across local renames.

#### Fixed

- The offline recording verifier accepts local manifest filenames containing
  spaces and Unicode. Artifacts keep portable names and must be distinct from
  the manifest. [#775](https://github.com/Fuzzy-Technologies/1337/issues/775)

### Patch 157 — v0.4.157 — 2026-12-08

#### Digest

- Require a single HTML destination for saved response comparisons.

#### Fixed

- `response compare-posture` rejects repeated `--output-html` options before
  reading the selected observations or writing a report.
  [#769](https://github.com/Fuzzy-Technologies/1337/issues/769)

### Patch 156 — v0.4.156 — 2026-12-08

#### Digest

- Keep keyboard-focused saved graph items visible.

#### Fixed

- When keyboard focus reaches a clipped node or transition label in the
  interactive saved graph, the view pans along the clipped axes and preserves
  the current zoom. [#768](https://github.com/Fuzzy-Technologies/1337/issues/768)

### Patch 155 — v0.4.155 — 2026-12-08

#### Digest

- Reject repeated recording reviewer controls.

#### Security

- The offline recording verifier requires one value for each independent pin
  and phase limit before reading handoff files. Duplicate options produce an
  argument error. [#767](https://github.com/Fuzzy-Technologies/1337/issues/767)

### Patch 154 — v0.4.154 — 2026-12-08

#### Digest

- Compare retained gRPC descriptors after the final file is removed.

#### Fixed

- The offline gRPC review accepts an acknowledged empty descriptor set in
  either supported ProtoJSON encoding. Comparisons preserve both originals
  and report additions or removals of every declaration on the populated side.
  [#766](https://github.com/Fuzzy-Technologies/1337/issues/766)

### Patch 153 — v0.4.153 — 2026-12-08

#### Digest

- Keep every selected original bound through an offline API review.

#### Fixed

- Retained OpenAPI, GraphQL SDL, gRPC and WebSocket reviews now refuse a result
  when a selected source changes or disappears during review.
  [#765](https://github.com/Fuzzy-Technologies/1337/issues/765)

### Patch 152 — v0.4.152 — 2026-12-08

#### Digest

- Check retained showcase recording custody from an operator's local directory.

#### Added

- The local verifier checks the independently pinned source, scenario, run and
  manifest against the selected recording assets. It reports recorded durations
  alongside reviewer thresholds and leaves canonical showcase acceptance
  `unassessed`. [#760](https://github.com/Fuzzy-Technologies/1337/issues/760)

### Patch 151 — v0.4.151 — 2026-12-08

#### Digest

- Collapse repeated layout groups in offline saved path graphs.

#### Added

- **Graph groups** controls hide or reveal repeated-kind nodes and their
  incident transitions. The original explanations remain available in the
  report alongside the expanded static SVG download.
  [#758](https://github.com/Fuzzy-Technologies/1337/issues/758)

### Patch 150 — v0.4.150 — 2026-12-08

#### Digest

- Reject unsupported cache observations in saved HTTP response reports.

#### Fixed

- A new cache review with unknown policy cannot produce findings. An explicit
  shared-cache observation requires the accompanying `no-store` omission.
  [#756](https://github.com/Fuzzy-Technologies/1337/issues/756)

### Patch 149 — v0.4.149 — 2026-12-08

#### Digest

- Preserve added and removed service declarations in retained gRPC comparisons.

#### Fixed

- `api review-grpc --compare-evidence` reports service identities and original
  source pointers in the JSON `service_changes` object, including services with
  no declared methods. [#755](https://github.com/Fuzzy-Technologies/1337/issues/755)

### Patch 148 — v0.4.148 — 2026-12-08

#### Digest

- Reject ambiguous retained API evidence selections.

#### Fixed

- The OpenAPI, GraphQL SDL, gRPC and WebSocket review commands reject repeated
  `--evidence` or `--compare-evidence` selections before opening the workspace.
  [#754](https://github.com/Fuzzy-Technologies/1337/issues/754)

### Patch 147 — v0.4.147 — 2026-12-08

#### Digest

- Pan saved path graphs with the arrow keys.

#### Added

- Press Tab from **Reset view** to focus the graph. Use the arrow keys to pan,
  then press Tab to reach its node and edge links.
  [#751](https://github.com/Fuzzy-Technologies/1337/issues/751)

### Patch 146 — v0.4.146 — 2026-12-08

#### Digest

- Compare two saved GraphQL SDL originals offline.

#### Added

- `api review-graphql-sdl --compare-evidence` reports added, removed and
  structurally changed root fields. Both original acquisitions remain
  attributable. [#750](https://github.com/Fuzzy-Technologies/1337/issues/750)

### Patch 145 — v0.4.145 — 2026-12-07

#### Digest

- Review and compare saved OpenAPI JSON structure offline.

#### Added

- `api review-openapi` verifies each selected original acquisition and reports
  its specification family, declared sections and collection counts. An explicit
  second original adds a structural comparison with both sources attributed.
  [#739](https://github.com/Fuzzy-Technologies/1337/issues/739)

### Patch 144 — v0.4.144 — 2026-12-07

#### Digest

- Compare two saved captures of the same WebSocket session.

#### Added

- `api review-websocket --compare-evidence` reports differing frame metadata
  at shared sequence positions and observations retained by one capture. It
  preserves each original's verified provenance, gaps and declared capture state.
  [#738](https://github.com/Fuzzy-Technologies/1337/issues/738)

### Patch 143 — v0.4.143 — 2026-12-07

#### Digest

- Compare two saved browser QA runs offline.

#### Added

- `report browser-journey-compare` verifies two pinned receipts and their
  original evidence, then reports outcome and observation changes between
  independent runs of the same original plan and request limit.
  [#737](https://github.com/Fuzzy-Technologies/1337/issues/737)

### Patch 142 — v0.4.142 — 2026-12-07

#### Digest

- Show the saved basis and assessment selections in path comparisons.

#### Added

- Comparison HTML exposes the shared workspace, model pin, context, scope and
  clock. Each side lists its selected assessment manifest IDs and identifies an
  explicit empty selection. [#736](https://github.com/Fuzzy-Technologies/1337/issues/736)

### Patch 141 — v0.4.141 — 2026-12-07

#### Digest

- Review saved browser QA receipts offline.

#### Added

- `report browser-journey-review` verifies a pinned receipt and the matching
  saved evidence. It prints the recorded QA outcome, termination, HTTP statuses
  and verified original count. [#725](https://github.com/Fuzzy-Technologies/1337/issues/725)

### Patch 140 — v0.4.140 — 2026-12-07

#### Digest

- Review the saved Portal descriptor offline.

#### Added

- The SDK reads the exact retained Portal descriptor and ties the advertised
  role and route to the original receipt, job, and body evidence.
  [#724](https://github.com/Fuzzy-Technologies/1337/issues/724)

### Patch 139 — v0.4.139 — 2026-12-07

#### Digest

- Show retained focus-control proof in saved path comparisons.

#### Added

- Before and After show the selected transition's retained blocking controls
  with claim, observation and support manifest references and a link to the
  original proof. Each side reports when no such evidence was retained.
  [#723](https://github.com/Fuzzy-Technologies/1337/issues/723)

### Patch 138 — v0.4.138 — 2026-12-07

#### Digest

- Separate disconnected components in retained topology reports.

#### Added

- Saved path reports and their SVG downloads place each disconnected component
  in its own labelled panel. Every original transition and explanation remains
  individually selectable. [#726](https://github.com/Fuzzy-Technologies/1337/issues/726)

### Patch 137 — v0.4.137 — 2026-12-07

#### Digest

- Keep current release navigation aligned across the English and Russian entry pages.

#### Changed

- Link the product landings and repository navigation to the latest release
  while retaining localized versions, archived documentation and the pinned
  first-report recipe. [#721](https://github.com/Fuzzy-Technologies/1337/issues/721)

### Patch 136 — v0.4.136 — 2026-12-07

#### Digest

- Group repeated object kinds visually in retained topology reports.

#### Added

- Offline path reports and their SVG downloads show a labelled frame around
  repeated objects of one kind in the same layout column. Each object and edge
  keeps its original evidence and explanation link.
  [#719](https://github.com/Fuzzy-Technologies/1337/issues/719)

### Patch 135 — v0.4.135 — 2026-12-07

#### Digest

- Reserve native Chromium acceptance for ready release pull requests.

#### Changed

- Share one pinned browser installation between the offline DOM, renderer and
  owned journey checks. The release gate retains JUnit for the installed-wheel
  journey and requires every existing case to execute.
  [#715](https://github.com/Fuzzy-Technologies/1337/issues/715)

### Patch 134 — v0.4.134 — 2026-12-07

#### Digest

- Replay a selected browser QA journey and retain its observed session boundaries.

#### Added

- Run an explicit Chromium scenario against the owned loopback fixture, from
  form sign-in and same-origin application actions through logout. The receipt
  preserves independently checked browser and fixture metadata and the
  terminal process outcome. [#155](https://github.com/Fuzzy-Technologies/1337/issues/155)

### Patch 133 — v0.4.133 — 2026-12-07

#### Digest

- Record real outcomes of two controlled local acceptance workflows.

#### Added

- Retain the ROS 2 virtual indicator's allowed, blocked and restored cases in
  the shared security model using original DDS observations.
  [#177](https://github.com/Fuzzy-Technologies/1337/issues/177)
- Review retained Kubernetes ingress delivery and the named workload's
  audited resource read with exact configured relationships, original
  proof references and verified container image attribution.
  [#152](https://github.com/Fuzzy-Technologies/1337/issues/152)

### Patch 132 — v0.4.132 — 2026-12-07

#### Digest

- Improve error privacy in offline imports and keyboard navigation in saved path reports.

#### Fixed

- Following an object or relation link in a saved HTML path report reveals and
  focuses its explanation, even after the reader collapsed the card and its
  group. The links work with JavaScript disabled. [#702](https://github.com/Fuzzy-Technologies/1337/issues/702)

#### Security

- Rejected OpenAPI JSON and YAML documents now produce SDK errors whose
  exception chains omit the parser's source text and field names. [#698](https://github.com/Fuzzy-Technologies/1337/issues/698)
- GraphQL introspection import and retained SDL review now discard parser
  exceptions that can hold the original bytes, document text or rejected
  names. [#699](https://github.com/Fuzzy-Technologies/1337/issues/699)
- Docker inspect and Kubernetes List imports keep rejected source bytes and
  address values out of the SDK exception chain. [#700](https://github.com/Fuzzy-Technologies/1337/issues/700)

### Patch 131 — v0.4.131 — 2026-12-07

#### Digest

- Reject oversized OpenAPI JSON structures before building their decoded tree.

#### Security

- Apply the existing node and nesting limits to JSON input before the standard
  decoder runs, including structures inside ignored fields. Exactly bounded
  OpenAPI and Swagger documents keep their original interpretation and digest.

### Patch 130 — v0.4.130 — 2026-12-07

#### Digest

- Keep private input out of diagnostics when a saved session observation cannot be decoded.

#### Security

- Saved response review now rejects malformed JSON, duplicate fields and
  invalid UTF-8 with a fixed message. Python callers receive no chained
  decoder exception holding the original observation.

### Patch 129 — v0.4.129 — 2026-12-07

#### Digest

- Protect retained WebSocket and gRPC source data when Python callers log a review failure.

#### Security

- A malformed UTF-8 or JSON record now raises a fixed profile error without
  attaching a decoder exception that holds the original source. The same
  protection covers both selections in a gRPC descriptor comparison.

### Patch 128 — v0.4.128 — 2026-12-07

#### Digest

- Make repeated object explanations easier to browse in saved path reports.

#### Added

- Group repeated explanations by object kind in expandable sections, with
  separate source, target and verified structural-cut cards and direct links to
  each original explanation.

### Patch 127 — v0.4.127 — 2026-12-06

#### Digest

- Keep readers in their selected guide language and check mixed-language API pages before release.

#### Fixed

- The Russian API overview now opens the Russian guided assessment when the
  overview uses the development fallback.
- The release documentation check now detects a canonical English sentence
  left inside a translated paragraph. Quoted examples, code and API names
  remain available in their original form.

### Patch 126 — v0.4.126 — 2026-12-06

#### Digest

- Keep credentials in malformed endpoint URLs out of SDK exception logs.

#### Security

- Discard the URL parser exception when rejecting a malformed authority.
  The GraphQL importer and other callers of URL target normalization report a
  fixed error even when the parser diagnostic contains the original userinfo.

### Patch 125 — v0.4.125 — 2026-12-06

#### Digest

- Verify saved image-use evidence and document the supported original SBOM profiles.

#### Added

- Correlate a named running Pod container with a native scan through an
  original OCI manifest retained under the same artifact scope. Preserve
  unknown runtime use for waiting containers and workload templates.

#### Fixed

- Recheck original runtime and scan manifests before returning saved
  Docker and Kubernetes image-use associations. Recheck source acquisitions
  for package and layer attribution.

### Patch 124 — v0.4.124 — 2026-12-06

#### Added

- Add local acceptance for configured runtime relationships using a disposable
  K3s node, separate API and CRI observations, and a relocated workspace report.

### Patch 123 — v0.4.123 — 2026-12-06

#### Added

- Import native Kubernetes collections and observe one named resource or one bounded namespace page using an explicit local mTLS context. An optional scale read binds current replica counts to an acknowledged Deployment.
- Add a reproducible local installed-wheel check with a scoped reader, original resource versions, independent Kubernetes API audit and redacted receipt.

### Patch 122 — v0.4.122 — 2026-12-05

#### Added

- Collect an explicitly registered local Docker container into the runtime
  inventory. Retain the selected configuration, image digest and execution
  receipt for offline review and replay.

### Patch 121 — v0.4.121 — 2026-12-05

#### Digest

- Verify an explicitly selected local HTTPS service and distinguish a proxy's
  observed response from its backend traffic.

#### Added

- Exercise two ordinary GETs through an optional version-pinned
  Apache/ModSecurity/OWASP CRS profile with independent backend evidence.

#### Security

- Bind private TLS trust to one approved loopback HTTPS URL and verify
  certificate identity, validity and bounded fixed-length response framing.

### Patch 120 — v0.4.120 — 2026-12-05

#### Added

- Review recognized hidden token fields in saved HTTPS forms and retain
  redacted form and session URL observations in portable reports.
- Link a static session document to its recorded GET request template and
  workspace-scoped session declaration during individual offline review.
- Show a separate “Not applicable” outcome for expired and unrelated session
  inputs alongside assessed and unknown results.

### Patch 119 — v0.4.119 — 2026-12-05

#### Digest

- Validate saved coverage case records before generating the inventory.

#### Fixed

- Return exit code 2 and a fixed diagnostic from
  `python -m tools.functional_coverage --inventory` for malformed case groups,
  scalar case rows and invalid error identifiers.

### Patch 118 — v0.4.118 — 2026-12-05

#### Fixed

- Recheck original manifests at publication for retained Docker isolation
  and lifecycle, Kubernetes rollout and image license policy reviews.

### Patch 117 — v0.4.117 — 2026-12-05

#### Digest

- Validate response framing and retained evidence through publication.

#### Added

- Add keyboard navigation to saved single-state reports and their original
  evidence panels.

#### Fixed

- Refuse malformed HTTP header fields before emitting a status observation.
- Recheck selected WebSocket and gRPC manifests before publishing a review.
- Reject coverage inventory cases that mark a recorded error as assessed.
- Preserve newer Docker and Kubernetes facts when replaying an older
  acknowledged acquisition.

### Patch 116 — v0.4.116 — 2026-12-04

#### Digest

- Review additional original container, API and test evidence offline.

#### Added

- Review saved Docker lifecycle fields and Kubernetes workload rollout fields
  with their original evidence coordinates.
- Compare two retained gRPC descriptors by stable method identity, declared
  types and streaming mode.
- Import an explicitly selected owned CycloneDX 1.5 container inventory.
- Compare two saved coverage reports for the same declared track and scanner.

#### Fixed

- Align active site build and release documentation with English and Russian
  support.

### Patch 115 — v0.4.115 — 2026-12-04

#### Digest

- Extend saved evidence review and improve offline acceptance reporting.

#### Added

- Show original CycloneDX 1.6 and 1.7 license occurrences in the opted-in
  image view, with exact source and image digest attribution.
- Retain declared and reported Kubernetes autoscaler replica counts and
  associate each exact scale target in the same original export.
- Report gaps between observed saved WebSocket frames with their bounding
  source coordinates.
- Provide keyboard navigation and readable narrow layouts for saved path
  comparison proof panels.

#### Fixed

- Refuse a coverage inventory when a declared oracle selector matches no cases.

### Patch 114 — v0.4.114 — 2026-12-04

#### Digest

- Make English canonical and default, with Russian as the supported adaptation.

#### Changed

- Limit current site and API language navigation, translation inventories, and
  new release documentation checks to English and Russian.
- Redirect retired current Chinese pages to English and retain the original
  locales and bytes of previously published API archives.

### Patch 113 — v0.4.113 — 2026-12-03

#### Digest

- Run a pinned JMeter plan against an owned local QA fixture.

#### Added

- Execute the bounded saved-plan profile using Apache JMeter 5.6.3, retaining
  exact launch and scope evidence, native JTL and honest terminal outcomes.
- Verify ten independent fixture sessions and preserve partial samples after
  operator cancellation.

### Patch 112 — v0.4.112 — 2026-12-03

#### Digest

- Extend retained container, Kubernetes and SBOM evidence reviews.

#### Added

- Review Docker isolation declarations against their exact acknowledged
  originals and report the original option positions.
- Import configured `policy/v1` PodDisruptionBudget records and associate them
  with selected Pods from the same namespace and export.
- Add a separately selected CycloneDX 1.7 profile with exact original image
  attribution and per-declaration license policy results.

### Patch 111 — v0.4.111 — 2026-12-03

#### Digest

- Make saved showcase evidence easier to inspect and reproduce.

#### Added

- Show original typed relation endpoints, claims and evidence in path HTML.
  Group selected nodes by their saved object kinds.
- Record virtual maintenance approval outcomes with a verified scenario,
  declared firmware inventory and trace in the shared robotics model.

### Patch 110 — v0.4.110 — 2026-12-03

#### Digest

- Review the configuration and sample budget of a saved JMeter plan.

#### Added

- Publish a digest-pinned JSON review of one bounded JMeter JMX plan. Report
  declared pacing and sample counts separately from observed run results.

### Patch 109 — v0.4.109 — 2026-12-03

#### Digest

- Review retained GraphQL schema declarations offline.

#### Added

- Add typed root operation and argument metadata from one registered SDL original.
  Preserve exact acquisition and source coordinates while omitting literal defaults.

### Patch 108 — v0.4.108 — 2026-12-03

#### Digest

- Link saved relationship provenance to its original evidence.

#### Added

- Add precise links from relationship provenance to numbered retained evidence rows in offline HTML reports. Preserve distinct roles and show when a relationship has no retained evidence.

### Patch 107 — v0.4.107 — 2026-12-03

#### Digest

- Inspect retained gRPC and WebSocket declarations offline.

#### Added

- Review a bounded saved gRPC descriptor with exact original attribution, stable service and method identities and four declared streaming modes.
- Review retained WebSocket metadata with stable session identity, declared completeness and original frame coordinates.

### Patch 106 — v0.4.106 — 2026-12-03

#### Digest

- Summarize pinned saved JMeter sample metadata offline.

#### Added

- Add deterministic no-clobber JSON reporting for bounded three-column saved JMeter CSV inputs. Keep observed samples separate from operator declarations and leave run completeness unassessed.

### Patch 105 — v0.4.105 — 2026-12-03

#### Digest

- Extend the saved Kubernetes inventory with EndpointSlices and image evidence.

#### Added

- Record declared EndpointSlice address families and readiness under an explicit per-slice budget, with links to Services in the same namespace and export.
- Correlate retained workload declarations with literal repository digest aliases from verified image scan evidence, preserving unknown actual runtime identity.

### Patch 104 — v0.4.104 — 2026-12-03

#### Digest

- Validate and review redacted saved session observations.

#### Security

- Refuse contradictory saved cookie and form source facts before reduction.
- Review bounded pre-redacted session parameter names while preserving unknown states and the original source digest.

### Patch 103 — v0.4.103 — 2026-12-03

#### Digest

- Verify retained OpenAPI and GraphQL declaration provenance before import.

#### Security

- Refuse duplicate operation records before reopening a saved OpenAPI source.
- Require consistent original array coordinates for saved GraphQL operations and input fields.

### Patch 102 — v0.4.102 — 2026-12-02

#### Digest

- Preserve valid source facts in saved Docker and Kubernetes inventory.

#### Fixed

- Retain bounded multiline Docker healthcheck output in the original evidence. Inventory and reports expose the selected health status.
- Accept hyphenated Kubernetes custom resource names and their subresources in saved Role and ClusterRole rules. Preserve original bytes and nominal attribution.

### Patch 101 — v0.4.101 — 2026-12-02

#### Digest

- Correct per-check applicability in offline 1337Scope coverage reports.

#### Fixed

- Keep observations on non-applicable checks in the saved observation and anomaly lists.
  Their per-check detection field stays `null`.

### Patch 100 — v0.4.100 — 2026-12-02

#### Digest

- Verify reduced saved-response records before retaining or rendering them.

#### Security

- Reject undeclared fields and inconsistent saved-posture results at the SDK
  boundary. Model and retained evidence use the same validated snapshot.

### Patch 99 — v0.4.99 — 2026-12-02

#### Digest

- Render reviewed API descriptions in Russian and Simplified Chinese and verify locale
  coverage before publishing documentation for version 0.5.0 or later.

#### Changed

- Localize API navigation and theme controls. Keep source-bound authored and generated
  translation candidates in review until their editorial and technical reviews are recorded.
- Check current and versioned documentation for missing routes and visible English fallbacks.
- Build the current operator guide from reviewed source paths in all three languages.
  Keep each chapter’s language switch on the same topic and retain the original 0.4.0 guide bytes.

### Patch 98 — v0.4.98 — 2026-12-02

#### Digest

- Review 1337Scope functional coverage offline from selected saved reports and versioned oracles.

#### Added

- The checkout coverage tool lists native and provider profiles, independent cases,
  historical evidence references and planned packs. Its saved-report view separates
  execution state, oracle compatibility and retained evidence roles.

### Patch 97 — v0.4.97 — 2026-12-02

#### Digest

- Inspect source-supplied CycloneDX license roles in an owned offline inventory.

#### Added

- An opt-in Internal CycloneDX 1.6 policy profile returns declared and concluded
  acknowledgement roles and independent expression-policy decisions from exact
  retained product acquisitions.

### Patch 96 — v0.4.96 — 2026-12-02

#### Digest

- Extend offline Robotics/CPS inventory and connect firmware deployments to software builds.

#### Added

- Define additional robotics roles and directed, evidence-attributed inventory relationships
  in the shared model and all four workflow lenses.
- Import a bounded software build, firmware and compute-unit deployment record through the
  Experimental Python SDK and verify the retained original JSON on replay.

### Patch 95 — v0.4.95 — 2026-12-02

#### Digest

- Record passive robotics inventory in the shared workspace model.

#### Added

- Experimental constructors record evidence-backed robot, compute unit and
  firmware assets and their declared containment and deployment relationships.

### Patch 94 — v0.4.94 — 2026-12-02

#### Digest

- Show evidence byte-verification totals in offline HTML reports.

#### Added

- The Evidence section counts unique, byte-verified and unchecked model
  references. Each row states whether its bytes were checked. Verified status
  describes the bytes read at verification time.

### Patch 93 — v0.4.93 — 2026-12-01

#### Digest

- Support keyboard navigation between saved findings and their evidence.

#### Added

- The offline Evidence table links to every finding that cites an exact saved
  reference. Finding links focus the corresponding evidence row. The section
  states when the snapshot has no retained evidence references.

### Patch 92 — v0.4.92 — 2026-11-29

#### Digest

- Compare cache policy observations from two saved sensitive responses.

#### Added

- `response compare-posture` includes the caller's sensitivity designations,
  assessment coverage and both original input hashes in cache comparisons.
  Its HTML view shows missing no-store and explicit shared-cache observations.

### Patch 91 — v0.4.91 — 2026-11-29

#### Digest

- Distinguish unrelated cookies and incompatible SameSite settings in saved session reviews.

#### Added

- Report an applicable cookie's explicit SameSite=None and missing Secure combination.
- Keep known non-session cookies distinct from expired or unresolved cookies in reviews
  and comparison counts.

### Patch 90 — v0.4.90 — 2026-11-29

#### Digest

- Import saved octet-counted RFC 5424 logs containing multiline and binary messages.

#### Added

- Select `--framing octet-counted` during offline syslog import. Verified replay
  reports the original length prefix, message byte ranges and physical header
  line. A truncated frame retains the original and its refusal receipt.

### Patch 89 — v0.4.89 — 2026-11-29

#### Digest

- Compare finding dispositions and saved severities in the offline HTML report.

#### Added

- Show counts for each populated disposition and severity in a summary table.
  Select a nonzero count to read the matching finding cards and follow their
  saved subject and evidence links.

### Patch 88 — v0.4.88 — 2026-11-29

#### Digest

- Make the saved-response comparison readable as a standalone HTML report.

#### Added

- Export the baseline, candidate, section outcomes and evidence digests from
  `1337 response compare-posture --output-html`.

#### Changed

- Link the Fuzzy Technologies brand in HTML reports and on product pages.

### Patch 87 — v0.4.87 — 2026-11-29

#### Digest

- Add an offline light and dark appearance control to HTML reports.

#### Changed

- Share the Fuzzy Technologies dark palette and a light theme across HTML reports.
- Use the FuzzyRoutines scale colors for five-level memberships and finding severity.

### Patch 86 — v0.4.86 — 2026-11-29

#### Digest

- Show the tested scope and findings in the saved-web demo overview.

#### Added

- Publish a standalone human overview with the verified pipeline, outcome chart,
  scenario table and evidence references.
- Show demo target roles and scenario labels when the bundled input digests match.

### Patch 85 — v0.4.85 — 2026-11-29

#### Digest

- Run the saved-response Web Scanner NG demo from inputs to model and reports.

#### Added

- Assess selected saved redirect, session and cache observations in one run.
- Retain redacted evidence, source observations and informational posture
  findings in the shared model. Reopen the saved model for JSON and HTML reports.
- Demonstrate the same checks and custody with seven synthetic response inputs.

### Patch 84 — v0.4.84 — 2026-11-29

#### Digest

- Compare two saved response posture observations.

#### Added

- Detect declared cross-origin submission in supported static credential forms.
- Compare saved redirect, cookie, and credential-form posture. Preserve unknown
  sections and attribute the result to the exact two observation files.

### Patch 83 — v0.4.83 — 2026-11-29

#### Digest

- Review saved web responses for fallback behavior and passive security posture.

#### Added

- Compare an acknowledged original response against two retained missing-page
  observations using independently verified body identity.
- Review redacted redirect, session-cookie, and credential-form facts from an
  explicitly selected saved observation.

### Patch 82 — v0.4.82 — 2026-11-29

#### Digest

- Correlate a retained Docker inspect original with a native image scan result.

#### Added

- Verify the explicitly selected config image in both retained sources and
  show original inspect positions and attributed container relationships.

### Patch 81 — v0.4.81 — 2026-11-29

#### Digest

- Order source timestamps across explicitly selected saved syslog files.

#### Added

- Read two to four original RFC 5424 selections with receipt and digest pins.
  Show known UTC in order and preserve other records with their source positions.

### Patch 80 — v0.4.80 — 2026-11-29

#### Digest

- Compare retained CVE source scores with calculated CVSS 3.1 Base scores.

#### Added

- Read an explicitly selected verified CVE snapshot offline and show each
  assessor's original vector and score beside the derived Base result.

### Patch 79 — v0.4.79 — 2026-11-29

#### Digest

- Review retained native image findings in CI against the original saved model.

#### Added

- Select the original native completion receipt and model revision/SHA-256 to
  evaluate a finding criterion offline and export JSON, SARIF and JUnit.
- Preserve the individual results of report publication on partial failure or
  interruption.

### Patch 78 — v0.4.78 — 2026-11-29

#### Digest

- Attribute original image package occurrences to verified layers.

#### Added

- Join two explicitly selected completion receipts by the exact archive and
  config and report separate file suppliers and package layer decisions.
- Preserve original occurrence coordinates and return fixed reasons for
  unknown attribution.

### Patch 77 — v0.4.77 — 2026-11-29

#### Digest

- Calculate CVSS 3.1 Base scores from explicitly supplied vectors.

#### Added

- Validate the eight Base metrics, return a canonical vector and report the
  calculated score as exact integer tenths.

### Patch 76 — v0.4.76 — 2026-11-29

#### Digest

- Retain selected native image completion evidence for offline replay.

#### Added

- Bind a completed SDK scan and its acknowledged saved state to the original
  VERSION and SCAN acquisitions, exact archive input and admitted config image.
- Verify the selected completion receipt after relocating the workspace.

### Patch 75 — v0.4.75 — 2026-11-29

#### Digest

- Verify ordered image layers and inspect file suppliers from retained exports.

#### Added

- Resolve selected paths against the complete layer stack of an acknowledged
  Docker-save export, including after workspace relocation.
- Retain original layer and member positions for visible files and report
  explicit unknowns for unsupported or absent paths.

### Patch 74 — v0.4.74 — 2026-11-27

#### Digest

- Retain verifiable evidence that a selected image export completed.

#### Added

- Let SDK callers request a completion receipt for the acknowledged export.
  Reopen its original inspect, save, and recheck records after relocating
  the workspace.

### Patch 73 — v0.4.73 — 2026-11-27

#### Digest

- Apply focused macOS compatibility checks to ready development pull requests.

#### Changed

- Exercise runner portability, persisted workspace relocation, and package
  building in the macOS job.

### Patch 72 — v0.4.72 — 2026-11-27

#### Digest

- Synchronize the locked developer and documentation tooling updates.

#### Changed

- Update Coverage to 7.17.5, Ruff to 0.17.6, and MkDocs Material to 9.8.2
  with verified distribution hashes.

### Patch 71 — v0.4.71 — 2026-11-27

#### Digest

- Collect declarations from one approved MCP server and retain the result in
  the shared Workbench model.

#### Added

- Negotiate MCP Streamable HTTP and enumerate tool, resource, template and prompt
  metadata within explicit time, byte and page limits.
- Record the approved source, scope revision, protocol and collection completeness
  alongside the redacted evidence. Compare live acquisitions with saved baselines.

#### Security

- Bind requests to an explicitly allowed literal endpoint and SAFE capability.
  Verify TLS and keep bearer values, session identifiers and pagination cursors
  transient.

### Patch 70 — v0.4.70 — 2026-11-27

#### Digest

- Review saved MCP declarations from the bridge CLI.

#### Added

- Import an offline inventory, record an explicit baseline approval, and review
  an immutable snapshot from the shell or CI.
- Return distinct statuses for confirmed changes, incomplete reviews, and
  operational failures. Export retained findings through the existing reports.

### Patch 69 — v0.4.69 — 2026-11-27

#### Digest

- Update the optional offline page renderer to Playwright 1.65.2 and Chromium 159.0.8154.6.

#### Changed

- Require the new exact engine pair for acquisition and keep released version-one
  browser evidence readable with its original pair.

### Patch 68 — v0.4.68 — 2026-11-26

#### Digest

- Review saved MCP declarations against a human-approved inventory.

#### Added

- Record explicit approvals and review declared changes to tools, schemas,
  side-effect hints, resources, and server instructions in the shared model.
- Publish attributable findings and evidence for confirmed changes.
  Incomplete sections preserve unknown membership.

#### Security

- Verify scoped snapshots and historical review evidence before approval replay.
  Apply evidence size and digest checks before loading acquisition bytes.

### Patch 67 — v0.4.67 — 2026-11-26

#### Digest

- Import owned offline MCP metadata into the shared Workbench model.

#### Added

- Define a version-one inventory for servers, capabilities, tool schemas and
  annotations, resource and prompt descriptors, and optional instructions.
- Preserve explicit section completeness, canonical identities, attributable
  snapshots, and idempotent exact replay through the local import API.

#### Security

- Bound local input and retain verified redacted evidence for each acquisition.
  Keep declaration text, schemas and resource locators inert.

### Patch 66 — v0.4.66 — 2026-11-25

#### Digest

- Read existing external SARIF reports with exact original custody and portable source facts.

#### Added

- Add explicit `bridge sarif import|inspect` over caller-owned SARIF 2.1.0 files,
  the existing bounded physical-file reader and immutable evidence owner.
- Preserve source rule/tool/severity/position declarations, order, duplicates and
  unknown fields without canonical Finding, target, execution or risk inference.
- Reopen exact original/receipt/SHA pins after source deletion and workspace copy;
  keep source URI/path/schema/help strings inert and owning state unchanged.

#### Security

- Bound complete source/projection/receipt/output, preflight original context
  before body reads, retain independent publication acknowledgements and refuse
  unsupported external properties or failed verification without partial facts.

### Patch 65 — v0.4.65 — 2026-11-25

#### Digest

- Avoid repeating every unit for independently admitted changes to existing passive leaf tests.

#### Changed

- Select complete affected unit files and fixed ownership/profile regressions
  only after exact event, ancestor, complete raw diff and tracked consumer checks.
  Permit naming-baseline changes only for exact removed local findings.
- Keep every product, shared-helper, configuration, tooling and unverified change
  on the existing complete passive unit/boundary gate. Preserve master/full jobs,
  parallel/serial execution and strict changed-production coverage.
- Record actual selected files, measured case counts, source identities and the
  limited coverage claim without accepting PR-supplied selectors.

### Patch 64 — v0.4.64 — 2026-11-25

#### Digest

- Reopen an explicitly owned saved RFC 5424 log from exact retained bytes after
  source removal or workspace relocation.

#### Added

- Add bounded source-only RFC 5424 v1 parsing and `trace syslog import|inspect`,
  reusing the existing artifact/evidence owners. Preserve original header fields,
  source timestamps/offset knowledge, NILs, ordered structured data, provenance
  and byte coordinates behind independent original receipt and SHA-256 pins.
- Keep raw and receipt acknowledgements independent; reproduce parser refusals
  without partial records. Default output withholds SD values; explicit JSON
  record export includes them. MSG content stays only in the retained original.
  No live input, Core Event/Identity, incident, authentication or scoring follows.


### Patch 63 — v0.4.63 — 2026-11-25

#### Digest

- Refuse model snapshots that the same saved-state reader cannot reopen.

#### Fixed

- Validate the complete final serialized model bytes before writer-path preparation
  or locking, and publish exactly those bytes without a second serialization.
  Return the snapshot decoded by the same strict reader used for saved state.
- Preserve correct inherited record/scalar wire representations and previous
  canonical model files; refuse unsupported fields and scalar JSON shapes without
  replacing durable data. Keep the existing size limit before deep decoding.
  This adds one proposed-document decode; read-only SDK contracts remain unchanged.

### Patch 62 — v0.4.62 — 2026-11-25

#### Digest

- Preserve valid IPv6 registry image declarations in owned offline Kubernetes inventory.

#### Fixed

- Admit bracketed IPv6 registry literals with or without numeric ports in the
  existing Kubernetes List profile, retaining exact configured image strings and
  their original workload/evidence attribution without registry access or an
  inferred runtime image digest domain.
- Refuse malformed registry literals before applying any candidate inventory;
  preserve ordinary image declarations, original custody and portable replay.

### Patch 61 — v0.4.61 — 2026-11-25

#### Digest

- Look up new CWE IDs in an already retained full catalog without reacquiring its ZIP.

#### Added

- Add read-only `intel cwe lookup` over exact original selection/receipt verification
  and the existing bounded decoder. Keep the original saved selection distinct from
  the on-demand source assertions, with unsupported kinds and absent IDs separate.
  Preserve original version, source hash, notices and acquisition facts after input
  deletion or workspace relocation, without new storage, provider, model or score.


### Patch 60 — v0.4.60 — 2026-11-25

#### Digest

- Check an extension's declared version against an explicitly selected offline SemVer profile.

#### Added

- Add `extension validate --version-profile semver-2.0.0` after canonical manifest
  validation, with fixed diagnostics at `/extension/version`, explicit profile
  reporting and unchanged default Stable v1 schema acceptance.
- Distinguish numeric prerelease leading zeros from permitted build metadata;
  reject empty identifiers, non-ASCII characters and trailing whitespace without
  integer conversion, extension activation or Core range interpretation.

### Patch 59 — v0.4.59 — 2026-11-25

#### Digest

- Inspect a retained owner-declared business outcome and its saved critical Assets offline.

#### Added

- Add explicit console/shell inspection bound to the original declaration manifest,
  scope attribution and complete current model pin. Reuse the accepted declaration
  owner and exact persisted memberships, verify selected provenance evidence, and
  return unchanged canonical records only after complete verification. Preserve
  owner-declared scenario semantics without scoring, paths, incident inference or
  model/workspace writes; failures emit no partial inspection.


### Patch 58 — v0.4.58 — 2026-11-25

#### Digest

- Read verified normalized IOC candidates from a transferred bundle without its workspace.

#### Added

- Accept explicit machine candidate export during detached bundle verification
  using the existing snapshot DTO and independent original receipt/transfer pins.
- Preserve default summaries, source order, duplicates, timestamps and original
  provenance; refuse invalid disclosure combinations or damaged originals before
  returning candidate data.

#### Fixed

- List the SPDX and CycloneDX import formats in interactive shell help, including
  the source hash required for an original CycloneDX file.

### Patch 57 — v0.4.57 — 2026-11-25

#### Digest

- Import owned CycloneDX inventory through the offline operator CLI.

#### Added

- Add `sbom import cyclonedx` over the existing verified CycloneDX 1.6 SDK and
  explicitly selected config/manifest image identity. Require a local owned file,
  exact source SHA-256, source metadata and read-consent descriptions. Retain
  actual original product custody without scanner execution.
- Reuse independent model/workspace revision and acknowledgement owners, exact
  replay and relocated saved inventory views. Refuse SDK raw-only acquisitions,
  substituted, corrupt or unsupported originals without a partial normalized import.

### Patch 56 — v0.4.56 — 2026-11-25

#### Digest

- Export already retained models into one opt-in GitHub Actions artifact.

#### Added

- Provide a copyable composite action for existing saved workspaces and installed
  runtimes, with one pinned artifact upload after successful offline JSON/JUnit
  publication and original platform upload acknowledgements.

#### Changed

- Share the retained-report bundle owner with the standalone GitLab template;
  preserve existing CLI entry points, report schemas and GitLab job selections.
- Recheck both reports and original export receipts immediately before publishing
  the complete bundle, refusing altered staged bytes without stale upload.



### Patch 55 — v0.4.55 — 2026-11-25

#### Digest

- Remove repeated repository parsing from Python style validation.

#### Changed

- Check existing naming, documentation, comments, assertions and source-language
  rules in one read and AST traversal per file. Exercise actual rejections with
  inert source fixtures and observe changed/new files without a process cache.
- Keep the independent compiler-backed naming and source-documentation audits
  unchanged. Local focused timings do not establish a whole-CI speedup.
- Select the complete repository audit with
  `tests/unit/test_python_style.py::test_RepositoryPythonSourcesFollowCompleteStyleContract`.
  Fixture-only matcher regressions use distinct names. Former separate repository
  selectors are removed rather than running fixture checks: `-n0` reports
  `NOT FOUND`; `-n2` exits nonzero with `no tests ran`.

### Patch 54 — v0.4.54 — 2026-11-25

#### Digest

- Preserve single-record CVE inspection JSON on strict ASCII terminal streams.

#### Fixed

- Escape Unicode using standard JSON syntax when the caller's output codec
  cannot represent original source text or mandatory notices. Keep existing
  UTF-8 output bytes, decoded facts and saved custody identities unchanged.

### Patch 53 — v0.4.53 — 2026-11-25

#### Digest

- Admit independent reviewed passive batches through separate immutable policy
  registry entries without conflicting product-workflow pins.

#### Changed

- Capture one upstream policy registry commit and select each batch by its exact
  base, branch and complete raw diff. Execute only the actual base classifier.

#### Security

- Require full old/new blob hashes and modes for every changed file. Refuse
  normalized policy exceptions, candidate-owned entries and unsafe registry blobs.


### Patch 52 — v0.4.52 — 2026-11-25

#### Digest

- Validate one local extension manifest against the installed Stable v1 schema offline.

#### Added

- Add `extension validate` to console, module and shell entry points through
  optional `1337[validate]`, preserving the minimal mandatory runtime. Report
  bounded code/path diagnostics and exact input/schema digests without resolving
  entry points, evaluating Core ranges, loading extensions or accessing the network.
  Preserve the actual v1 schema and its existing version acceptance unchanged.


### Patch 51 — v0.4.51 — 2026-11-25

#### Digest

- Replay explicit saved lens queries against an already loaded model snapshot.

#### Added

- Accept `view model --query <file> [--json]` through the existing typed
  `LensQuery` decoder and reference projection. Each query replaces the selected
  lens preset for one render; omission retains the existing output and defaults.
- Bound regular UTF-8 query inputs to 65,536 bytes and refuse ambiguous or invalid
  documents without fallback, saved preferences, evidence acquisition or actions.

### Patch 50 — v0.4.50 — 2026-11-25

#### Digest

- Reopen an explicit saved CVE selection in one offline operator command.

#### Added

- Add `intel cve https inspect-set` for two to four original selection/receipt
  pairs in caller order. Preserve independent source notices, provenance and
  custody, including after relocation, through the existing verified loaders.
- Bound input and terminal output; refuse mixed or corrupt original custody
  without partial positive assertions. Add no persisted set identity, network
  receive, refresh, storage write, target association or new risk assessment.

### Patch 49 — v0.4.49 — 2026-11-25

#### Digest

- Transfer one verified retained IOC acquisition without copying its workspace.

#### Added

- Explicitly export original IOC raw bytes, acquisition receipt and derived
  snapshot with their original manifests to a deterministic bounded bundle.
- Verify the bundle independently after source-workspace deletion using separately
  retained transfer and receipt pins, with no evidence or model write.
- Reuse complete atomic no-clobber publication and report any complete output
  retained after a lost acknowledgement without claiming a partial success.


### Patch 48 — v0.4.48 — 2026-11-25

#### Digest

- Export already saved workspaces into opt-in GitLab finding reports without starting scans.

#### Added

- Provide a reusable hidden GitLab job with the existing JUnit finding adapter,
  complete canonical JSON and original offline export receipts. Publish only
  matched complete bundles and keep stale results outside artifact selection.
- Document GitLab's Tests UI projection, preserved JSON facts and the distinction
  between successful export, finding failures and source execution outcomes.


### Patch 47 — v0.4.47 — 2026-11-25

#### Digest

- Make the Stable extension manifest contract available from an installed wheel offline.

#### Fixed

- Include the canonical extension-manifest schema and example in wheels directly
  from their existing contract sources, including builds from the source distribution.
  Document local `importlib.resources` access without changing schema-v1 semantics.


### Patch 46 — v0.4.46 — 2026-11-25

#### Digest

- Keep nested ToolAdapter SDK envelopes typed and immutable before serialization.

#### Fixed

- Reject mutable or untyped nested request, report, execution, evidence and
  normalized-output records at construction. Preserve valid ordered collections
  and the version-one wire representation without introducing execution or transport.
- Refuse DTO subclasses at invocation/report/result wire boundaries, including
  frozen dataclass subclasses with mutable extra fields. Provider extensions retain
  the documented immutable attributes and structural adapter protocol.


### Patch 45 — v0.4.45 — 2026-11-25

#### Digest

- Import supported saved Kubernetes Lists with bounded multiline annotations.

#### Fixed

- Apply single-line restrictions to selected inventory facts rather than ignored
  original JSON text. Preserve exact annotation evidence, UTF-8 and string byte
  ceilings, selected-field refusals and no-op replay after workspace relocation.


### Patch 44 — v0.4.44 — 2026-11-25

#### Digest

- Import saved GraphQL introspection records that explicitly identify root types.

#### Fixed

- Accept optional `kind: "OBJECT"` on named query, mutation and subscription
  roots while preserving indexed type validation, null optional roots and exact
  original-byte provenance. Explicit null or conflicting kind declarations
  remain normalization refusals before any model or workspace save.


### Patch 43 — v0.4.43 — 2026-11-25

#### Digest

- Run the full unit suite once for reviewed offline development batches and
  retain separate evidence for platform, packaging and container checks.

#### Changed

- Check the complete unit inventory in parallel, run shared-resource tests
  separately, and measure changed production modules with offline product tests.
- Exercise the isolated service lifecycle and its cleanup in the batch. Keep
  the existing full validation for normal integration and stable-branch runs.

#### Fixed

- Surface serial-test collection errors and retain test outcomes on timeouts.


### Patch 42 — v0.4.42 — 2026-11-25

#### Digest

- Reduce repeated passive page-header contract validation while preserving its boundaries.

#### Changed

- Replace interior header-count repetitions with explicit minimum, maximum and
  token-width transition neighbors for both charset classes. Check each exact
  admitted minimum and its one-byte-below refusal, plus independent worker,
  schema and parent rejection immediately outside the supported count range.


### Patch 41 — v0.4.41 — 2026-11-25

#### Digest

- Report capability detections only for checks applicable to the saved scenario.

#### Fixed

- Keep an inapplicable observation visible as unexpected without counting it as a
  successful detection of another check in the same capability.


### Patch 40 — v0.4.40 — 2026-11-25

#### Digest

- Preserve bounded saved-report verification while reusing verified reads.

#### Fixed

- Classify out-of-range saved observation timestamps as input integrity failures
  and refuse publication without disclosing the rejected values.
- Reuse verified acquisition reads and canonical snapshot bytes while preserving
  evidence quotas, source-byte checks, and integrity failure ordering.


### Patch 39 — v0.4.39 — 2026-11-25

#### Digest

- Keep serialized SDK execution records readable by canonical model consumers.

#### Fixed

- Reject boolean and nonnumeric execution durations at SDK record construction.


### Patch 38 — v0.4.38 — 2026-11-25

#### Digest

- Review verified source matches and freshness for a saved finding before applying enrichment.

#### Added

- Add read-only `1337 intel preview` over the same source/receipt, explicit finding,
  identifiers, revision, interpretation time and freshness budget as apply. Return
  the exact new candidate observations, source/evidence links, unmatched IDs and
  staleness without saving model or evidence state.


### Patch 37 — v0.4.37 — 2026-11-25

#### Digest

- Surface score timing and remediation deadlines in offline inspection.

#### Fixed

- Show the verified UTC score timestamp alongside probability and percentile
  in selected `1337 intel inspect` text output.
- Show the retained KEV remediation due date beside the required action in
  selected `1337 intel inspect` text output.
- Show declared source/license attribution and keep source-wide CVE profiles
  ahead of unmatched identifiers in selected text inspection.
- Show the verified original source SHA-256 when selected text inspection
  matches a retained record.


### Patch 36 — v0.4.36 — 2026-11-25

#### Digest

- Make verified retained IOC occurrences available to offline machine consumers.

#### Added

- Export the original normalized IOC snapshot through explicit
  `trace ioc inspect --export-candidates --json`, preserving tokens, source/parser
  attribution, original times, duplicate occurrences and byte coordinates after
  independently anchored replay. Default summaries remain unchanged; refused
  exports never contain a partial candidate payload.


### Patch 35 — v0.4.35 — 2026-11-25

#### Digest

- Make retained IOC source evidence easier to locate during offline inspection.

#### Added

- Locate every retained occurrence of one supplied IOC by its original physical
  line and byte range, with the source-declared time and timezone when present.

#### Changed

- Show the verified original evidence manifest ID, source SHA-256 and byte length
  in the default `1337 trace ioc inspect` summary.
- Show the fixed failure category in the default IOC summary without echoing
  rejected values or physical paths.


### Patch 34 — v0.4.34 — 2026-11-25

#### Digest

- Keep saved nested image inventory bound to its exact source attribution.

#### Fixed

- Exclude unclaimed canonical containment attributed only to another image,
  while preserving independently attributed selected-image edges even when
  another source declares the same relation for another image.
- Apply original SPDX relationship restrictions per complete provenance record;
  missing or invalid image references cannot authorize that source context.


### Patch 33 — v0.4.33 — 2026-11-25

#### Digest

- Distinguish saved report failures from invalid comparison selections.

#### Fixed

- Identify the affected baseline or candidate when a comparison rejects a
  saved report or an invalid release or profile selection. The diagnostics
  omit report paths, contents, and supplied selection values.


### Patch 32 — v0.4.32 — 2026-11-23

#### Digest

- Reduce repeated lookups when rendering large offline reports.

#### Fixed

- Match finding evidence link numbers to their rows in the HTML evidence table.
- Open the selected table when following a row-range link in the findings index.

#### Changed

- Group retained inventory by object kind and index finding history by canonical
  subject reference for the HTML report.
- Name offline report tables after their visible headings for screen reader
  navigation.
- Link to populated asset groups and show their retained object counts.
- Order the offline Ports table by saved integer port number.
- Order the offline Web addresses table by saved integer HTTP status, highest first.
- Group offline HTML findings by saved disposition and link directly to each group.
- Filter offline HTML findings by saved severity, including Unknown.
- Add a severity-ordered index of retained findings to offline HTML reports.
- Add row-range links to long indexes of findings by saved severity.
- Paginate long saved-severity indexes with native page disclosures.
- Page large asset tables by object kind and reveal the page for linked assets.
- Link retained assets to finding cards by their exact saved subject references.
- Filter offline HTML assets by direct saved finding subjects.
- Show assets without retained findings for manual review.
- Build JUnit metadata from one retained report projection.


### Patch 31 — v0.4.31 — 2026-11-04

#### Digest

- Keep frameset documents out of native lexical reflection matches.

#### Fixed

- Exclude parsed frameset openers and retain matches when the same text occurs
  only in a comment or attribute.


### Patch 30 — v0.4.30 — 2026-11-04

#### Digest

- Bind native CI evidence to the job that captured it.

#### Security

- Refuse native CI predicates when terminal attachments differ from the current
  job's ordered artifact events, even when original stream bytes are identical.


### Patch 29 — v0.4.29 — 2026-11-04

#### Digest

- Explain native response observations in the offline HTML report.

#### Added

- Show retained HTML reflection and SQL sampling observations with subject and
  evidence links, alongside separate findings and execution outcomes.


### Patch 28 — v0.4.28 — 2026-11-04

#### Digest

- Keep script data out of native HTML reflection observations.

#### Fixed

- Exclude ambiguous script boundaries from the lexical match and verify
  the distinction against both script data and ordinary element content.


### Patch 27 — v0.4.27 — 2026-11-04

#### Digest

- Compose a finite set of explicitly pinned CVE records in one Experimental
  SDK operation with independent per-record custody.

#### Added

- Accept two to four distinct wire-5.2 PUBLISHED CVE selections at one immutable
  commit. Preserve caller order, partial outcomes and independently reopenable
  original, selection and receipt records.

#### Security

- Check owning workspace identity before and after each receive. Refuse
  inconsistent handles and keep later unattempted members explicit.


### Patch 26 — v0.4.26 — 2026-11-04

#### Digest

- Sample owned SQLite boolean responses with exact native scope and evidence.

#### Added

- Add an Experimental native sampling profile that preserves the status and
  body digest of one approved response without producing an injection verdict.
- Verify stable, true and false responses on independently declared vulnerable
  and parameterized SQLite targets. Retain broken responses as failed jobs.

### Patch 25 — v0.4.25 — 2026-11-04

#### Digest

- Observe owned HTML reflection through a bounded 1337Scope native profile.

#### Added

- Record the exact inert HTML marker as a lexical observation through the
  existing governed scan, worker evidence and model pipeline.
- Exercise raw, escaped, comment and broken-target controls through the actual
  native CLI. Malformed transport remains a failed job.

### Patch 24 — v0.4.24 — 2026-11-04

#### Digest

- Align Python local names with the project naming contract.

#### Changed

- Use lowerCamelCase for owned local bindings and selected internal parameters.
- Synchronize diagnostic docstrings and the API localization inventory.
- Check naming drift in CI while preserving explicit compatibility spellings.

### Patch 23 — v0.4.23 — 2026-11-04

#### Digest

- Compare saved 1337Scope functional results with explicit scanner, release and
  profile selections.

#### Added

- Add an offline repository tool that binds both original report hashes,
  compares exact compatible oracles and retains per-check outcome changes.
- Keep missing and incompatible cases, partial runs and measured scanner
  durations visible while withholding ineligible finite counts.


### Patch 21 — v0.4.21 — 2026-11-04

#### Digest

- Require original installed 1337Scope acceptance evidence for the three existing
  pinned Juice Shop cases before the external-target lane can pass.

#### Changed

- Join exact current-head JUnit cases, installed wheel/source bytes, original
  Docker bundle, worker reports and retained Findings in a read-only final gate.
- Require one true positive and two distinct negative controls, with zero skips;
  keep other scanner tracks and whole-application accuracy explicitly unassessed.

#### Security

- Reject missing, stale, swapped or contradictory source/evidence identities
  without starting another target or scanner execution.


### Patch 20 — v0.4.20 — 2026-11-04

#### Digest

- Expose bounded selected CWE HTTPS acquisition and exact offline replay through
  a separate experimental CLI profile.

#### Added

- Add `intel cwe https fetch` and `intel cwe https inspect` for fixed pinned
  catalog sources and verified original evidence roots.
- Show the full captured notice, independent custody acknowledgements and
  matched, unsupported and unmatched selected identifiers in portable output.

#### Security

- Reject invalid source and selection inputs before storage or transport work.
  Preserve known custody facts without usable selection output after failure.


### Patch 17 — v0.4.17 — 2026-11-04

#### Digest

- Add a separate bounded selected-CWE HTTPS custody SDK with original-byte
  replay and explicit evidence publication uncertainty.

#### Added

- Define fixed CWE version URLs, caller-pinned source/notice declarations,
  canonical selected requests and a separate remote envelope/receipt family.
- Preserve raw bytes, selected partitions and finite acquisition limits across
  verified offline relocation without changing the local importer or legacy
  JSON/gzip source families.

#### Security

- Bind original source, provenance, request, transport outcome and selected
  content; refuse mixed or corrupted custody and changed canonical limits.
- Keep independent raw/envelope/receipt acknowledgements and truthful partial,
  digest, parse and storage failures. Provide no retry, local fallback, CLI,
  publisher authentication or genuine HTTPS acceptance claim.


### Patch 16 — v0.4.16 — 2026-11-04

#### Digest

- Add an opt-in ZIP media gate to the internal intelligence transport as a
  prerequisite for future bounded remote CWE acquisition.

#### Added

- Admit the fixed `zip` resource preference while retaining exact original
  bytes, status-only worker framing and existing finite transport limits.
- Exercise actual standard-library response parsing and isolated worker argv,
  malformed protocol, partial timeout and cleanup with deterministic fixtures.

#### Security

- Refuse missing, duplicate, parameterized, folded, non-ASCII or oversized ZIP
  media values before reading a response body. Preserve legacy JSON/gzip
  headers, argv and media behavior; add no remote CWE SDK or HTTPS acceptance.


### Patch 13 — v0.4.13 — 2026-11-04

#### Digest

- Add an explicit 1337Scope native web CI predicate over original current-run
  evidence, preserving manual triage and complete saved-snapshot reports.

#### Added

- Expose `ci scan --profile native-web` for the existing Git HEAD and Prometheus
  checks, with ordinary exact STANDARD plan confirmation and explicit
  severity/status/count selections.
- Publish JSON/SARIF/JUnit from one verified saved model for both criterion
  satisfaction and violation; retain independent partial publication outcomes.

#### Security

- Revalidate original successful job/invocation/acquisition and exact current
  source/detection observations before selecting Findings. Earlier retained
  positives cannot become detections in a new negative execution.
- Keep metadata re-normalization separate from unavailable HTTP-body replay,
  publisher authentication, global scan completeness and reachable-risk claims.
- Preserve current authority, report no-clobber and truthful refusal, failure,
  uncertainty and cancellation outcomes.


### Patch 12 — v0.4.12 — 2026-11-04

#### Digest

- Add a command-owned 1337Scope assessment demo connecting actual native
  vulnerability detection, verified original evidence and readable offline HTML.

#### Added

- Expose `demo assessment <new-output-root> --approve-standard-http` for one
  inert Git HEAD exposure and a separately confirmed fixed-endpoint control.
- Retain the actual open LOW Finding, original worker metadata and hashes,
  per-endpoint plans and receipts, evidence index and JSON/HTML/SARIF exports.
- Verify the clean installed CLI, offline reopen, existing-root refusal,
  expired consent, changed confirmation, corruption and failure cleanup.

#### Security

- Require separate explicit STANDARD approval before acquiring resources;
  preserve existing SAFE-only `demo local` behavior and ordinary policy checks.
- Bind the Finding to the exact exposed endpoint, successful job, scope and
  registered original evidence. Stop the target before offline processing and
  require one pinned workspace/model snapshot across every export.
- Preserve actual partial publication and lost-acknowledgement outcomes;
  a different fixed endpoint does not resolve the original Finding or establish
  attack paths, remediation, CVE applicability or complete scanner coverage.


### Patch 11 — v0.4.11 — 2026-11-03

#### Digest

- Add an explicit 1337Scope classic directory-index observation through the
  existing governed native web workflow.

#### Added

- Expose `scan web --check directory-index` and the corresponding SDK selection
  with a bounded complete-HTML predicate, original worker metadata and a LOW
  descriptive Finding.
- Add an independent filesystem-backed local target/oracle covering genuine
  enumeration, fixed/decoy controls, truthful failed transport and installed
  SDK/CLI plus offline-reopen acceptance.

#### Security

- Preserve exact target scope, current consent, STANDARD confirmation and one
  bounded GET without following redirects or listed entries. Filenames and
  response contents remain transient; unsupported formats do not prove safety.
- Keep previous native profile media/framing behavior and shared limits intact.
  The finite profile does not establish sensitive-file contents, general scanner
  completion or genuine external-application acceptance.


### Patch 10 — v0.4.10 — 2026-11-03

#### Digest

- Expose explicit local selected CWE import and original offline inspection
  through the ordinary Intel CLI and shell routes.

#### Added

- Add `intel cwe import` with exact catalog, mandatory source byte pin,
  explicit selected identifiers, scope and a bounded local file read.
- Add `intel cwe inspect` with exact immutable selection and receipt roots,
  retaining source notices and original supported, unsupported and absent states.

#### Security

- Reuse accepted local custody and complete original ZIP replay; refuse changed
  roots, source corruption and oversized input without model application.
- Preserve independent publication acknowledgements, explicit failure outcomes
  and catalog-day precision without network acquisition or inferred target risk.


### Patch 9 — v0.4.9 — 2026-11-03

#### Digest

- Evaluate original native Trivy package-license occurrences against an explicit
  local expression policy while retaining their source coordinates.

#### Added

- Keep repeated packages and license strings as separate original occurrences,
  with independent policy decisions and explicit unknown source states.

#### Security

- Require verified original native report ownership and complete image admission
  before projection; bound source reads, occurrence count and canonical output.
- Preserve original provenance and digest domains without collection, model
  writes, package-level aggregation or a legal-compliance verdict.


### Patch 8 — v0.4.8 — 2026-11-03

#### Digest

- Add separate local selected CWE source custody with original ZIP retention,
  fixed source notices and exact offline reconstruction.

#### Added

- Bind explicit catalog, byte pin, selected identifiers and effective input
  limit to attributed selection envelopes and independent publication receipts.
- Retain one complete versioned MITRE source-notice bundle and its capture
  provenance through offline inspection.

#### Security

- Revalidate original owning evidence, context joins and complete ZIP decoding
  before returning selected assertions; refuse mixed roots and changed notices.
- Preserve independent publication acknowledgements and bounded failure facts,
  without HTTP acquisition, model application or a legal-compliance verdict.


### Patch 7 — v0.4.7 — 2026-11-03

#### Digest

- Add a pure selected CWE ZIP/XML foundation for explicit schema-8 and
  compatible schema-7 modes, with original-byte identity and independent bounds.

#### Added

- Expose immutable version-one selected results for exact catalog 5.0 and 4.21
  inputs, retaining civil-day metadata, source statuses, complete ZIP/expanded
  facts and at most 64 explicit requested IDs.
- Keep selected Weakness records, known unsupported Category/Grouping/View
  identities and absent IDs in separate complete partitions.

#### Security

- Verify complete strict ZIP framing and actual DEFLATE EOF, size and CRC before
  result publication; bound incremental XML, raw and expanded names, ignored
  content and canonical selected JSON independently.
- Refuse DTD/entities, XInclude, malformed unselected entries and resource excess
  without source acquisition, model writes, inferred applicability or zero risk.
- Preserve legacy parser/snapshot limits and references; full XSD validation,
  notice custody, publisher authentication and product import remain separate.


### Patch 6 — v0.4.6 — 2026-11-03

#### Digest

- Add an explicit offline comparison of two original selected-path analyses on
  one exact saved model, with a bounded static Before/After artifact.

#### Added

- Expose `paths compare` with separate original assessment selections, common
  model/query/clock/budget pins and one explicitly selected focus transition.
- Retain both complete original outcomes, exact JSON/SVG downloads and static
  graphs without new JavaScript or changes to the single-state renderer.

#### Security

- Reuse unchanged source admission and path analysis twice, then reread the
  actual owning basis before success; reject out-of-focus state changes and
  oversized paired output without model, workspace or evidence writes.
- Preserve UNKNOWN and separate completeness indicators; derive no causal,
  remediation-efficacy, physical-access or compromise-probability verdict.


### Patch 5 — v0.4.5 — 2026-11-03

#### Digest

- Add finite selected CVE 5.2 HTTPS acquisition and offline inspection with
  original source custody and retained data notices.

#### Added

- Expose `intel cve https fetch|inspect` for one explicitly pinned published
  record, with mandatory commit/CVE/SHA-256 and distinct version-one roots.
- Retain the unchanged normalized snapshot inside a bounded selection envelope,
  including original source, request limits and complete attributed data notices.

#### Security

- Revalidate original role/media/budgets, acquisition provenance, exact receipt
  and source bytes before interpreting assertions; preserve independent storage
  acknowledgements and honest partial/failure outcomes without model writes.
- Keep data terms separate from schema licensing, publisher authentication,
  target applicability and contextual risk.


### Patch 4 — v0.4.4 — 2026-11-03

#### Digest

- Add bounded, read-only policy projection of original CycloneDX 1.6 license
  occurrences through the existing image/SBOM evidence owners.

#### Added

- Provide an opt-in Internal SDK projection retaining original component aliases,
  license indexes, image digest kind, acquisition manifest, source hash and policy.
- Evaluate accepted expression and identifier occurrences independently; preserve
  omitted, empty and unsupported information as explicit unknown states.

#### Security

- Revalidate the complete existing inventory and original evidence before
  interpretation, with finite row/result budgets and whole-operation refusal.
  No compliance verdict, model write or runtime collection is introduced.


### Patch 3 — v0.4.3 — 2026-11-03

#### Digest

- Add explicit pinned EPSS HTTPS acquisition and offline inspection with original
  remote custody, finite selected-ID normalization and honest failure outcomes.

#### Added

- Expose `intel epss https fetch|inspect` with mandatory archive commit, day, model
  and raw SHA-256 pins, retained FIRST attribution/terms and separate remote roots.
- Verify installed original-source acquisition and relocated replay through a
  guarded hosted acceptance checkpoint, separately from deterministic tests.

#### Fixed

- Return explicit storage failure when a local selected-EPSS receipt exceeds its
  ceiling, preserving earlier publication acknowledgements without claiming rollback.

#### Changed

- Share isolated child lifetime/framing ownership between typed CISA and EPSS
  profiles; preserve default CISA request admission and JSON worker invocation.

#### Security

- Keep finite gzip/selection budgets, exact original-source joins, independent
  acknowledgements and unmatched IDs; byte pins do not authenticate publishers.


### Patch 2 — v0.4.2 — 2026-11-03

#### Digest

- Connect explicit local selected-EPSS imports to original evidence custody and
  offline inspection. HTTPS and publisher authentication remain separate.

#### Added

- Add separate selected-envelope and acquisition-receipt identities retaining
  source terms, model/time, exact gzip evidence and requested/unmatched CVEs.
- Expose explicit `intel epss import|inspect` without model mutation or changes
  to legacy intelligence import, replay and Finding application.

#### Security

- Enforce caller-expected artifact roles, types and finite content budgets before
  original reads; reparse source bytes on reopen and reject future score clocks.
- Preserve independent raw/selection/receipt acknowledgements, including uncertain
  publication, instead of inferring rollback or complete custody after failure.


### Patch 1 — v0.4.1 — 2026-11-03

#### Digest

- Establish a bounded experimental EPSS gzip selection decoder for the remaining
  M3 profile work. Acquisition, original receipt replay and installed CLI
  inspection remain separate; this does not publish a release.

#### Added

- Validate one complete finite gzip/CSV corpus while retaining only explicitly
  selected CVE assertions, exact publisher model/time metadata and unmatched IDs.
  Separate selection references bind source hashes and decode facts without
  changing legacy intelligence schemas or shared byte limits.


### Patch 0 — v0.4.0 — 2026-11-02

#### Digest

- Prepare the next M3 development assessment: a Python 3.13 baseline, required
  pinned FuzzyRoutines, selected source interpretation and readable offline HTML.
  This records development progress; it does not publish a release or claim live
  publisher authentication or complete M3 intelligence acceptance.

#### Added

- Interpret explicit numeric CVSS base scores using FuzzyRoutines 2.1.0's public
  five-level UFS, retaining original grades, unknowns and reproducibility versions.
- Explain retained actions, object inventory, Findings, source assertions and next
  steps in HTML. Internal JSON, identifiers and provenance remain in disclosures;
  JSON/SARIF/JUnit and saved report schema 1 retain their existing contracts.
- Expose bounded `intel inspect --identifier` details, separate publisher CVSS
  assertions and derived CVSS 2 base calculations, with explicit applicability limits.
- Connect actual owned detection, a fixed control, clearly fictional training
  Intel and readable saved reports in a verified installed walkthrough.
- Add bounded offline selected-graph inspection through `paths analyze --html`,
  preserving original proof, uncertainty and structural-cut semantics, with exact
  JSON and static SVG downloads from the same artifact.

- Add opt-in source-bound SPDX license-expression policy inspection to the
  verified image view, preserving separate declared/concluded assertions,
  explicit unknowns and exact original acquisition/alias provenance.

#### Fixed

- Accept observed CISA KEV publisher prose with outer whitespace and Unicode Zs
  separators while retaining original raw bytes and strict structured fields.
- Synchronize documentation pins and hashes, Actions/public-template copies and
  clean-wheel documentation dependency preparation; use the active milestone.

#### Changed

- Require Python 3.13 or newer and exactly `fuzzyroutines==2.1.0` in new builds;
  update tooling, containers, package tests and cross-platform CI. Historical
  v0.3.0 recovery remains bound to its actual original runtime/evidence profile.
- Update current source installation instructions to install declared runtime
  dependencies. PyPI publisher setup, authentication and uploads remain paused.

## Minor 0.3

### Patch 0 — v0.3.0 — 2026-10-29

#### Digest

- Prepare the Community Scanner MVP delivery with useful installed workflows
  and verified saved-state inspection. This is a development candidate; no
  v0.3.0 release or PyPI publication has occurred at this checkpoint.

#### Added

- Add governed native Dockerfile and already-rendered Kubernetes scanning through
  the SDK, console and foreground shell. Exact manifest previews, original
  VERSION/SCAN evidence, native source-linked Findings, relocated replay and
  optional saved JSON/SARIF exports preserve each operation's source and outcome.
- Verify five unchanged owned specimens through the real installed pinned
  provider and installed CLI, five pre-provider refusal cases and one actual
  owned executor case. All eleven required installed cases passed; the final
  shared integration and release gates remain separate.
- Add `sbom image` to inspect one saved image's nested package inventory and
  explicit configured Docker uses through the installed console and shell.
  Exact config/manifest digest selection, original evidence verification and
  pinned model/snapshot references preserve the source of each observation.
- Add exact native Nmap TCP-connect and light service-discovery profiles through
  the SDK and `raw plan|run|replay` console/shell interface. Original argv and
  bounded collected stdout/stderr retain provider attribution and native status;
  offline receipt replay verifies original custody after workspace relocation.
- Preserve existing canonical Host/Port/Service normalization, one-attempt
  persistence acknowledgement and independently reported wrapper outcomes.
  Synthetic installed CLI and deterministic regressions passed; the two genuine
  pinned Nmap profile cases remain required in their dedicated acceptance lane.
- Prepare numeric package version `0.3.0` without changing dependency pins, and
  document the exact PyPI install path conditional on completed publication.
  Human, AI-agent and CI quickstarts share the owned local discovery recipe;
  the core-only Git HEAD recipe demonstrates one attributable Finding, a fixed
  negative control and offline JSON/HTML/SARIF exports.
- Add a structured v0.3.0 release card with copyable installed examples, selected
  provider capabilities, prerequisites, known limitations and a reserved marker
  for actual accepted master/release validation links. Version-specific agent
  prompts retain explicit approval and honest RU/zh-cn translation draft states.

- Add `image export-local` with pure planning, exact selected executable/socket
  and local reference, bounded inspect/export/recheck, original evidence, and
  a verified archive/config identity for a separately scoped native scan.
- Add `scan image --expected-config-id`; fresh original Trivy report identity
  must match before projection or model Save. Existing archive-only behavior
  remains available when no expected pin is selected.

#### Security

- Keep selected-read consent, current scope, independent operator policy and
  SAFE approval separate. Configuration-domain original grants and persistent
  one-use claims bind current material, both launch checks and original VERSION
  prerequisites. Seven immutable evidence roles, bounded custody and exact
  model/workspace acknowledgements prevent replay or uncertain work from
  manufacturing successful model events. No configuration renderer is supplied;
  scan completeness remains unassessed.
- Keep the joined inventory read-only and bounded. Missing inventory and runtime
  reachability remain unknown, original corruption or changed saved bases refuse,
  and license declarations establish no compliance result. Broader SBOM/license
  semantics and live runtime correlation remain tracked separately under M4.
- Require current scope and operator policy plus separate exact-plan
  confirmation. The literal native-argument delimiter prevents wrapper-option
  reinterpretation. Only the finite unprivileged Nmap matrix is admitted;
  unknown flags, scripts, shell commands, credentials and caller environment or
  output paths are refused. Native zero cannot hide failed custody or missing
  persistence acknowledgement, and failed/partial output creates no positive
  model facts or invented vulnerability Findings.

- Require independent source grants and one-use claims, current authority and
  material checks, exact typed workspace acknowledgement/readback and no
  accepted archive pin on uncertain persistence. Export does not pull, start,
  load or build images, select ambient Docker settings, or register archive
  scope. Portable logical tests do not count as native runtime acceptance.

## Minor 0.2

### Patch 5 — v0.2.5 — 2026-10-29

#### Digest

- Added finite Nuclei comparison infrastructure and verified offline installed
  image prerequisites. This is a development candidate; no v0.2.5 release is
  published and application-level comparative results are not yet available.

#### Added

- Added strict version-two comparison observations, bounded standalone and
  governed producer helpers, pinned archive/current-wheel preparation and an
  isolated Docker lifecycle. Final integration verifies the installed Nuclei
  version and exact Go-template validation with retained original evidence.

#### Security

- Preserve failed or empty scanner outcomes as unproven, retain bounded raw
  process evidence and enforce explicit image, path and cleanup checks. The
  six application comparisons and governed provider initialization remain
  follow-on work under the scanner acceptance task; these prerequisites
  establish no scanner-effectiveness score or comparative ranking.

### Patch 4 — v0.2.4 — 2026-10-29

#### Digest

- Added an explicit content-response SDK profile with retained original HTTP
  evidence and separately approved offline header assessment. This is a
  development candidate; no v0.2.4 release is published.

#### Added

- Added content capture planning, original-response custody and historical
  replay through the governed SDK. Eight installed SDK scenarios cover the
  missing/fixed/body-decoy header cases, actor/policy/approval refusal, stale
  model revision and expiry after an acknowledged model Save. A separate
  installed IPv6 worker scenario verifies literal-loopback wire handling.

#### Security

- Keep acquisition and offline assessment approvals separate. Original source
  associations, exact model/workspace revision checks, acknowledged partial
  persistence and relocated replay retain their distinct outcomes. The
  content-family CLI and broader task-level acceptance remain future work.

### Patch 3 — v0.2.3 — 2026-10-28

#### Digest

- Added internal native configuration prerequisites for selected-file material
  observation. This is a development candidate; no v0.2.3 release is published.

#### Added

- Added syntax-only Dockerfile/Kubernetes selections, fixed VERSION/config
  recipes and owned bounded snapshot create/verify helpers with original
  instance-bound material proofs. Canonical API pages and explicit untranslated
  locale states document the internal prerequisite boundary.

#### Security

- Native material observation preserves per-role streaming admission limits,
  exact copied-byte and scratch-identity binding, cancellation settlement and
  terminal cleanup checks. Material proofs grant no provider execution, product
  SDK/CLI or evidence acceptance; actual installed-helper acceptance remains
  pending.

- Subsequent installed-wheel verification established owned material creation
  and reverification, invalid UTF-8 refusal, scratch replacement refusal and
  cancellation settlement. These helper observations grant no provider
  execution or product SDK/CLI authority.

### Patch 2 — v0.2.2 — 2026-10-11

#### Digest

- Prepared incremental Experimental Workbench foundations for the next development
  cycle. This is a development candidate; no v0.2.2 release has been published.
  Package installation examples continue to use the immutable v0.2.1 baseline.

#### Added

- Added a separate Experimental pure CVSS 2 base calculation API with exact
  integer arithmetic, immutable ordered results and unchanged original source
  assertions. Calculated base scores remain separate from publisher statements;
  temporal and environmental metrics do not alter the base calculation.

- Added Experimental read-only CVSS 2 inspection of explicit CVE 5.2 source
  assessments, preserving ordered provider/scenario context and asserted scores.
  Grammar and explicit field agreement are validated without calculating scores;
  original intelligence schema-one snapshots and replay remain unchanged.

- Added explicit first-party Prometheus exposition checks through the governed
  SDK and `scan web --check prometheus-exposition`, with bounded transient UTF-8
  parsing, length/chunked/EOF framing and descriptive source-linked Findings.
  Eleven actual owned-target SDK/CLI cases passed; independent Juice Shop
  scanner acceptance is tracked separately from application health checks.

- Added an explicit native Trivy CI profile using the original current image run,
  independently revalidated source records and operator-selected finding limits.
  JSON/SARIF/JUnit exports share one saved snapshot and preserve late refusal;
  existing synthetic CI profiles remain compatible.

- Added Experimental read-only CVE 5.2 affected-product inspection with ordered
  attributed CNA/ADP version/status declarations and exact raw-source evidence
  binding. Existing intelligence snapshot/replay contracts remain unchanged;
  source declarations do not establish applicability or a risk score.

- Added Experimental native offline assessment of acknowledged original response
  headers, with separate PASSIVE admission, a fixed original window and source-linked
  missing-field Findings. Independent model/workspace CAS, ACK and historical replay
  outcomes preserve capture provenance and triage. Explicit `response check-headers`
  / `response replay-headers` retain original references. The 37 SDK cases and six new
  installed CLI/native-pipeline cases passed (six-case run: 15.47 seconds). Capture
  retains its separate SAFE approval and closed catalog; final shared CI and platform
  acceptance remain pending.

- Added Experimental first-party content-driven owned-loopback crawl planning,
  SDK and explicit `scan crawl` enrollment over a sorted admitted URL set. Current
  SAFE authority, bounded concurrent acquisition, original report custody and
  ordered source-only model commits preserve partial/CAS/cancellation truth.
  Independent installed worker/SDK/CLI cases cover live content, scope refusal,
  cancellation and relocated reopen. Final shared integration and portability
  remain required; discovery creates no Finding or automatic check grant.

- Added explicit governed original-response planning, SDK capture and installed
  `response capture` / `response replay` commands. Closed reviewed wire admission
  precedes original seven-role custody; receipt-bound source Observations retain
  real job associations, model/workspace acknowledgements and portable replay.
  This acquisition profile creates no security Finding or ZAP assessment.

- Recorded a proposed finite owned-response/ZAP passive boundary and independently
  authored missing/fixed/body-decoy wire oracle. Header-retention, authority,
  runtime isolation and file-custody prerequisites remain explicit; this design
  does not enroll an executable provider or claim genuine ZAP acceptance.

- Added governed native image planning and SDK/CLI execution over explicit local
  Trivy material, with current permission, separate SAFE approval, original paired
  custody and canonical saved results. Native summaries preserve cancellation,
  revocation, storage/export uncertainty and actual saved revisions. Required
  isolated genuine SDK/installed-CLI acceptance covers the two existing archives;
  an explicit draft checkpoint avoids repeating unrelated full integration jobs.

- Added an explicit native IMAGE authority branch to the canonical artifact-policy
  owner, with fixed observed recipes, fresh SAFE permissions, separate original
  VERSION/SCAN grants and persistent single-use reservations. One-time full
  request binding and distinct live/post-cleanup validation preserve synthetic
  guards and original receipt contracts; SDK/CLI enrollment remains separate.

- Added an internal owned native-image material observer with opaque proofs,
  cumulative observation/finalization budgets and additive bounded original
  outcome custody. Exact event/receipt ceilings and retained private journals
  distinguish incomplete collection from accepted evidence; native product
  grants, SDK/CLI enrollment and image-model persistence remain a follow-on.

- Added an explicit browser-only draft CI checkpoint for supported genuine engine
  diagnostics. Full integration still starts only at final readiness; browser
  setup downloads the pinned headless shell without an unrelated OS upgrade.

- Added an explicit optional offline Chromium page renderer over one completely
  verified owned-loopback acquisition. Separate SAFE permission, closed body and
  report profiles, disabled page JavaScript and verified Linux descendant cleanup
  retain finite DOM facts and actual engine provenance. Renderer failures preserve
  available original body custody without a completed page or model transition;
  the native acquisition default remains compatible.

- Added explicit Linux executor ownership of trusted approved workers' detached
  descendants, with bounded reaping and a private verified cleanup receipt.
  Timeout, output exhaustion, cancellation and observer/caller abort require
  confirmed cleanup; unknown cleanup remains a provider error. Default execution
  and serialized contracts remain compatible; this is not an OS sandbox.

- Added explicit STANDARD TCP-connect discovery through `1337 scan ports` and
  the governed SDK, using an operator-supplied optional Nmap executable. Exact
  IP/port confirmation, current launch/Save authority, original streams and
  canonical Host/Port/reported-Service identities survive durable reopen.
  Grouped ports remain unassessed individually and open ports create no Finding;
  an outer cleanup/custody margin preserves partial streams on execution timeout.

- Added owned original JSON OpenAPI/Swagger import through the installed console
  and foreground shell. The bounded concrete-endpoint profile preserves complete
  operation/source custody, explicit resolution context and independent storage
  acknowledgements, with current scope/revision checks and relocated replay.
  Shared preflights preserve separate GraphQL and OpenAPI original-source bounds.

- Added a separately confirmed native owned-loopback file-canary response check,
  with a closed fixed query profile, dedicated scope registration and existing
  request-template/injection references. Independent actual-worker acceptance
  covers one disclosure and five controls without retaining response bodies;
  existing Git defaults remain compatible.

- Added an explicitly confirmed first-party Git HEAD response check through
  `1337 scan web`, the foreground shell and governed SDK execution. The native
  worker needs no external scanner; canonical Findings, immutable bounded worker
  reports and durable reopen retain actual execution provenance. HTTP response
  bodies stay transient; failed transport is unassessed and no-match is limited
  to the selected response predicate. Independent owned-target acceptance covers
  exposure, fixed denial, HTML decoy and unfollowed redirect.

- Added owned self-signed TLS certificate rejection coverage through the actual
  Quick Scan worker, with independent verifying-client and server observations,
  original fixed-code evidence, denial-before-contact, partial-state preservation
  and offline reopen. Public synthetic certificate fixtures preserve default
  trust behavior; successful trusted HTTPS and broader TLS profiles remain open.

- Added typed, versioned subsystem contracts and documented APIs for incremental
  Workbench development, with deterministic validation and failure-path tests.
  The subsystem documentation describes the capabilities present in each change.

- Added `1337 scan quick` for explicitly approved SAFE HTTP(S) endpoint discovery,
  live job/model updates, immutable raw evidence and durable workspace reopen.
- Added an explicitly approved one-command owned localhost Workbench demo through
  ordinary workspace, scope, SAFE discovery and saved-workspace report commands.
  It retains actual live events, raw acquisitions, reopen checks and JSON/SARIF
  exports, with no-clobber output, interruption handling and target teardown.
- Added evidence-linked Finding lifecycle and report projections, strict JSON and
  SARIF serializers, read-only model lenses and attributed attack references.
- Added reviewed optional Nuclei HTTP-template and Trivy offline-image preparation
  and parsing, image/package normalization and verified flat SPDX inventory.
  Compatible native tools remain operator-supplied and optional.
- Added an explicit offline SPDX local-package graph profile with original
  evidence-backed nested containment, inert license facts and canonical package
  linkage. Dependency claims assert no runtime reachability; saved portable
  replay retains existing finding triage and the flat profile stays unchanged.
- Added Experimental `sbom import spdx-graph` in the installed CLI and interactive
  shell, with explicit owned-file consent, source attribution, image digest kind
  and revision bases or exact known original-manifest replay. Four-MiB original
  custody and all-known SBOM alias checks precede generic evidence reads; three
  independent acquisition/model/workspace acknowledgements expose partial saves.
  Existing scopes, larger unrelated evidence, triage and UNKNOWN reachability
  survive portable replay; inert license facts assert no compliance result.
- Added an explicitly confirmed STANDARD Nuclei workflow through governed jobs,
  retained raw evidence and durable canonical Findings, with current authority
  checks at launch and model Save and pinned genuine-provider loopback CI.
- Added three original reviewed single-GET Nuclei response checks for Git HEAD
  exposure, owned SQL canary disclosure and unsafe HTML reflection candidates.
  Genuine-provider acceptance compares persisted Findings against twelve owned
  positive/fixed/decoy scenarios, retains original streams and template provenance,
  and verifies offline reopen. Clean-wheel checks pin the shipped resources;
  generic SQL injection and browser-confirmed XSS remain separate capabilities.
- Added opt-in genuine Trivy adapter acceptance with checksum/digest-pinned
  upstream material, owned inert image metadata, specific advisory boundary tests,
  original raw evidence and a Linux scan namespace without external routes.
  Native artifact product authorization remains separate and metadata-only.
- Added original bounded native Trivy VERSION/SCAN custody with independent
  caller authorization, raw stderr/exit/provenance and unchanged selected
  binary/database/archive association. Native image profiles remain metadata-only.
- Added verified original native Trivy pair admission into canonical image,
  installed-package and Finding identities with retained triage, immutable
  six-role custody and portable replay. Native execution grants remain separate.
- Added verified offline vulnerability intelligence and standards-mapping
  metadata, preserving source versions, evidence and uncertainty.
- Added a reviewed offline standards baseline with seven pinned primary-source
  artifacts, accountable exact-content decisions, the requested framework families,
  and typed finding bindings. Contextual relations remain advisory.
- Added offline OpenAPI request import, bounded synthetic API request generation
  and browser/API journey contracts without granting execution authority.
- Added bounded offline JSON scalar and explicit JSON-in-string mutation
  preparation with versioned profiles, complete seed/path/digest provenance,
  independently anchored replay and actual API preview/model/evidence consumer
  tests. Candidates grant no execution or schema-validity claim; other codecs,
  live anomaly detection and minimized reproducers remain open.
- Added explicit canonical standard Base64 JSON mutation selection with strict
  alphabet/padding/pad-bit and UTF-8/JSON refusal, preflight byte budgets, complete
  encoding provenance and replay after evidence relocation. Existing direct JSON
  selection shapes and references remain compatible; no codec is autodetected.
- Added opt-in bounded OpenAPI/Swagger YAML import and source-bound synthetic
  request previews with an optional pinned event parser. JSON defaults and
  identities remain compatible; aliases, unsafe tags, duplicate/non-string keys
  and resource excess are refused.
- Added bounded owned GraphQL introspection import, typed root operations and
  source-bound query/mutation previews using existing model and exact scope
  contracts. Subscription metadata grants no execution permission.
- Added explicit `api import graphql-introspection` CLI and foreground shell
  import of an owned original file or known original evidence custody. Exact
  endpoint/scope/revision selections, bounded unredacted acquisition, occupied
  collection refusal and independent evidence/model/workspace acknowledgements
  preserve source attribution without introspection requests or execution grants.
- Added attributed offline reachability states and deterministic bounded path
  search over selected model relations, with explicit conflicts and truncation.
- Added explainable path participation, sample removal leverage, independently
  bounded structural choke-point checks and lossless explicit presentation groups.
  Conclusions retain selected-graph and truncation limits.
- Added Experimental `paths analyze` in the installed CLI and foreground shell
  over an explicitly pinned saved model, original selected transitions and
  assessment manifests or explicit unassessed UNKNOWN. Required replay clock,
  freshness and finite budgets preserve original confidence/reasons, structural
  counts and separate search/cut truncation in a bounded read-only explanation.
  The existing whole-model eligible-node ceiling is checked before proof reads;
  no acquisition, model/evidence writes, score or execution authority is added.
- Added verified owner-declared unacceptable business outcomes, explicit critical
  Asset membership and persisted scenario explanations over existing technical
  paths. Descriptive outcome links remain separate from hop states, confidence
  estimates and bounded search/cut results; declarations do not establish incidents.
- Added independent inert image-archive and Dockerfile/Kubernetes fixtures and
  future producer/consumer contracts. These fixtures do not claim native scanner
  acceptance or implemented image/configuration product workflows.
- Added bounded caller-owned Docker inspect inventory, existing image-config
  correlation, host/container/network/service/mount associations and direct
  configured-condition findings with original evidence and preserved triage.
  Missing facts remain unknown; configured associations grant no reachability,
  physical access or live daemon authority.
- Added Experimental `runtime import docker-inspect` in the installed CLI and
  interactive shell, composing explicit owned-file consent or exact original
  retained-manifest selection with the existing SDK and separate model/workspace
  CAS saves. Original acquisition identity, byte bounds, source privacy, triage
  and unknown facts survive portable replay; three independent acknowledgements
  expose partial commits without granting live runtime or execution authority.
- Added bounded caller-owned Kubernetes List inventory, cluster-separated UID
  identities, nominal RBAC and configured selector/owner/Service/Ingress/
  NetworkPolicy associations with original evidence and preserved finding triage.
  Unsupported kinds, including Secret, fail before normalization; effective
  permissions, aggregation, CNI enforcement and reachability remain unknown.
  Live discovery and full privilege validation remain separate work.
- Added Experimental `runtime import kubernetes-list` with an explicit existing
  cluster ASSET, owned-file consent or exact retained-manifest selection, and
  unchanged SDK/model/workspace owners. Profile/cluster preflight precedes raw
  reads; original acquisition identities, triage and portable replay preserve
  three independent acknowledgements. Legacy Docker custody stays byte-compatible;
  nominal RBAC, configured associations and unassessed access remain UNKNOWN.
- Added selected-read-consent artifact capture, canonical input/scanner/material
  manifests, guarded staging and governed execution of closed synthetic workers.
  Native scanner profiles remain metadata-only until actual tool acceptance.
- Added independent closed synthetic image VERSION/SCAN operations, an immutable
  original VERSION prerequisite bound into SCAN authorization, fresh paired-run
  acceptance and strict original-shape read-only schema-1 receipt verification.
- Added bounded read-only verification of original synthetic image factory
  payloads, sharing live command grammar and preserving recorded path and privilege
  semantics without consulting current authority or granting execution.
- Added separate six-role synthetic image interpretation and read-only original
  capture verification, preserving native asset namespaces and operator triage.
  Interpretation returns an in-memory proposal; product workflows remain separate.
- Added a closed synthetic image workflow composing independent VERSION/SCAN runs,
  original selected-material and six-role evidence, canonical interpretation,
  durable model/workspace saves and separate JSON/SARIF export. Genuine Trivy
  acceptance remains separate work.
- Added explicit `1337 scan image --profile synthetic` and canonical manifest
  scope rules, reusing governed image execution, durable state, live events and
  separate JSON/SARIF exports. Read consent and SAFE approval remain explicit;
  genuine native Trivy acceptance remains separate.
- Added a bounded standalone Dockerfile/Kubernetes synthetic producer for five
  pinned source fixtures, retaining the independently authored result oracle.
- Added governed SCAN registration for the reviewed closed configuration worker,
  exact five-case source/material bindings, SAFE approvals, bounded raw capture
  and original-family replay. Native configuration and model projection remain
  separate.
- Added a closed configuration evidence workflow with actual governed SCAN jobs,
  original source/stream/receipt verification, canonical configuration assets and
  source-position Findings, durable model/workspace references, relocated replay
  and separate JSON/SARIF exports. Native configuration acceptance remains separate.
- Added explicit `1337 scan config --profile synthetic` and foreground shell
  commands for the five reviewed Dockerfile/Kubernetes cases, preserving explicit
  read consent and SAFE approval, original evidence, durable Findings and requested
  JSON/SARIF publication outcomes.
- Added owner-verified supplied HTML capture frontiers, exact current URL scope
  checks and model projection that preserves existing Endpoint requests.
- Added governed acquisition of one owned loopback HTML page from the closed
  non-secret fixture catalog, with bounded transport parsing, retained evidence,
  existing lexical frontier projection and one durable model Save.
- Added bounded asynchronous traversal of four reviewed owned loopback pages,
  concurrent governed acquisition, deterministic canonical commits and incremental
  evidence. Cancellation drains workers and commit waiters; budgets and failures
  preserve actual partial state and original response facts.

- Added explicit HTML and JUnit product report exports through existing pure
  renderers and verified saved snapshots, retaining source failure, triage,
  byte quotas and no-clobber/post-publication acknowledgement facts.

- Added explicit saved-workspace `report export` for bounded JSON and SARIF,
  owner-verifying every retained raw evidence reference and preserving failed
  execution, uncertainty and actual no-clobber publication outcomes.
- Added explicit `1337 ci scan` for closed configuration profiles, caller-selected
  current-run finding predicates and exact-snapshot JSON/SARIF/JUnit publication.
  Completeness acknowledgement is required; partial exports and failed proof
  remain nonzero, without aggregate scoring or inferred reachable-risk claims.
- Added the explicit closed `synthetic-image` CI profile over original separate
  VERSION/SCAN captures, six execution acquisitions and fresh paired acceptance.
  Exact saved inventory and current detections precede the selected predicate;
  full reports preserve triage/history and distinguish the canonical model pin
  from published JSON bytes, with honest storage and publication outcomes.

- Added bounded intelligence snapshot import and pinned CISA KEV mirror
  acquisition, observed receiver times, immutable original/partial evidence and
  terminal receipts, honest batch outcomes and verified portable replay.
  Owned HTTPS receiver deadlines and cancellation terminate and join the child.
- Added explicit local `intel import|inspect|apply` CLI and shell workflows for
  original snapshot/receipt verification and selected persisted Finding enrichment,
  preserving triage and reporting uncertain save acknowledgement honestly.
- Added bounded caller-owned IOC candidate parsing for literal IPv4/IPv6, ASCII
  DNS and SHA-256, preserving original tokens, source positions and declared times
  with separate acquisition clocks, immutable raw/receipt/snapshot provenance and
  portable original-byte replay. Candidates grant no incident, model or scan authority.
- Added explicit `trace ioc import|inspect` CLI and foreground shell commands
  with finite owned-file guards, exact source/budget pins, independently retained
  original receipt anchors and verified portable replay. Safe counts/hashes/IDs
  preserve confirmed refusals and unknown acquisition acknowledgements without
  source-body output, Core/workspace saves, probing or authority inference.
- Added a development-checkout agent quickstart with canonical English and
  explicitly marked Russian/Chinese prompt drafts, source/content provenance and
  a recorded owned local-demo rehearsal through plan, execution, offline reopen,
  fresh export and no-clobber refusal. Human-agent approval, translation review
  and release/published-package acceptance remain separate work.
- Added twelve owned web target scenarios using actual Git HEAD file exposure,
  read-only SQLite interpolation/parameterization and HTML insertion/escaping,
  with independent source oracles, fixed/decoy controls, no-follow redirect and
  bounded failure cleanup. Target tests prove mechanisms; detector accuracy
  remains tied to separate real-provider evidence.
- Added six owned filesystem-access target cases with actual temporary-file
  traversal, fixed containment before reads, real missing-file behavior and a
  documentation decoy. Explicit QUERY coordinates, bounded file and socket
  ownership and negative controls preserve current provider refusal; this
  target-only pack does not establish scanner path-traversal detection.
- Added a versioned owned plaintext reverse-proxy regression pack exercising
  installed Quick Scan against transparent, 403, 302, rewritten-status and timeout
  cases. Independent backend hit counts, original evidence, durable reopen and
  failure cleanup preserve frontend-only conclusions and current scope/privacy
  contracts. TLS and version-pinned CRS/ModSecurity profiles remain separate work.
- Added owned TLS negotiation regressions for real fatal-alert refusal, stalled
  ClientHello and HTTP-to-HTTPS redirect containment through installed Quick Scan.
  Original failure evidence, zero-contact denials, partial state and bounded
  teardown preserve current verification/authorization behavior. Successful TLS
  and certificate validation acceptance remain separate work.

#### Fixed

- Kept response and native-image SDK cleanup owned through repeated caller
  cancellation, without losing the first presentation failure or actual saved
  state. A terminal cancelled executor task no longer causes a non-yielding wait;
  actual timeout/output-limit/cancellation classifications survive safe custody,
  and contradictory terminal facts refuse before staging.

- Preserved distinct path/handle identity views in native policy controls and
  original journal readback, with binary framing and unchanged Linux guards.
  Controlled cancellation tests now surface early owner completion and settle
  both readiness and operation tasks instead of waiting indefinitely.

- Reused canonical artifact path/handle association for bounded native material
  reads while retaining each API's full physical mutation checks. Cross-platform
  protocol checks now account for Windows timestamp views without enabling native
  execution there or weakening Linux ownership and identity guards.
- Added an explicit draft-only parallel native protocol checkpoint across the
  existing Python/OS matrix so focused regressions precede the shared final gate.

- Preserve bounded completed-case diagnostics when a shared pytest invocation
  terminates before JUnit finalization. Partial records retain hashes, sanitized
  labels, durations and explicit incompleteness; they never replace acceptance
  evidence or change test deadlines, coverage, scheduling or retry behavior.
  A late bootstrap preserves startup measurement in each coverage worker.

- Reject Nuclei paths whose selected spelling changes in the provider URL
  pipeline, before invocation or finding normalization. Genuine-provider wire
  evidence exposed the mismatch; explicit fixture URL selection and negative
  preflight checks preserve exact scope without accepting decoded aliases.

- Enforced original Docker/Kubernetes byte limits before generic retained-evidence
  reads in both runtime import modes. Known custody binds its original profile
  and context before role classification; oversized blobs and incompatible
  same-digest/locator aliases are refused. Legacy custody, repair after lost
  acknowledgements and unrelated larger evidence remain compatible.

- Preserved native VERSION verification across distinct Windows path/handle stat
  views while retaining full unchanged-view identity, byte bounds and digest checks.

- Reject historical synthetic-image pairs that reuse one physical marker,
  including coherently rehashed captures with changed snapshot attributes.

- Preserved complementary page-provider loop-isolation and local-demo startup
  regressions, with active unit-network denial and subprocess phase diagnostics
  (Refs #40, #59).

- Reject test and suite budgets outside the supported 1–3600-second integer
  range before child startup or stale-report deletion, using fixed diagnostics
  rather than overflowing operating-system timer conversion.

- Separated the bounded whole-pytest invocation budget from individual test
  deadlines, keeping the 120-second per-test default and allowing a healthy
  expanded suite up to 600 seconds per invocation. Missing fresh JUnit evidence
  fails even when the child process exits zero; automatic retries remain disabled.

- Rejected malformed UTF-8 lens metadata and query text at construction/decoding,
  before clients attempt to emit machine-readable views.
- Preserved newer finding triage and detector metadata when an earlier attributed
  operator decision is retried; decision history survives workspace relocation.
- Rejected oversized integer finding confidence through the documented validation
  error boundary without numeric conversion overflow.
- Preserved awaited scan-job cleanup under concurrent forced cancellation and
  retained event-budget failure when a provider catches its notification error.
- Preserved terminal cancellation when cooperative provider cleanup finishes
  as the grace timer fires, without rescheduling an already finished job deadline.

- Preserved owned-process cleanup when an exited process group is already absent
  on macOS, while retaining denial for an inaccessible live group.
- Kept large boundary-test identifiers within Windows process-environment limits
  without weakening the tested payload sizes.
- Preserved canonical reachability model digests at exact size boundaries and
  rejected oversized projections before full model materialization.
- Preserved artifact path and handle identity across supported platforms and
  emitted synthetic worker results as exact LF bytes on Windows.
- Rejected literal Unicode controls before captured URL fragment handling while
  retaining exactly-once HTML5 character-reference interpretation.

- Kept report material paths out of interactive and native input history,
  preserving caller-owned entries and refusing unrecoverable native history gaps.
- Rejected invalid selected intelligence receipt byte limits, receiver timeouts
  and source pins/reference sizes before explicit original raw-record retrieval
  and SDK reparse. Existing bounded snapshot/receipt reads and original-source
  ownership and integrity verification remain required.

#### Changed

- Added a bounded owned-response protocol checkpoint to the existing four-platform
  matrix, including the changed native SDK cancellation boundary. Intermediate
  checks retain small deterministic parallel selections; complete final Linux CI
  requires actual installed SDK/CLI acquisition acceptance. Controller and validator
  checkpoints have separate writers, explicit interrupted-child resumption and
  source-bound terminal evidence without a platform-continuity guarantee.

- Deferred full development CI while implementation PRs are draft. Final readiness
  starts the integration gate; returning to draft cancels stale runs. Intermediate
  commits use small feature/regression selections, and approval/merge still needs
  actual full-job success for the final revision. Stable publication checks retain
  their existing boundary.

- Parallelized independent documentation test modules with bounded xdist workers
  while retaining branch coverage. Required tests and gate outcomes use deterministic
  code/fixtures without live LLM calls, service credentials or model judgments.

- Run the four required full development workflows at PR checkpoints without
  repeating them after a `develop` merge. Stable `master` checks and master-only
  documentation deployment remain unchanged.

- Limited browser-based documentation rendering to the protected-master publication
  gate. Pull requests retain static source, locale, link, package and build checks.

- Factored pure native image candidate construction with equivalent owner-verified
  graph/delta bytes, validation ordering and triage/replay behavior.
- Gave the Windows CI profile a bounded 900-second pytest invocation budget and
  20-minute job limit as the complete suite grew. The full developer check accepts
  only a suite-budget override; existing local and other-platform defaults,
  per-test deadlines, complete test selection and coverage requirements remain.

#### Security

- Isolated packaged native HTTP and closed-page workers from workspace Python
  imports. Actual governed regressions prove that workspace shadow packages do
  not execute and the original selected targets receive real requests. Current
  page launch validation is isolated-only; exact historical report interpretation
  remains read-only and preserves original invocation/digest metadata.

- Require a valid timezone-aware Trivy database update time and reject JSON
  integers exceeding decoder limits before accepting scan provenance.
- Reject control characters and the IPv4 limited-broadcast address in reviewed
  Nuclei targets, and fail closed on JSON integers exceeding decoder limits.
- New foundation APIs retain explicit workspace, scope and evidence boundaries.
  A query, model reference, job or adapter preparation does not grant authority
  to scan a target or broaden a previously approved execution plan.
- Verify full scope/policy/owner, exact destinations, impact and invocation at
  governed launch; preserve raw failure, cancellation and timeout outcomes.
- Reject forged or changed evidence/reference snapshots and stale/conflicting
  reachability proofs. Integrity checks do not authenticate an attestation author
  or prove physical reachability, exploitability or scanner accuracy.
- Native discovery uses explicit literal-IP endpoints, TLS 1.2 or later and finite
  request limits; it does not follow redirects or collect cookies or bodies.
- Bind artifact grants to full current scope, policy, consent, owner, selected
  content, executable and physical staging identities. Recheck authority after
  expensive verification and preserve actual raw execution/acceptance outcomes.
- Bind synthetic receipts to their original physical run and authorization
  window. Historical replay verifies evidence without issuing a new grant.
- Recheck synthetic SCAN and its original VERSION prerequisite at the same
  refreshed clock after authority lookup, denying launch or acceptance when only
  VERSION expires during that final lookup.
- Bound actual owning synthetic image record reads by their role before raw
  allocation, reject reused physical stage copies and refresh canonical paired
  authority after evidence/candidate checks before pure model application.
- Supplied HTML captures retain explicit owner verification and caller-attributed
  source association. Frontier interpretation grants no transport, browser or
  request execution authority and claims completeness only for its input profile.
- Bound report export reads and serialization by consumer quotas, rechecked
  saved input snapshots before publication and protected against physical-path
  aliases, foreign output files and interrupted publication acknowledgements.
- Keep owned localhost demo binding numeric, without an implicit host-dependent
  reverse DNS lookup before the explicitly approved discovery workflow starts.

### Patch 1 — v0.2.1 — 2026-10-09

#### Digest

- Refined the released Community Core and Shell documentation and refreshed
  development/publication dependencies. The API reference now starts in dark mode
  and exposes theme and language controls; the runtime capability boundary is unchanged.

#### Fixed

- Made the API reference dark by default, independent of operating-system theme,
  with a persistent light/dark choice and same-page English/Russian/Chinese navigation.
- Synchronized the hashed API documentation lock with mkdocstrings-python 2.0.9
  and added a regression check that rejects direct-requirement/lock drift.

#### Changed

- Updated development tooling to mypy 2.4.0 and Ruff 0.16.10, with locked
  ast-serialize 0.12.1 and librt 0.16.0 transitive dependencies.
- Updated SHA-pinned Pages upload/deploy actions to 5.0.0/5.0.1.
- Added completed/in-progress/planned roadmap markers and aligned release examples
  and public-site links with v0.2.1. Russian/Chinese API content retains explicit
  English fallback notices; no new runtime feature or approved translation is claimed.

### Patch 0 — v0.2.0 — 2026-10-08

#### Digest

- Completed the M1 Community Core and Shell foundation: interactive command
  discovery, local diagnostics, portable workspace/configuration and offline
  target/scope contracts. This pre-alpha also includes accepted Experimental
  execution, model, evidence and Nmap SDK foundations; M2/M3 remain in progress.

#### Added

- Added interactive shell entry, fuzzy completion, contextual help, command
  palette, reverse history search and local lens/view context.
- Added non-mutating `1337 doctor` and `1337 update [--json]` inspections.
- Added portable workspace creation/open/save, typed target registration,
  consent metadata and deterministic allow/deny/exclusion decisions.
- Added Experimental ToolAdapter and local Executor SDKs, immutable raw-evidence
  storage, Security Object Model persistence and an optional bounded Nmap adapter.
- Added deterministic web micro-targets, the attack-path mini lab, finite-oracle
  capability reports and an opt-in pinned Juice Shop regression pack.

#### Fixed

- Fixed parallel serial-test discovery and owned-process cleanup when lifecycle
  observers fail.
- Reconciled accepted `master` publications with `develop`, preserving the
  published project image route in the composed documentation artifact.

#### Changed

- Added process-isolated parallel testing, measured shell latency budgets,
  grouped dependency updates and completed-parent Feature reconciliation.
- Finalized package and lockfile metadata for the v0.2.0 pre-alpha release.

#### Documentation

- Added reproducible CLI, shell, workspace/scope API and isolated-lab quickstart
  examples, with explicit availability and authorization boundaries.
- Added the composed product-site/API-reference build, clean-wheel static API
  discovery, offline formula rendering, locale provenance, SPDX/source audits
  and Markdown table alignment checks.
- Published English API sources with explicitly marked English fallback content
  for Russian and Simplified Chinese routes; no approved API translation is claimed.

#### Security

- Scope membership and consent metadata do not issue execution authorization.
  Workspace/model references do not grant authority to tools or executors.
- The Nmap provider remains operator-supplied and optional. Test-backed examples
  use only repository-owned isolated targets or fixture-owned loopback sockets.
- Component inspection performs no installation, self-update or remote version
  check. Full TUI, native discovery, Quick Scan and AI/MCP workflows remain roadmap work.

## Minor 0.1

### Patch 8 — v0.1.8 — 2026-09-10

#### Digest

- Established the first public pre-alpha baseline: the completed M0 engineering
  foundation plus early M1 Command Registry and functional-test harness work.

#### Added

- Added machine-readable functional scenario contracts and a pytest-owned
  Docker Compose lifecycle for the repository-owned `web-safe` target.
- Added deterministic raw lifecycle evidence and a container-backed health
  contract test on Linux CI.
- Added functional-testing guidance and ADR 0007 for the harness boundary.

#### Documentation

- Added the public product vision, AI-agent discovery reference, compact machine
  summary, and ADR 0008 for the model-neutral cyber execution/state/evidence
  platform boundary.

#### Security

- Functional targets remain repository-owned and isolated. The first
  container-backed scenario runs only where Linux container capability is
  available; unsupported runners skip it explicitly.

### Patch 7 — v0.1.7 — 2026-09-09

#### Digest

- Added the M1 centralized Command Registry foundation for issue #16.

#### Added

- Added immutable command descriptors with canonical names, aliases, usage,
  summaries, and declared capability identifiers.
- Added deterministic command resolution, prefix completion, and search APIs
  for future shell, command-palette, documentation, and agent consumers.

#### Changed

- Bootstrap CLI help is now rendered from the Command Registry and exposes
  only the currently implemented `help` and `--version` commands.

### Patch 6 — v0.1.6 — 2026-09-08

#### Digest

- Added the isolated M0 synthetic security lab skeleton for issue #11.

#### Added

- Added the repository-owned safe web target, internal Docker network, and
  stable target-family locations for future lab packs.
- Added CI lifecycle and health-contract validation for the safe target.
- Added an architecture decision record for synthetic-lab isolation.

#### Security

- Lab services are unprivileged, read-only, capability-restricted, internal-only
  containers with no published host ports; M0 adds no vulnerable application or
  authorization beyond this repository-owned lab.

### Patch 5 — v0.1.5 — 2026-09-08

#### Digest

- Added the container-first development and quality baseline for issue #10.

#### Added

- Added the repository-owned Dockerfile, Compose services, and container
  development guidance for an interactive workbench and one-shot quality gate.
- Added CI validation of the Compose configuration, image build, and in-container
  `1337-dev check` execution.
- Added an architecture decision record for the M0 container boundary.
- Clarified the public README around the needs of security practitioners and
  security leaders, without presenting planned scanner capabilities as shipped.
- Added ADRs for the intelligence-first workbench, CLI-primary interaction
  model, and AI-neutral 1337Scope direction.

#### Security

- Container conventions use an unprivileged runtime user, a locked dependency
  environment, and repository-local inputs only; they do not authorize remote
  targets, privileged execution, secrets, or host networking.

### Patch 4 — v0.1.4 — 2026-09-08

#### Digest

- Established the canonical fast unit-test baseline for issue #91.

#### Added

- Added `1337-dev unit` as the deterministic fast feedback entry point for
  `tests/unit` with mandatory per-module coverage validation.
- Added an automatic unit-test isolation guard and a self-test that prove real
  network connections fail closed.

#### Changed

- Plain `pytest` now defaults to `tests/unit`; `1337-dev test` explicitly runs
  every test layer and remains part of the full `1337-dev check` gate.

#### Security

- Unit tests cannot silently reach network or external service sockets, while
  every production module must still exceed 80% combined statement/branch
  coverage in the fast lane.

### Patch 3 — v0.1.3 — 2026-09-08

#### Digest

- Completed the deterministic developer-command entry point for issue #9.

#### Added

- Added `1337-dev setup` for repeatable locked development-environment
  synchronization through the pinned `uv` tool.
- Added a typed command-step registry that describes Python and external-tool
  invocations from one source.

#### Fixed

- Developer-command execution now reports missing external tools explicitly
  and preserves fail-closed exit-code behavior across platforms.

#### Security

- The setup path resolves `uv` without a shell and retains the existing bounded
  timeout and argument-array execution contract.

### Patch 2 — v0.1.2 — 2026-09-08

#### Digest

- Made the Python bootstrap installable and established reproducible developer quality gates for issue #8.

#### Added

- Installed `1337` help/version and `1337-dev` quality-command entry points.
- Pinned build/development tools, a hashed dependency lock, and a packaging architecture decision.
- Strict type checks, branch coverage, and an executable per-module coverage gate requiring more than 80%.
- Failure-path unit tests, public manifest contract tests, and clean wheel-installation integration tests.

#### Fixed

- Explicit package selection now builds `fuzzy1337` from the `1337` distribution.
- Developer command descriptions and execution now share one registry; the full gate runs every declared check.
- Development commands no longer advertise a formatter outside the approved house-style contract.

#### Security

- Missing coverage reports/modules, invalid measurement data, and undocumented exclusions fail the quality gate.
- Developer subprocesses use argument arrays, bounded execution, and explicit failure propagation.

### Patch 1 — v0.1.1 — 2026-09-07

#### Digest

- Completed the M0 governance baseline for branch/release handling and public extension compatibility.
- Added a versioned machine-readable extension manifest contract without exposing implementation-private boundaries.

#### Added

- Canonical branch/release workflow covering protected branches, normal development, release branches, deterministic SemVer tags, hotfixes, and back-merges.
- Public Compatibility Contract v1 with Stable/Experimental/Internal surfaces, schema-version rules, deprecation policy, and extension-consumer requirements.
- JSON Schema Draft 2020-12 extension manifest v1 plus a validating public example.

#### Changed

- README development references now link the release workflow, compatibility policy, and machine-readable public contracts.

#### Security

- Unsupported security-sensitive contract versions are required to fail closed rather than be guessed or silently downgraded.
- Public extension manifests explicitly exclude secrets, credentials, license material, and machine-local absolute paths.

### Patch 0 — v0.1.0 — 2026-09-07

#### Digest

- Established the initial public Community repository identity for 1337 Security Workbench by Fuzzy Technologies.
- Added the first repository-level development, agent, security, language, Git, and changelog contracts before implementation work begins.

#### Added

- Root `AGENTS.md` as the mandatory entry point for AI agents and automation.
- Root `DEVELOPMENT_PROTOCOL.md` with the initial Python house style, branch/review flow, test discipline, evidence rules, and strict documentation contract.
- Minimal project README, security-reporting policy, ignore rules, and agent prompts.

#### Security

- Default automated security testing is limited to repository-defined synthetic/local targets unless the owner explicitly authorizes another target for the specific task.
- Secrets, unrelated local data, sibling repositories, and out-of-scope filesystem locations are excluded from agent scope.
