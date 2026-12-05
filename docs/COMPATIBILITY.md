# Public Compatibility Contract

This document defines the public compatibility boundary for **1337 Security Workbench by Fuzzy Technologies**.

The goal is simple: extensions should be able to depend on explicit public contracts without depending on repository internals, implementation layout, or confidential code.

## Contract version

This policy is **Compatibility Contract v1**.

Repository releases use Semantic Versioning. Individual machine-readable contract families also carry their own schema version so a schema can evolve independently from the repository release number.

## Stability classes

| Stability class  | Meaning                                                               | Compatibility promise                                              |
| ---------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------ |
| **Stable**       | Explicitly documented public contract intended for external consumers | Breaking changes require the version transition defined below      |
| **Experimental** | Publicly visible preview surface that is still being designed         | May change between releases; changes must be documented            |
| **Internal**     | Implementation detail not declared as public                          | No compatibility promise; external consumers must not depend on it |

A surface is **not** Stable merely because it is importable, visible in source, reachable over HTTP, or present in a serialized file. Stability must be declared by public documentation or a versioned schema/SDK contract.

## Public contract boundaries

The following areas are the intended extension boundaries as they are introduced:

| Boundary                   | Public when                                                         | Not a public guarantee                                             |
| -------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------ |
| Machine-readable contracts | Versioned schema is published under `contracts/`                    | Unversioned internal JSON/YAML/state                               |
| Python/API SDK             | Symbol is explicitly documented as public SDK surface               | Arbitrary internal modules, classes, helpers, or import paths      |
| Tool adapters              | Adapter interface/schema is published as a versioned contract       | Executor internals or third-party tool implementation details      |
| CLI                        | Command/option behavior is documented as a stable CLI contract      | Human-oriented formatting, spacing, colors, or incidental log text |
| REST/OpenAPI               | Endpoint/schema is included in a versioned public API specification | Internal routes, debug endpoints, or undocumented fields           |
| Evidence/finding formats   | A versioned schema is published                                     | Temporary runtime/cache/storage representation                     |
| Extension manifest         | Validates against `contracts/extension-manifest.schema.json`        | Extra undeclared fields or implementation-specific metadata        |

The M0 repository does **not** freeze a Python import namespace before packaging is implemented. Future packaging work may choose the concrete import/package names, but once a symbol is declared Stable it must follow this compatibility policy.

`fuzzy1337.workspace` is an Experimental Python SDK namespace and persisted
workspace document at schema version `1`. ADR 0019 and `docs/WORKSPACES.md`
define its portable metadata, reference, and cooperating-writer lifecycle contract.

`fuzzy1337.jobs` is an Experimental Python library at contract version `1`.
ADR 0026 defines its typed, bounded subsystem contract.
The interface grants no authority beyond an explicitly approved scope/policy.

`fuzzy1337.quickscan` and the workspace/scope/scan product commands are Experimental
at contract version `1`. ADR 0037 and `docs/QUICK_SCAN.md` define explicit consent,
SAFE-only capability opt-in, bounded streaming, terminal JSON/exit statuses and
durable model/evidence reopening. SDK workflow composition grants no authority.

The first-party `owned-plaintext-proxy.v1` profile described in
[`docs/PROXY_REGRESSION.md`](PROXY_REGRESSION.md) is Internal test coverage of this
unchanged Quick Scan contract. Its versioned fixture oracle and independently
counted backend requests are test-only facts, not public evidence fields,
execution grants or reachability claims. It introduces no scanner proxy option,
transport change, TLS trust behavior or third-party WAF compatibility promise.

`fuzzy1337.scope` is an Experimental Python library and persisted scope schema
at version `1`. ADR 0022 and `docs/SCOPE.md` define typed target identity,
explicit consent metadata, offline membership, and portable scope persistence.
Scope membership does not issue invocation-bound execution authorization.

`fuzzy1337.requests` is an Experimental Python library at contract version `1`.
ADR 0028 defines its typed, bounded subsystem contract.
The interface grants no authority beyond an explicitly approved scope/policy.

`fuzzy1337.openapi` is an Experimental offline Python importer at contract version
`1`. ADR 0038 defines bounded structural OpenAPI/Swagger JSON import and projection
into existing request/model contracts. It generates no concrete values or traffic.
ADR 0061 adds explicit `document_format="yaml"` through the optional
`1337[openapi-yaml]` parser extra. The restricted JSON-compatible event profile
preserves exact original source-byte identity and existing JSON defaults; it
rejects aliases, unsafe tags, duplicate/non-string keys and resource excess.
`fuzzy1337.openapi_yaml` remains an Internal decoder behind these import APIs.

The Experimental version-one `api import openapi-json` console/shell command
adds original-file custody under ADR 0089. It imports all operations within the
existing JSON SDK profile and requires concrete endpoint paths with current exact
scope membership, explicit independent owner revisions and original-file read
consent. A separate one-MiB original evidence profile binds the exact optional
base context and complete per-endpoint operation collections. Known-original
replay preserves that context across relocation; unknown manifests cannot adopt
custody. Incompatible occupied API collections are refused. Independent storage
acknowledgements preserve truthful partial/unknown outcomes. The SDK's broader
structural and YAML defaults are unchanged. `fuzzy1337.openapi_commands` and the
shared product admission helpers remain Internal and confer no supported SDK,
network, authentication, target-registration or execution contract.

`fuzzy1337.mcp_inventory` is an Experimental SDK for bounded
version-one MCP declarations. [ADR 0158](adr/0158-owned-offline-mcp-inventory.md)
and [MCP inventory](MCP_INVENTORY.md) define declared section states, canonical
shared model identities, historical snapshots and redacted evidence. The
public offline entry points are `ParseMcpInventory` and `ImportMcpInventory`.
`CollectAndImportMcpMetadata` retains the freshly normalized result of an
approved HTTP collection through the same owners. `McpInventoryImport` is
the acknowledged import result for either receipt profile.

`fuzzy1337.api_request_generation` is an Experimental offline Python producer at
generation profile version `1`. ADR 0042 and `docs/API_REQUEST_GENERATION.md` define
the exact anonymous synthetic schema/serialization subset, original-source
validation, bounded ephemeral previews and existing actual-target scope handoff.
It grants no scope, method, authentication or execution permission.
Generation accepts the same explicit JSON/YAML selection as its original import;
the source, operation and resolution context must still agree exactly.

`fuzzy1337.structured_mutations` is an Experimental offline Python producer at
JSON mutation profile version `1`. ADR 0084 and `docs/STRUCTURED_MUTATIONS.md`
define bounded scalar and explicitly selected JSON-in-string transformations,
complete seed/path/content attribution and independent-reference replay.
ADR 0085 adds explicit canonical standard Base64 JSON selection at encoding
version `base64-json-v1`. The default encoding is omitted from metadata, preserving
existing selection shapes, deterministic order and references.
Public preparation and replay use the existing request template; they grant no
schema-validity, source-authenticity, persistence or execution guarantee. Direct
record constructors and decoding/rendering helpers remain Internal.

`fuzzy1337.graphql_import` is an Experimental offline Python profile at version
`1`. ADR 0065 and `docs/GRAPHQL_IMPORT.md` define explicit owned introspection
import, source-bound typed operation metadata and bounded query/mutation previews
using unchanged request/model/scope contracts. Subscriptions remain descriptive;
unsupported synthesis is refused. Import or preparation grants no execution,
authentication or permission to send introspection or mutation requests.

The Experimental contract-version-one `api import graphql-introspection` CLI and
foreground shell command compose that unchanged SDK with existing workspace,
scope, evidence and model owners under ADR 0081. Import requires an explicit
concrete query-free endpoint, current exact scope membership, run and independent
model/workspace revisions. Original-file selection requires explicit read actor/
consent references and a stable physical singly linked file within 512 KiB.
Original evidence is retained unredacted, including rejected normalization input;
terminal summaries omit source bodies, physical paths and rejected argument values.
Retained selection requires the exact original manifest and already known
`api-import-source` custody with unchanged endpoint/run/scope; a matching source
digest alone cannot establish that custody. An occupied Endpoint admits only
exactly matching complete `request_templates` and `graphql_import` collections;
partial/incompatible collections fail before model write. Independent acquisition,
model and workspace acknowledgements preserve confirmed partial commits and
unknown outcomes without promising rollback or a cross-store transaction.
No scope registration, request preview, introspection fetch, HTTP/native execution,
Finding or execution grant is produced. All `fuzzy1337.api_commands` classes,
methods, functions and helpers, including `ApiParser` and `RunApiCommands`, remain
Internal implementation surfaces and do not establish a supported Python SDK.

`fuzzy1337.captured_web` is an Experimental offline Python consumer at frontier
profile version `1`. ADR 0050 and `docs/CAPTURED_WEB.md` define owner-verified
explicit HTML artifacts, caller-associated sources, bounded lexical anchor
interpretation, exact per-URL scope preparation, deterministic partial frontiers
and pure existing request/model projection. Source hashes authenticate neither
transport nor collector; the consumer grants no browser/network execution authority.

`fuzzy1337.adapters.page_capture` and `fuzzy1337.page_capture` are Experimental
at page-capture profile version `1`. ADR 0052 and `docs/LOCAL_PAGE_CAPTURE.md`
define one governed anonymous GET to an explicitly owned canonical loopback URL,
admitting only the exact closed non-secret HTML fixture. Actual owner-verified
evidence feeds the existing captured-web frontier and one durable model Save.

ADR 0090 adds explicit `PageRenderer.PLAYWRIGHT_OFFLINE` selection with
`BrowserPageCaptureLimits` and the separate SAFE `http.synthetic-page-browser`
permission. The optional Linux-only renderer uses accepted descendant ownership,
one unchanged native acquisition and offline rendering of a verified closed body.
Native defaults remain exact. `fuzzy1337.adapters.browser_page` and
`fuzzy1337.browser_page_worker` are Internal; the distinct report binds actual
pinned versions and finite DOM measurements. See `docs/BROWSER_PAGE_CAPTURE.md`.

`fuzzy1337.web_traversal` is an additive Experimental controller under ADR 0062.
It traverses only four explicitly selected reviewed owned pages, with bounded
concurrent acquisitions and deterministic commit order through the existing
page-capture governor. Per-launch and pre-Save consent/scope remain current;
discovered links grant no authority and redirects are refused. The closed record
schema adds exact catalog cases while preserving the original page's grammar.
Its internal ordering hook and retained-frontier result do not enable arbitrary
HTTP crawling, browser execution or native security checks.
NativeHTTP version 1 remains a separate capability. The packaged
`fuzzy1337.page_capture_worker` is Internal; its schema-1 flat record is verified
by the parent and does not grant caller-selected crawling or browser execution.

ADR 0087 hardens current native HTTP and closed page preparation to isolated
`python -I -m` imports without changing provider versions or worker record shapes.
Exact historical non-isolated adapter reports remain accepted only by pure
normalization, with original invocation/digest unchanged. Current page-provider
launch validation remains isolated-only; legacy report acceptance supplies no
grant, launch path or authenticated historical worker identity.

`fuzzy1337.adapters` is the first explicitly documented Python SDK namespace. ADR
0014 declares it Experimental at contract version `1`; other import paths remain
internal unless this document explicitly states otherwise.

Its nested invocation/report/result records require typed SDK members before
construction succeeds. Valid tuple, list and ordered iterator collections retain
their original serialized version-one shape and ordering. Mutable mappings and
duck records cannot stand in for nested request, report, execution, evidence or
normalized-output contracts. The invocation/report/result envelopes and nested
members require exact concrete SDK classes; subclasses, including frozen dataclasses,
now raise `ValueError` because additional fields could change serialized meaning.
DTO subclassing is not a supported version-one extension point. Provider extensions
use immutable attributes and the `ToolAdapter` protocol. Ordinary concrete SDK calls
keep their fields and values; the SDK does not deserialize arbitrary JSON into
records or grant source trust.

`fuzzy1337.lenses` is an Experimental Python library at contract version `1`.
ADR 0029 defines its typed, bounded subsystem contract.
The interface grants no authority beyond an explicitly approved scope/policy.

`fuzzy1337.model` is an Experimental Python library and persisted model schema
at version `1`. ADR 0023 and `docs/SECURITY_MODEL.md` define deterministic object
identity, attributable updates, typed relations, observations, incremental deltas,
and portable model persistence. Scope/target references do not grant authority.
Before publication, the same strict decoder as `Open` validates the final
serialized bytes within the existing limit. The store writes exactly those bytes
and returns their decoded snapshot. Compatible inherited Python representations
remain usable; unsupported wire shapes fail before writer locking. Python
subclass fields do not establish new persisted domain semantics.

`fuzzy1337.robotics_inventory` provides Experimental constructors over existing
Asset, Relation and ModelProvenance records. The
[Robotics/CPS inventory profile v1](ROBOTICS_INVENTORY.md) defines the role
and direction vocabulary. The version-one shared model and lens schemas accept
the additional typed publication, subscription and declaration values listed
in the profile. Earlier readers reject unfamiliar relation enum values.
The shared model requires distinct endpoints and evidence for `deployed-on`
and the additional relation kinds. The existing constructor signatures,
canonical key layout and wire values keep their established semantics.

`fuzzy1337.firmware_inventory` is an Experimental offline Python SDK with a
version-one source profile. [Firmware inventory](FIRMWARE_INVENTORY.md) defines
the exact metadata fields, shared Asset and edge identities, source evidence
verification, collision checks and replay behavior.

`fuzzy1337.reachability` is an Experimental offline Python library at profile `1`.
ADR 0047 and `docs/REACHABILITY.md` define exact current-basis source-attestation
verification, explicit existing transition projection and bounded deterministic
candidate search. Hop/path labels preserve source estimates; they grant no
execution authority or independent end-to-end network/exploit confirmation.

`fuzzy1337.path_analysis` adds an Experimental offline Python profile `1` without
changing the reachability or model contracts. ADR 0066 and `docs/PATH_ANALYSIS.md`
define returned-candidate participation/removal counts, separate bounded selected
graph cut verification, and explicit lossless presentation groups. Unknown or
truncated results remain explicit; structural leverage grants no execution or
remediation-efficacy claim.

`1337 paths analyze` is an Experimental read-only product profile at version `1`,
defined by ADR 0083 and `docs/PATHS_ANALYSIS.md`. Exact full saved-model revision/
snapshot pins, one explicit source/target, caller-selected original transitions,
original assessment manifests or explicit `--no-assessments`, context/scope,
analysis clock, freshness and finite search/cut budgets are mandatory. The existing
512-eligible-object ceiling applies to the entire saved model before proof I/O;
no implicit partition or graph/source discovery bypasses it. Selected original
typed identity/profile/context, support joins and physical byte/link bounds are
preflighted before their raw reads, then unchanged reachability and path owners
construct admitted inputs and actual analysis results. UNKNOWN reasons retain original
declared estimates without effective confidence. Bounded schema-one explanations
keep returned-path counts, single-removal structural counts and independent
search/cut completeness separate; they establish no score, aggregate probability,
physical reachability or mitigation efficacy. Foreground shell context supplies
no missing input or authority and protected history retains only the namespace.
All `fuzzy1337.path_commands` classes, functions and helpers, including
`PathParser` and `RunPathCommands`, are Internal implementation surfaces, not a
supported Python SDK. The product command acquires nothing, writes no Core/model/
workspace/evidence or hidden output, and grants no target, network or execution
authority. Existing SDKs, schemas and grouping/source-support boundaries are
unchanged; original retained replay survives complete-workspace relocation.

`fuzzy1337.business_events` adds an Experimental offline Python profile `1` over
the unchanged Core model schema. ADR 0071 and `docs/BUSINESS_EVENTS.md` define
verified owner-declared unacceptable outcomes, explicit ordinary critical Assets,
attributed descriptive memberships and existing technical-path explanations.
Declarations remain scenarios: no incident, financial score, aggregate confidence
or execution authority is inferred. Identity retains the original definition
manifest; exact replay is idempotent, and bounded query limitations remain explicit.

Experimental schema-one `business inspect` exposes one already retained
declaration through explicit original-manifest, scope-attribution and complete
model pins. It reuses the owning definition reader and pure idempotent
application, verifies selected provenance evidence and returns existing
canonical model/manifest record shapes. Refusals disclose no partial records.
The interface writes no storage and retains declared-unacceptable-outcome
semantics without computing priority or technical paths. All
`fuzzy1337.business_commands` helpers remain Internal; no supported Python SDK
or Core/schema revision is introduced. See ADR 0071 and `docs/BUSINESS_EVENTS.md`.

`fuzzy1337.findings` is an Experimental Python library at contract version `1`.
ADR 0027 defines its typed, bounded subsystem contract.
The interface grants no authority beyond an explicitly approved scope/policy.

`fuzzy1337.retained_report_ci` is an Internal packaged owner for the opt-in
GitLab/GitHub saved-report examples. It consumes existing `report export`
contracts and adds no supported Python SDK, console entry point, report schema,
finding threshold or remote connector. Its platform bootstraps require the
corresponding approved installed wheel; repository write authority is not needed.

`fuzzy1337.reporting` and `fuzzy1337.report_formats` are Experimental libraries.

`fuzzy1337.ci_gate` and the `1337 ci scan` command add an Experimental
selected-profile finding predicate under ADR 0075. Required caller selections
and a count limit apply only to original verified current-run configuration
detections in the exact saved snapshot. Explicit unassessed-completeness
acknowledgement, source/run proof and current acceptance are mandatory. Three
report exports share the same snapshot pin and retain partial-publication truth.
No severity ranking, aggregate risk, reachable-risk criterion, native execution
grant or Core schema change is introduced. `fuzzy1337.ci_commands` is Internal.

The version-one `synthetic-image` CI profile extends the same explicit predicate
with original separate VERSION/SCAN captures, six immutable execution acquisitions,
exact source-derived saved inventory/detections and fresh paired acceptance.
`EvaluateImageCriterion` is an additive Experimental `fuzzy1337.ci_gate` surface.
The original JSON export's complete model pin and published-payload digest remain
distinct. Full reports preserve triage and historical/unrelated findings; only
current original SCAN detections enter the criterion. The Internal image summary
adds an optional trailing typed capture tuple in memory; prior positional fields
and detached JSON/operation summaries remain compatible. Cross-profile input and
SAFE approval options are refused before execution. Completeness stays
`not-assessed`; no native execution, scoring, reachability or Core change is added.

The report libraries retain their existing contracts:
ADR 0039 and `docs/REPORTING.md` define report projection schema `1`, SARIF `2.1.0`,
and a version-1 JUnit adapter. Reports preserve canonical state and do not imply
scanner completeness, authorization, verified bytes, or compliance. Pure reports
remain byte-unverified; verification requires the explicit owned evidence boundary.

ADR 0121 improves HTML presentation without changing saved report schema 1 or
JSON/SARIF/JUnit serialization. ADR 0122 defines an Experimental pure
`fuzzy1337.assessments` presentation profile: an explicit numeric CVSS base score
is interpreted through pinned FuzzyRoutines 2.1.0's five-level UFS. Original
scores, conventional Finding severity and triage remain independent. Missing
input stays unknown; memberships are neither probabilities nor action priorities.
The output retains library, scale and rule versions. See `docs/FUZZY_ASSESSMENTS.md`.

The `report export` product command and schema-v1
`contracts/report-export-result.schema.json` are Experimental. ADR 0049 and
`docs/REPORT_EXPORT.md` define explicit saved-workspace reading, consumer quotas,
no-clobber output and terminal publication truth. Export success never establishes
scan completeness or upgrades failed source execution. `fuzzy1337.report_commands`
is Internal CLI implementation and adds no public authoritative store.

ADR 0077 adds explicit `html` and `junit` product export selections alongside
JSON/SARIF over the same verified saved snapshot. The schema-1 command outcome
format enum grows additively; accepted renderers, source failure/triage semantics,
quotas and publication truth remain unchanged. A successfully published JUnit
report may contain failure cases; export success is not a finding or CI gate.

`fuzzy1337.evidence` is an Experimental local storage API and manifest schema
at version `1`. ADR 0020 defines immutable content/provenance identities;
[`docs/EVIDENCE.md`](EVIDENCE.md) defines the supported API and integrity/storage
failure semantics. Other evidence helpers remain Internal.

`fuzzy1337.adapters.trivy` is an Experimental optional adapter at version `1`.
ADR 0032 and `docs/TRIVY_ADAPTER.md` define offline finite archive invocations,
bounded version/DB observation, verified JSON and executor failure preservation.
The external tool/cache are operator supplied; daemon/registry targets are deferred.

`fuzzy1337.adapters.nmap` is an Experimental optional adapter at version `1`.
ADR 0024 and `docs/NMAP_ADAPTER.md` define finite invocation profiles, bounded
health, verified XML normalization, and preservation of executor/evidence facts.
Nmap is supplied by the operator; this adapter never grants execution authority.

ADR 0092 adds Experimental `fuzzy1337.portscan` and the `scan ports` product
selection. Schema-one plans and terminal summaries compose the existing finite
TCP-connect adapter, explicit STANDARD policy/confirmation, original custody
and canonical Host/Port/Service owners. Existing adapter argv/profiles remain
unchanged; grouped/omitted ports remain unassessed individually. No service
probe, arbitrary flags or automatic permission is added.

ADR 0111 adds the separate Experimental `raw plan|run|replay` console and shell
interface at `raw-nmap.v1`, with one literal IP and explicit finite TCP ports.
Only native Nmap TCP connect and light service discovery are admitted. Original
native token order, argv digest, bounded stdout/stderr, exit status and source
provenance remain separate from wrapper usage, denial, failure and cancellation
outcomes. A literal `--` protects native arguments from wrapper option parsing.
Existing adapter and `scan ports` profiles are unchanged.

`RawNmapSelection`, `SelectRawNmap` and `RawNmapAdapter` in `fuzzy1337.raw_cli`
are Experimental SDK interfaces; other selection/parser helpers remain Internal.
`PlanRawCli`, `RunRawCli`, `ReplayRawCli`, `RawCliPlan` and `RawCliSummary` in
`fuzzy1337.raw_cli_workflow` are Experimental. Planning checks current scope and
policy before bounded local health/version metadata; that observation grants no
target authority or original version-probe stream custody. Execution requires
fresh current authority and separate confirmation of the exact native intent.

The schema-one `raw-cli-receipt` and original stdout/stderr retain actual
invocation, execution and context without changing global evidence/model
schemas. Historical replay verifies attached original records after relocation
without a current policy reader, executable, network request or Save. Failed or
partial native XML cannot create positive model facts; grouped counts never
invent individual ports, and discovery does not become a vulnerability Finding.
Model/workspace saves retain separate one-attempt acknowledgement truth; native
status is returned only after complete custody and required persistence.
`RawCliWorkflow`, `ReadRawRecord`, other workflow helpers and all of
`fuzzy1337.raw_commands` remain Internal implementations, rather than extension
or execution-authority interfaces. Unknown flags, scripts, credentials, shell
commands and caller environment/output paths remain outside the closed matrix.
See [governed native Nmap CLI](RAW_CLI.md) for exact grammar and status meanings.

`fuzzy1337.adapters.nuclei` is an Experimental Python library at contract version `1`.
ADR 0030 defines its typed, bounded subsystem contract.
The interface grants no authority beyond an explicitly approved scope/policy.
The exact-URL profile rejects paths whose spelling the reviewed provider would
change, including encoded aliases, nested escapes and unsupported non-ASCII
paths. This tightens preparation and report validation without silently changing
an approved destination; see `docs/NUCLEI_ADAPTER.md` for the pinned wire evidence.

`fuzzy1337.nucleiscan` and `1337 scan nuclei` are Experimental at workflow schema
version `1`. ADR 0055 and `docs/NUCLEI_WORKFLOW.md` define operator-supplied reviewed
material, explicit STANDARD permission, exact-plan confirmation, fresh governed
launch and final acceptance, canonical Finding ingestion and durable reopening.
`NucleiAuthorityDeniedError` distinguishes operator denial from filesystem access
failures. Native authority-only host records require exact URL/scheme/port agreement;
their decoded context URL/path must match the approved input's derived representation,
while `matched-at` keeps exact provider-stable URL validation. Existing full-URL
records remain supported. Genuine pinned Nuclei 3.4.10 acceptance
uses a pytest-owned loopback target; the provider remains optional.

`fuzzy1337.native_web`, `fuzzy1337.adapters.native_web` and
`1337 scan web --check git-head-exposure` are Experimental at version `1`.
ADR 0086 defines one explicitly selected first-party Git HEAD response check with
STANDARD exact-plan confirmation and the existing policy/executor/job/evidence/
Finding owners. `fuzzy1337.native_web_worker` is Internal. Existing status-only
discovery and closed HTML acquisition shapes are unchanged. Retained original
worker reports bind the observed predicate; absent transient response bodies
cannot be independently re-evaluated during replay. See
[Native web checks](NATIVE_WEB_CHECKS.md).

ADR 0088 adds Experimental `native.file-canary-disclosure` through SDK `check_id`
and CLI `--check file-canary-disclosure`. Its separate capability and closed
profile accept only the owned literal-loopback fixture paths and three exact
query values. Dedicated scope allow/exclude canary flags retain generic URL query
refusal. Existing Git defaults, invocation arguments and original report fields
remain unchanged. The canary report additionally binds its anonymous request
template and query injection references; response bodies remain transient.

ADR 0103 adds Experimental `native.prometheus-exposition` and explicit CLI
`--check prometheus-exposition` at profile version `1`. Its distinct capability
uses the existing STANDARD exact-plan/current-authority workflow. Only this
profile supports bounded length, chunked and EOF response framing, with a 256 KiB
transient body limit. `fuzzy1337.adapters.prometheus_exposition` is Internal.
A LOW descriptive Finding records supported anonymous Prometheus exposition;
it does not establish exploitability or intended privacy. Original metadata/hash
records preserve predicate provenance without a retained response body. Git and
canary defaults, framing limits and schema-one records remain unchanged.

`fuzzy1337.executors` is an Experimental Python SDK namespace at executor
contract version `1`. ADR 0015 defines its governed local execution boundary.
ADR 0091 adds the explicit Linux-only `own_descendants=False` execution keyword
to local and governed executors. Existing request serialization, default process
launch and terminal result shapes remain compatible. The opt-in requires a
verified private supervisor receipt and bounded descendant reaping before
completion; unavailable ownership or cleanup remains `LocalExecutionError`.

`fuzzy1337.journeys` is an Experimental Python library and standalone scenario
schema at version `1`. ADR 0034 and `docs/JOURNEYS.md` define immutable finite
browser/API declarations and offline preparation against existing exact targets
and scope records. Preparation issues no invocation-bound execution authorization.

`fuzzy1337.standards_mapping` is an Experimental Python library and offline
mapping-pack schema at version `1`. Proposed ADR 0035 and `docs/STANDARDS_MAPPING.md`
define exact upstream identities, source provenance, review-bound content
references, and explicit finding associations. Candidate mappings never establish
control fulfillment, certification, or Evidence integrity.

Reviewed baseline pack revision `0.2.0` adds six approved exact-content relations
and seven pinned primary-source artifacts within unchanged schema `1`. ADR 0063
and `docs/STANDARDS_MAPPING_BASELINE.md` define the recorded content decisions,
selected historical versions, and advisory contextual relations. Typed finding
bindings validate the existing Finding projection without changing model identity
or triage; the original candidate baseline remains compatible.

`fuzzy1337.policy` is an Experimental Python library at contract version `1`.
ADR 0025 defines its typed, bounded subsystem contract.
The interface grants no authority beyond an explicitly approved scope/policy.

`fuzzy1337.native_image_capture` is an Internal bounded original VERSION/SCAN
custody producer under ADR 0058. Exact caller-issued execution authorization,
explicit selected reads, unchanged material facts and original receipt provenance
remain required. Observed provider version is separate from the original
unobserved VERSION invocation. The legacy importer is unchanged; native IMAGE
product authorization remains separate. The producer performs no model save.

`fuzzy1337.native_image_admission` is an Internal original-pair consumer under
ADR 0067. Six immutable owning manifests, original receipts, exact executed
requests and full VERSION prerequisite association precede canonical native
image/package/Finding interpretation. Existing model schema, provider-independent
identities and Finding triage remain unchanged. Legacy executionless VERSION
health ingestion and the isolated synthetic image family retain their existing
contracts. Admission proposes an in-memory transition; the caller owns model CAS
and workspace saves. Historical replay opens retained evidence without old
selected material or current execution authority. Native SDK execution grants
and the native CLI/job workflow remain separate work.

`fuzzy1337.images` is an Experimental offline interpretation library at contract
version `1`. ADR 0040 and `docs/IMAGES.md` define ASSET-based image/package identities,
verified native/SBOM imports and canonical Finding correlation without changing
the existing model schema or granting execution authority.
`TrivyCandidates` and `SyntheticTrivyCandidates` remain Internal pure helpers.
The synthetic helper has a fixed fixture namespace and does not admit evidence,
apply a model transition, grant execution or change native import behavior.

`fuzzy1337.docker_inventory` is an Experimental owned offline Docker container
inspect input profile at contract version `1`, defined by ADR 0070 and
`docs/DOCKER_INVENTORY.md`. It requires exact owning raw evidence attribution and
an existing explicit literal HOST. Host-scoped container/network/service/resource
facts reuse canonical model types and image config identity without a schema
change. Missing facts remain unknown; direct configured-condition findings
preserve operator triage and never confirm physical access or exploitability.
Associations remain UNKNOWN reachability inputs without separate admitted claims.
The importer returns one in-memory transition and grants no live daemon/network
authority. Other helpers remain Internal; daemon discovery and physical runtime
acceptance remain separate.

`runtime import docker-inspect` and `runtime import kubernetes-list` are the two
closed Experimental owned offline product profiles at contract version `1`,
defined by ADRs 0078/0079 and `docs/RUNTIME_IMPORT.md`. Docker requires explicit
`--host` with an existing literal HOST; Kubernetes requires explicit `--cluster`
with an existing declared cluster ASSET and matching literal cluster identity.
Both require local scope and exact model/workspace revision bases before source
reads, without default anchors or execution grants. New-file selection requires
explicit read-consent references and a bounded stable singly linked physical file;
retained selection verifies the exact original manifest and preserves its source
and first profile/anchor/run context. Selected manifests are identity/profile/
role/media/size/source-version preflighted without reading blobs, then bound to
the owning workspace/scope before retained raw reads. One source observation on
the selected HOST or cluster ASSET binds original acquisition
identity before separate model/workspace CAS saves. Schema-one terminal summaries
distinguish acquisition, model and workspace acknowledgements, including unknown
save outcomes and partial commits; they promise no cross-store atomic transaction.
Exact retained replay preserves owner bytes, triage and UNKNOWN source meanings.
The Experimental `runtime collect-docker` command reads one registered full
container ID from a selected local Linux Docker socket with explicit operator
approval. It returns an execution receipt and an ordinary retained inventory
manifest. `fuzzy1337.docker_live_inventory` implements this CLI and is Internal.
See [Local Docker collection](RUNTIME_IMPORT.md#collect-a-selected-local-docker-workload).

All `fuzzy1337.runtime_commands` classes, functions and helpers, including
`RuntimeParser`, `RunRuntimeCommands`, `RuntimeProfile`, `RequireRuntimeAnchor` and
manifest-preflight helpers, remain Internal implementation surfaces. Existing
Docker custody attribute keys, HOST/run context, original source/version and
manifest replay meanings remain unchanged; no migration is required. Kubernetes
nominal RBAC, selectors, image declarations and effective permission/enforcement
unknowns keep SDK meanings. Original exports are unredacted and explicitly
caller-owned, including exports later refused by normalization. Both profiles
reuse unchanged SDKs without changing Core schemas, scores or issuing daemon,
cluster API, execution, physical reachability or policy grants.

Internal `PreflightKnownRuntimeReferences` now enforces each known original's
one-MiB profile bound before generic workspace/report raw verification in both
import modes. It scans retained manifest IDs, model custody IDs after a lost
workspace acknowledgement and workspace/model raw references. Every
custody-declared ID must match its original profile, source hash/version,
scope/provider/time, run, read descriptions and anchor before role classification;
physical size/ownership and same-digest or same-locator aliases are checked before
raw reads. The unchanged six-field Docker custody validator retains legacy null
read descriptions and byte-preserving replay. Older scopes/providers and
unrelated larger non-runtime evidence retain their own context and limits.
This enforces the existing Experimental v1 boundary without changing product
grammar, SDK/Core schemas, scores, execution grants or version promises.

Experimental `runtime review-kubernetes-rollout` selects a single acknowledged
Kubernetes List and returns a bounded schema-one projection. The Internal
`fuzzy1337.kubernetes_runtime_view.ViewRetainedKubernetesRollout` helper
verifies saved owner attribution and reads captured Deployment and StatefulSet
replica and generation fields. Existing inventory source, model and replay
contracts keep their v1 behavior. See [ADR 0079](adr/0079-owned-offline-kubernetes-runtime-import.md#retained-workload-rollout-review).

`fuzzy1337.kubernetes_inventory` is an Experimental owned offline Kubernetes
`v1`/`List` input profile at contract version `1`, defined by ADR 0074 and
`docs/KUBERNETES_INVENTORY.md`. `KubernetesInventoryLimits` and
`ApplyVerifiedKubernetesList` are its supported surface; all other helpers remain
Internal. Exact original evidence attribution, a declared cluster ASSET and the
current persisted model basis precede one caller-persisted in-memory transition.
Cluster-separated UID identities, nominal RBAC and configured selector/owner/
Service/Ingress/NetworkPolicy associations reuse existing model types. Missing
facts, effective permissions, aggregation, CNI enforcement and image digest
domains remain unknown. OPEN configured-condition findings preserve operator
triage; relationships grant no authorization or confirmed reachability. Unsupported
kinds, including Secret, fail before normalization. Original bytes remain exact
and are not redacted; the caller supplies a non-sensitive owned export. Live
discovery and full privilege validation remain separate work.

`fuzzy1337.image_evidence` and `fuzzy1337.image_workflow` are Internal closed-fixture
capture/orchestration modules. The capture helper retains original typed SDK
envelopes and acquisition provenance; `fuzzy1337.synthetic_images` remains the
single interpretation owner. One governed job composes independent VERSION/SCAN runs,
selected-material and six-role evidence, final current paired acceptance, durable
model/workspace CAS saves and separate JSON/SARIF publication, as described in
`docs/IMAGE_WORKFLOW.md`. The Experimental `1337 scan image --profile synthetic`
consumer calls that same workflow with explicit selected-file read consent,
ARTIFACT scope and SAFE capability approval (ADR 0056). Genuine supplied Trivy
acceptance remains separate; native import and reviewed worker/builder/oracle
bytes are unchanged.

`fuzzy1337.discovery` and `fuzzy1337.adapters.native_http` are Experimental
Python producer/sensor APIs at contract version `1`. ADR 0036 and
`docs/NATIVE_DISCOVERY.md` define finite SAFE literal-IP endpoint acquisition,
status-only evidence and canonical observed-model updates. The wire record is
published as `contracts/native-http-record.schema.json`; destination binding is
additionally enforced by the authoritative parser. `fuzzy1337.native_http_worker`
is Internal and must not be used as an independent authorization/execution API.

`fuzzy1337.sbom_spdx` is an Experimental offline package-inventory interpretation
library at contract version `1`. ADR 0043 and `docs/SBOM_SPDX.md` define a bounded
SPDX 2.3 JSON profile over existing image/package assets, verified evidence and
document-scoped aliases. `ApplyVerifiedSpdx` and `SPDX_IMPORT_VERSION` are its
supported surface; other helpers remain Internal. General SPDX graphs, VEX,
signatures and execution authority are outside this contract.

`fuzzy1337.sbom_graph` is a separate Experimental offline local-package graph
interpretation library at contract version `1`. ADR 0073 and `docs/SBOM_GRAPH.md`
define its supported `SPDX_GRAPH_IMPORT_VERSION` and `ApplyVerifiedSpdxGraph`
surface; remaining helpers are Internal. It preserves the flat SPDX profile,
original evidence, canonical package/image identities and finding triage while
adding direct nested containment and attributed local dependency claims.
Containment must remain rooted and acyclic after package alias correlation;
dependencies assert no runtime reachability. Inert license roles remain separate,
and model persistence retains the existing explicit CAS save boundary. No Core
schema, native authorization or execution receipt contract changes.

`sbom import spdx-graph` is an Experimental owned offline product command at
contract version `1`, available in the installed CLI and interactive shell.
ADR 0082 and `docs/SBOM_IMPORT.md` define explicit original-file read consent,
source ID/version, image digest and `config`/`manifest` kind, existing offline
scope/run and current model/workspace revision bases. Retained mode accepts only
known product custody independently bound to the original acquisition manifest;
equal raw bytes supply no substitute identity or context override. Both modes
preflight all known original SBOM blobs and same-SHA/same-locator aliases before
generic evidence reads, including model-only custody after workspace-save loss.
Original unredacted bytes stay bounded to four MiB, older sources retain their
own scope/media context, and unrelated larger non-SBOM evidence keeps its existing
owner budgets. One unchanged SDK transition and custody fact share one model
revision, with separate acquisition/model/workspace acknowledgements and honest
partial or lost-save outcomes. Portable exact replay preserves bytes and triage;
dependency reachability stays UNKNOWN without verified assessment, and license
facts assert no compliance result. All classes, functions, methods and helpers
in `fuzzy1337.sbom_commands`, including `SbomParser` and `RunSbomCommands`, and
its schema-one terminal summary remain Internal. No SDK/Core schema, native
authorization, read-grant default, remote retrieval or scanner contract changes.

ADR 0154 adds Experimental `sbom import cyclonedx` over the unchanged verified
CycloneDX 1.6 inventory SDK. Its original file mode uses the same explicit
owner/read-consent/source metadata and saved revision bases, plus a mandatory
source SHA-256 checked before evidence publication. It creates its own
profile-tagged original product read custody. Retained replay accepts only that
exact acquisition and context; arbitrary SDK raw-only evidence stays refused
even when referenced by the workspace or already normalized through the SDK.
Source assertions, operator image/run mapping and independent save acknowledgements
remain separate. Existing SPDX calls, SDK semantics, digest domains, storage
schemas and generic SBOM bounds are unchanged. See
`docs/SBOM_CYCLONEDX_IMPORT.md`. The command adds no scanner, network, layer
attribution, compliance verdict or new public SDK.

ADR 0183 adds the Experimental `sbom import cyclonedx-1.5` profile for flat,
caller-owned container inventories in original CycloneDX 1.5 JSON. The existing
`sbom image` reader and exact retained replay operate on the saved digest kind,
original bytes, scope and run. The profile keeps license text in original
evidence. The accepted 1.6 and 1.7 import and policy profiles retain their
separate semantics. See [the field matrix](SBOM_CYCLONEDX_IMPORT.md#supported-original-formats-and-fields).

## Version compatibility rules

`fuzzy1337.demo` and `fuzzy1337.demo_commands` are Experimental schema-version-1
local-demo interfaces. ADR 0054 and `docs/DEMO.md` define explicit SAFE approval,
command-owned loopback service lifecycle, ordinary workspace/scan/report dispatch,
no-clobber output and actual partial-publication outcomes. They never substitute
demo data for findings or grant authority over an operator-selected external target.

`fuzzy1337.intelligence` is an Experimental Python library and snapshot schema
at version `1`. ADR 0041 and `docs/INTELLIGENCE.md` define the documented source,
record, parser, and verified finding-observation boundaries. Validation helpers
remain Internal. Catalog metadata does not establish vulnerability applicability,
authenticated source identity, approval, or execution authority.

`fuzzy1337.ioc_artifacts` is an Experimental schema-one offline candidate and
evidence library under ADR 0076 and `docs/IOC_ARTIFACTS.md`. Its supported exports
are `IocSource`, `IocLimits`, `IocCandidate`, `IocRequest`, `IocSnapshot`,
`IocAcquisition`, `ParseIocArtifact`, `AcquireIocArtifact`, `ReplayIocArtifact`
and `LoadIocArtifact`; other helpers and module constants remain Internal. The
closed ASCII TSV profile preserves supplied IPv4/IPv6/DNS/SHA-256 occurrences,
original token/source/time declarations, separate observed acquisition clocks,
finite budgets and immutable raw/receipt/snapshot pins with portable reparse. It
requires an independent caller-retained original acquisition record/id alongside
the selected snapshot for replay; the candidate cannot choose its trusted anchor.
It adds no incident/event/Core schema, model mutation, probing or scan authority.

The Experimental contract-version-one `trace ioc import|inspect` CLI and
foreground shell commands expose that same original acquisition and independently
anchored replay under ADR 0080 and `docs/IOC_ARTIFACT_CLI.md`. Import requires
explicit owned non-secret file, source/version/license/hash/scope/read-consent
selections and finite quotas. Physical singly linked file identities must remain
stable within path and handle views; the accepted Windows cross-view ctime
allowance never permits a same-view change. Inspect requires separate original
snapshot and receipt manifest identities and accepts no source/consent override.
Schema-one summaries contain counts, observed hash/length, acquisition times and
confirmed evidence identifiers, without original tokens or physical paths.
Explicit `inspect --export-candidates --json` additionally includes
`candidate_export`, the unchanged verified schema-one snapshot document with
original/normalized tokens, coordinates and declared source/parser attribution.
This data-bearing opt-in requires independent original receipt-anchored replay,
is incompatible with `--match`, and is absent from default summaries and all
refusals under ADR 0148.
Digest/parse refusal retains confirmed raw/receipt records; failed acknowledgement
may leave immutable evidence with `unknown` commitment and no rollback claim.
Neither action saves Core/workspace state, resolves names, probes hosts or grants
current authority. All `fuzzy1337.ioc_commands` classes, functions, methods and
helpers, including `IocParser` and `RunIocCommands`, remain Internal implementation
surfaces; their visibility does not establish a supported Python SDK.

Experimental `trace ioc export-bundle|verify-bundle` uses the separate
`ioc-evidence-bundle-v1` transfer profile under ADR 0151. Explicit original-byte
opt-in exports exactly one independently verified successful raw/receipt/snapshot
chain. Detached verification requires a separately retained original receipt ID
and complete transfer SHA-256; no source workspace, acquisition or Core write is
needed. Original owning schemas and budgets remain unchanged. New-file atomic
no-clobber publication retains the report publisher's truthful post-link failure
semantics. `fuzzy1337.ioc_bundle` and all its helpers remain Internal.
The additive `verify-bundle --export-candidates --json` option returns the existing
schema-one candidate DTO only after detached original verification. Default
outcomes, transfer bytes and trust pins are unchanged. Explicit candidate
presentation creates no workspace/evidence/Core state; wider M8 semantics remain
separate.


`fuzzy1337.intelligence_acquisition` is an Experimental schema-v1 acquisition and
receipt library under ADR 0060. Explicit local source bytes or an immutable
official CISA mirror selection produce bounded immutable evidence and truthful
complete/partial outcomes; replay requires the original owning raw record and
receiver provenance. `fuzzy1337.intelligence_transport` and acquisition helpers
remain Internal. No publisher-signature authentication, automatic refresh,
applicability conclusion or scan authority is provided.

The Experimental `intel import|inspect|preview|apply` CLI and shell commands expose
explicit local acquisition, verified receipt/snapshot inspection, read-only
Finding enrichment proposals and application through the existing CAS model owner.
ADR 0069 and `docs/INTELLIGENCE_CLI.md` define bounded schema-v1 JSON outcomes, original-record
verification, triage preservation and honest save uncertainty. Under ADR 0149,
preview uses the same explicit original local snapshot, finding, identifiers,
revision and freshness inputs as apply, but keeps `model_commit: not-attempted`
and separates the saved `model_revision` from the unsaved `proposed_revision`.
Failed verification, excessive output or interruption omits the candidate preview.
Preview reserves no later write and grants no target-applicability conclusion.
The command implementation remains Internal; no remote scheduling or automatic
refresh is introduced.

ADR 0152 adds the Experimental `intel cve https inspect-set` operator projection
over two to four explicit saved selection/receipt pairs. It reuses each original
verified loader in caller order, requiring distinct CVEs at one source commit;
independent source notices, scopes and clocks remain attributable per member.
The separate version-one `cve-https-saved-set-cli` terminal profile is bounded to
8 MiB and publishes no successful subset on refusal. It creates no persisted
set identity, changes no source/envelope/receipt or single-record CLI format,
and adds no network receive, storage write, association or assessment.

### Read-only saved image inventory

The Experimental `sbom image` console and shell command selects an exact saved
config or manifest image identity. It verifies original custody and the pinned
saved report before projecting nested packages and explicit configured Docker
uses. Equal digest bytes do not merge digest kinds. Missing inventory and
runtime reachability remain unknown; source corruption, changed bases and
exhausted bounds refuse. No scan, acquisition or Save is performed. The
`fuzzy1337.image_sbom_view` module and its helpers remain Internal; the command
adds no supported Python extension interface or persisted-model schema.

### Repository releases

Before `1.0.0`:

- patch releases (`0.Y.Z` → `0.Y.Z+1`) must not intentionally break Stable contracts;
- a breaking change to a Stable contract requires at least the next minor release (`0.Y` → `0.Y+1`);
- Experimental surfaces may change in a patch or minor release, but the change must be documented;
- Internal surfaces may change at any time.

At and after `1.0.0`:

- breaking Stable-contract changes require a major version;
- backward-compatible additions may use a minor version;
- backward-compatible fixes use a patch version.

### Contract schemas

Each machine-readable contract family has an integer schema version starting at `1`.

- backward-compatible additions may retain the same schema version when old valid documents remain valid and semantics do not change incompatibly;
- incompatible field/meaning/removal changes require a new schema version;
- consumers must reject unsupported schema versions explicitly rather than guessing;
- schema-version negotiation/fallback must never silently weaken security or authorization semantics.

## Deprecation

Stable surfaces are deprecated before removal whenever practical.

For pre-1.0 development, a Stable contract should normally remain available for at least one subsequent minor release after deprecation before removal. Security fixes may require faster action; such exceptions must be documented with migration guidance.

Deprecated behavior must not be silently repurposed with different semantics.

## Extension manifest

`contracts/extension-manifest.schema.json` defines the first public machine-readable extension boundary.

Wheels built from this revision include the canonical schema and example under
`contracts/` byte for byte, including builds from the source distribution.
After installing such a wheel, consumers can read both locally using only the
Python standard library, without a repository checkout or HTTP request:

```python
import json
from importlib.resources import files

root = files("fuzzy1337").joinpath("contracts")
schemaBytes = root.joinpath("extension-manifest.schema.json").read_bytes()
exampleBytes = root.joinpath("examples", "extension-manifest.example.json").read_bytes()
schema = json.loads(schemaBytes)
example = json.loads(exampleBytes)
```

The packaged resource paths are `fuzzy1337/contracts/extension-manifest.schema.json`
and `fuzzy1337/contracts/examples/extension-manifest.example.json`. The build maps
the existing canonical files to those locations; there is no separately maintained
copy. The schema's `$id` identifies the contract and does not require retrieving
it. Consumers may pass the decoded schema and example to their own JSON Schema
Draft 2020-12 validator. Validation tooling is not a runtime dependency of the
installed core. Loading these data resources neither resolves implementation
locators nor activates extensions.

An installed consumer can also opt into structural validation:

```sh
python -m pip install './1337-0.3.0-py3-none-any.whl[validate]'
1337 extension validate ./extension-manifest.json --json
python -m fuzzy1337 extension validate ./extension-manifest.json
```

Use the selected wheel's actual filename; the example uses this revision's
distribution version. Installation obtains the optional pinned JSON Schema
validator; subsequent validation is offline. An installation from a prepared
local wheelhouse can use the ordinary pip `--no-index --find-links` options.
The base installation still provides command help and
reports `validator-unavailable` if validation is requested without that extra.
The command always uses the installed Stable v1 schema. Source `$schema` values
remain instance data; source `$ref` fields are subject to the schema's ordinary
closed-object rules. Neither selects a schema or retrieves a file or URL.

This is an Experimental consumer command, not a new Stable Python API or a
registration interface. Without a version profile, `valid` means only structural
acceptance by the actual v1 schema, including its existing version-pattern
acceptance. It does not certify full SemVer conformance, evaluate the declared
Core range, resolve entry points, import extension modules, activate an extension
or approve execution. The schema and example are unchanged.

The consumer admits one regular local UTF-8 JSON file, at most 65,536 bytes,
4,096 value nodes and nesting depth 32 (the root has depth zero). Duplicate
members, non-JSON constants and numbers outside the parser's finite numeric
representation are refused before schema validation. These operational limits
produce `failed`, never a claim of schema invalidity. Validation reads the
selected file without modifying it or opening a workspace.

The JSON result uses Experimental profile `schema_version: 1`. It records the
complete admitted input and installed schema SHA-256 digests, `status`, a fixed
`failure` code, and up to 64 diagnostics with JSON Schema keyword `code` and
RFC 6901 instance `path`; `diagnostics_truncated` explicitly marks additional
errors. The empty path identifies the root. Missing-required-member and
additional-property errors identify their containing object. Diagnostics omit
rejected values, filenames and exception text. Both output forms explicitly
state that Core compatibility is not evaluated and activation is not attempted.

Exit codes are 0 for `valid`, 1 for `invalid`, 2 for input/setup refusal, 4 for
an unavailable or unusable installed schema, and 130 for interruption. Input
refusals use `configuration`, `input-file`, `input-json` or `input-limit`;
setup refusals use `validator-unavailable` or `schema-unavailable`. A failure
has no partial diagnostic list. See [ADR 0153](adr/0153-offline-extension-validation.md).

### Opt-in extension version-string profile

An integrator can explicitly add the published
[SemVer 2.0.0](https://semver.org/spec/v2.0.0.html) version-string grammar check:

```sh
1337 extension validate ./extension-manifest.json --version-profile semver-2.0.0 --json
```

The canonical Stable v1 schema runs first. Only a structurally accepted manifest
receives this additional check of `/extension/version`; canonical diagnostics
remain authoritative. The selected profile requires ASCII `major.minor.patch`
with no leading zero in numeric core components, nonempty dot-separated
prerelease/build identifiers containing ASCII letters, digits or hyphens, and
no leading zero in an entirely numeric prerelease identifier. For example,
`1.2.3-01` is invalid, while `1.2.3-01a`, `1.2.3--` and `1.2.3+001` are valid.
Build identifiers may have leading zeros. Whitespace is not trimmed.
There is no integer conversion or additional component-length limit; the
existing manifest input bounds still apply.

The opt-in JSON result adds `version_profile: "semver-2.0.0"`; human output also
names the selected profile. A supplementary refusal returns exit 1 and
`status: "invalid"`, with the fixed diagnostic
`{"code":"semver-2.0.0","path":"/extension/version"}` and no rejected value.
Unknown profile names fail configuration admission with exit 2 before reading
the manifest. Input/schema digests and all existing failure/exit semantics are
preserved. The default command and its result fields do not change.

This checks the version-string grammar in specification sections 2, 9 and 10,
not release history, version precedence or compatibility ranges. It neither
interprets the opaque Core range nor resolves or activates an extension.
The optional validator extra remains required; syntax alone cannot bypass
canonical schema validation.

The manifest declares:

- manifest schema version;
- extension identity and SemVer version;
- compatible 1337 core release range;
- required public contract schema versions;
- declared extension entry points;
- optional capability identifiers.

The manifest intentionally does **not** contain secrets, credentials, license material, executable source, or environment-specific absolute paths.

The concrete implementation locator syntax in `entry_points.*[].target` is intentionally not frozen by M0. Packaging/SDK work will define how locators are resolved while preserving the manifest structure or versioning it explicitly if an incompatible change is required.

## Entry-point families

Compatibility Contract v1 reserves these extension families:

- `tool_adapters` — security-tool/executor adapters;
- `commands` — additional command implementations;
- `reporters` — report/output providers;
- `integrations` — external-system connectors.

Adding a new optional family is backward-compatible when existing manifests and consumers remain valid. Changing the meaning of an existing family incompatibly requires a new manifest schema version.

## Capability identifiers

Capabilities are opaque, lowercase machine-readable identifiers such as:

```text
scanner.example
report.html
integration.example
```

A capability identifier advertises a declared ability; it is **not** authorization to execute that ability. Runtime scope, impact, authorization, and policy checks remain mandatory.

## Security boundary

Compatibility is never a reason to weaken security.

- Unknown or unsupported contract versions fail closed at security-sensitive boundaries.
- Extension metadata must not grant implicit authorization.
- Secrets must not be stored in public manifests.
- A compatible extension is still subject to scope, impact, executor, and evidence-integrity rules.
- Public contract stability does not guarantee that an unsafe action will remain enabled when security policy changes require restriction.

## Consumer rules

`fuzzy1337.artifact_inputs` and `fuzzy1337.artifact_policy` are Experimental
contract-version-1 selected-byte staging and same-store artifact authorization
surfaces. Their original generic preparation/authorization path keeps native
profile IDs metadata-only; separate original native-domain facades own any
explicit native execution grants.
Synthetic execution is limited to the trusted running CPython runtime and a closed
reviewed producer SHA allowlist. `fuzzy1337.artifact_fixture_worker` remains
Internal fixture code, not a scanner API. Role-separated manifest identities and
historical receipts never replace current consent or authorize network policy.
Selected-byte manifests remain schema 1; new execution metadata uses schema 2
with explicit operation/family and original VERSION prerequisite bindings.
Strict read-only schema-1 replay retains its original field shapes and digests.
Only the reviewed richer synthetic image family admits VERSION and proof-bound
SCAN; lifecycle SCAN remains compatible. Native profiles cannot use this
synthetic family.
The reviewed configuration family admits only SCAN for synthetic Dockerfile and
Kubernetes profiles, with exact selected-source/material bindings and 16 KiB
stream ceilings. Its VERSION prerequisite fields are null; configuration cannot
consume an image proof or obtain native execution authority. ADR 0059 defines
this additive closed family; model projection remains separate.
See [Governed local artifacts](ARTIFACTS.md) and
[ADR 0044](adr/0044-governed-local-artifact-authorization.md).

`fuzzy1337.configuration_evidence` and `fuzzy1337.configuration_workflow` are additive
Experimental consumers of the reviewed synthetic SCAN-only configuration family.
The Experimental `1337 scan config --profile synthetic` command under ADR 0072
adds explicit Dockerfile/Kubernetes type selection over this same five-case family,
without changing its source grammar, evidence identities or approval contract.
Its CLI and foreground-shell terminal outcomes and optional JSON/SARIF exports
preserve the existing workflow's actual execution and publication facts.

The exact four-role source/stream/receipt capture is schema 1; original SDK metadata
retains schema 2. Historical verification is read-only after relocation and grants
no current execution/model authority. Live interpretation requires original typed
runs and fresh canonical SDK acceptance. Assets use a separate synthetic configuration
namespace, and typed source-position Finding re-detection preserves operator triage.
The job uses the existing evidence, model, scope and workspace stores and revision
checks; model/workspace saves are distinct, with honest storage-failure outcomes
rather than a claimed transaction spanning both stores. JSON/SARIF export projects
the exact saved snapshot. This synthetic family does not admit arbitrary sources
or native execution; scan completeness is unassessed. See [the workflow](CONFIGURATION_WORKFLOW.md)
and [ADR 0068](adr/0068-configuration-evidence-workflow.md).

The Experimental `scan config --profile native` console and foreground-shell
command under ADR 0110 adds selected Dockerfile and already-rendered Kubernetes
scanning without changing that synthetic family. `--type` remains compatible;
`--kind` is an alias. `NativeConfigurationSelection` in
`fuzzy1337.native_configuration` is its Experimental syntax-only input type.
The four exported interfaces in `fuzzy1337.native_configuration_workflow` are
Experimental SDK planning, scanning and terminal plan/summary interfaces.
Explicit selected-read consent, current registered target/scope, independent
operator policy and separate SAFE workflow approval remain required.

`NativeConfigurationReplay` and `VerifyNativeConfigurationReplay` in
`fuzzy1337.native_configuration_evidence` are Experimental read-only historical
interfaces for the native schema-one seven-role capture: original VERSION and
SCAN stdout/stderr/receipt, plus exact source. They verify original provenance,
source bytes and VERSION association after relocation without reviving launch
or model-write authority. Other evidence/model-proposal helpers remain Internal.
`fuzzy1337.native_configuration_policy`, `fuzzy1337.native_configuration_capture`
and `fuzzy1337.native_configuration_report`, including their typed grants,
claims, factories, collectors and parsers, are Internal implementations rather
than Python extension contracts. Original configuration-domain authority cannot
be reconstructed from receipts or borrowed from image/synthetic grants.

The native profile consumes one explicit UTF-8 source of at most 4096 bytes and
the pinned Linux x86_64 Trivy 0.75.0 provider with embedded checks. It supplies no
Helm/Kustomize/YAML renderer, custom checks or source discovery. Native failed
checks map to existing canonical Finding types and preserve exact original IDs
and supplied source coordinates in evidence/location metadata. Existing model,
evidence-store, scope and synthetic capture schemas remain unchanged. Exact
typed model/workspace acknowledgements precede successful model events; report
publication remains separate. Scan completeness remains unassessed. See
[native configuration scans](NATIVE_CONFIGURATION.md).

`fuzzy1337.synthetic_images` is a separate Experimental version-1 consumer of the
closed schema-2 synthetic image operations. Its live import requires actual
original typed runs and six original source records, then uses the canonical SDK
fresh pair barrier before one pure in-memory transition. Read-only historical
verification returns immutable original attribution/refusal facts without live
stage lookup or new authority. Native `fuzzy1337.images` interfaces and evidence
roles remain unchanged. Durable saves, product workflow and native scanner
acceptance remain separate. See [the synthetic image consumer](SYNTHETIC_IMAGE_IMPORT_DESIGN.md).

External consumers should:

1. depend only on explicitly Stable public contracts;
2. declare the supported core range and schema versions;
3. validate manifests/schemas before activation;
4. treat unknown required fields/versions according to the schema rather than ignoring them silently;
5. avoid importing or scraping repository internals;
6. run compatibility tests against every supported release line.

## Producer rules

Changes to a Stable contract require:

1. impact review against known consumers;
2. contract/schema tests when tooling exists;
3. compatibility classification: backward-compatible, deprecation, or breaking;
4. changelog/migration notes when externally visible;
5. a version/schema change when required by this policy.

## Contract index

Current versioned public contracts:

| Contract family        | Schema version | Location                                                             | Status       |
| ---------------------- | -------------- | -------------------------------------------------------------------- | ------------ |
| Extension manifest     | `1`            | `contracts/extension-manifest.schema.json`                           | Stable       |
| Targets and Scope      | `1`            | `fuzzy1337.scope`; `docs/SCOPE.md`                                   | Experimental |
| Workspace state        | `1`            | `fuzzy1337.workspace`; `docs/WORKSPACES.md`                          | Experimental |
| ToolAdapter SDK        | `1`            | `fuzzy1337.adapters`; `docs/TOOL_ADAPTERS.md`                        | Experimental |
| Security Model         | `1`            | `fuzzy1337.model`; `docs/SECURITY_MODEL.md`                          | Experimental |
| Intel references       | `1`            | `fuzzy1337.intel_references`; `docs/INTEL_REFERENCES.md`             | Experimental |
| Local Evidence Store   | `1`            | `fuzzy1337.evidence`; `docs/EVIDENCE.md`                             | Experimental |
| Nmap adapter           | `1`            | `fuzzy1337.adapters.nmap`                                            | Experimental |
| Nuclei adapter         | `1`            | `fuzzy1337.adapters.nuclei`                                          | Experimental |
| Report projection      | `1`            | `fuzzy1337.reporting`; `report_formats`                              | Experimental |
| Report export outcome  | `1`            | `contracts/report-export-result.schema.json`                         | Experimental |
| Executor SDK           | `1`            | `fuzzy1337.executors`; `docs/EXECUTORS.md`                           | Experimental |
| Web request model      | `1`            | `fuzzy1337.requests`                                                 | Experimental |
| Offline API import     | `1`            | `fuzzy1337.openapi`; `docs/OPENAPI.md`                               | Experimental |
| Impact policy          | `1`            | `fuzzy1337.policy`                                                   | Experimental |
| Scan jobs              | `1`            | `fuzzy1337.jobs`                                                     | Experimental |
| Finding core           | `1`            | `fuzzy1337.findings`                                                 | Experimental |
| Image/package model    | `1`            | `fuzzy1337.images`; `docs/IMAGES.md`                                 | Experimental |
| Workflow lenses        | `1`            | `fuzzy1337.lenses`                                                   | Experimental |
| Quick Scan summary     | `1`            | `contracts/quick-scan-summary.schema.json`                           | Experimental |
| Synthetic journeys     | `1`            | `contracts/journey-scenario.schema.json`                             | Experimental |
| Standards Mappings     | `1`            | `fuzzy1337.standards_mapping`; `docs/STANDARDS_MAPPING.md`           | Experimental |
| Vulnerability Intel    | `1`            | `fuzzy1337.intelligence`; `docs/INTELLIGENCE.md`                     | Experimental |
| SPDX package inventory | `1`            | `fuzzy1337.sbom_spdx`; `docs/SBOM_SPDX.md`                           | Experimental |
| Synthetic API request  | `1`            | `fuzzy1337.api_request_generation`; `docs/API_REQUEST_GENERATION.md` | Experimental |
| Local artifacts        | `1`            | `contracts/artifact-manifest.schema.json`; `docs/ARTIFACTS.md`       | Experimental |
| Offline Reachability   | `1`            | `fuzzy1337.reachability`; `docs/REACHABILITY.md`                     | Experimental |
| Captured web frontier  | `1`            | `fuzzy1337.captured_web`; `docs/CAPTURED_WEB.md`                     | Experimental |

Examples are illustrative and live under `contracts/examples/`. An example does not create a new contract beyond the schema and this policy.


## Native Trivy CI profile

The Experimental `ci scan --profile native-trivy` selection adds the existing
governed native image workflow to CI finding predicates. Native run references
use `native-scan:<sha256>` alongside the unchanged synthetic `artifact-run:<uuid>`
form. An internal nonserialized original-pair handle revalidates current authority
before the predicate and after report publication; historical receipts alone do
not establish current permission. JSON/SARIF/JUnit share one exact saved model,
and published files do not turn a later refusal into a successful gate. Synthetic
profiles and serialized native workflow summaries retain their existing shapes.
See [CI scanning](CI_SCAN.md) and
[ADR 0101](adr/0101-native-trivy-ci-predicate.md).


## Retained native image CI review

The additive Experimental `ci review-native` command accepts the exact selected
original completion and the original acknowledged model revision and SHA-256.
It reads an existing saved workspace whose current model still matches that
pair. The schema-one `ci.review-native` reply names the job and receipt, retains
`scan_completeness: not-assessed`, and records the selected predicate and each
report publication independently. JSON, SARIF and JUnit use that full saved
model. The Internal gate reads the original SCAN detections with saved
dispositions and performs offline verification. This selection grants no
current execution authority. See [the command contract](CI_SCAN.md#offline-review-of-a-retained-native-image-scan).

## CVE affected-product source statements

`fuzzy1337.intelligence_applicability` is an additive Experimental profile-one
inspection API for explicitly supplied CVE Record 5.2/5.2.0 bytes and their exact
source/evidence binding. It preserves ordered CNA/ADP affected-product and version
status declarations as immutable source statements. It performs no applicability
matching, version comparison, scoring, publisher authentication, network activity
or Finding mutation. Existing intelligence schema-one snapshots and replay remain
unchanged. See [the profile](INTELLIGENCE_APPLICABILITY.md) and
[ADR 0100](adr/0100-source-attributed-cve-applicability-statements.md).


## CVSS 2 source statements

`fuzzy1337.intelligence_cvss2` is an additive Experimental profile-one inspection
API for explicit CVE Record 5.2/5.2.0 bytes and their source/evidence binding. It
retains ordered CNA/ADP legacy assessments, complete provider/metric context and
asserted source scores. It validates consumed CVSS 2 grammar and explicit field
agreement, without score calculation, conversion, target matching or Finding
mutation. Original schema-one snapshots still report `cvssV2_0` as unsupported;
their serialization, reparse and replay remain unchanged. See
[the profile](INTELLIGENCE_CVSS2.md) and
[ADR 0104](adr/0104-source-attributed-cvss2-statements.md).


## Separate CVSS 2 base calculations

`fuzzy1337.intelligence_cvss2_base` is a separate Experimental pure base-only
calculation profile under ADR 0107. Its sole public constructor,
`CveCvss2BaseCalculations(statements: CveCvss2Statements)`, retains the unchanged
typed source inspection once and derives immutable ordered results internally.
Each result contains its original `assessment_index`, algorithm identifier
`cvss2-base-2.10`, and integer `base_score_tenths` in `0..100`; calculated fields
are not constructor arguments. `DisplayScore()` renders one exact decimal digit.
`ToDict()` detaches the original `statements` once and a separate `calculations`
array, without creating a persisted decoder or replacement snapshot schema.

Exact integer arithmetic rounds only the final base expression, without
intermediate rounding or impact clamping. Temporal/environmental metrics do not
enter the equation or create additional calculated scores. Source profile-one
vectors, asserted scores, provider/scenario context and snapshot serialization,
references and replay remain unchanged. A difference between an asserted and a
derived score does not correct, reject or prefer the publisher's statement.
The API performs no CVSS version conversion, target matching, network activity,
publisher authentication or Finding/severity/risk mutation. See
[the base calculation profile](INTELLIGENCE_CVSS2_BASE.md) and
[ADR 0107](adr/0107-separate-cvss2-base-calculations.md).


## CVSS 3.1 Base calculations

`fuzzy1337.intelligence_cvss31_base.CalculateCvss31Base` is an Experimental
calculation for one explicitly supplied, complete CVSS 3.1 Base vector. The
result carries the canonical vector, the algorithm identity and an integer
score in tenths. The caller selects calculations separately from any
source-attributed score or Finding. See [the calculation guide](INTELLIGENCE_CVSS31_BASE.md)
and [ADR 0160](adr/0160-cvss31-base-calculations.md).

`fuzzy1337.intelligence_cvss31_comparison.CompareRetainedCvss31Base` is an
Experimental read-only comparison over a caller-selected retained snapshot
manifest, original SHA-256 and CVE identifier. Its schema-one reply preserves
each v3.1 assessor and original assertion alongside a distinct calculated
Base result and agreement flag. It uses the verified original snapshot and
applies the same contract after workspace relocation.


## Local Docker reference export

The additive Experimental product command `image export-local` exports one exact
local tagged reference or full config ID on Linux through an explicitly selected
trusted Docker executable and physical Unix socket. The source descriptor is
`docker-local-reference.v1`, schema one. Planning is pure and grants no authority.
Export and subsequent native archive scanning require independent scope, policy,
read consent and explicit workflow approval. Existing artifact profile values
and serialized native image summaries remain unchanged.

The Experimental Python surface consists of `LocalImageSelection` and its pure
`Manifest`/`Target` methods, `LocalImageExportPlan`, `PlanLocalImageExport`,
`LocalImageExportSummary` and `ExportLocalImage`. Helpers in `local_image_archive`,
`local_image_commands`, `local_image_material`, `local_image_policy` and
`local_image_reference`, low-level `LocalImageExportWorkflow`, original opaque
proof/grant/claim objects and the additive `ArtifactPolicyEngine` local-export
delegates remain Internal. Their visibility does not authorize direct execution
or promise an extension compatibility boundary.

An accepted summary requires exact typed workspace acknowledgement and readback
of the proposed state at the next revision. Unknown persistence exposes no
accepted archive pin. The keyword-only `retainCompletion` option defaults to
`False`. When enabled, the SDK summary's optional `completion_record_reference`
identifies an independent schema-one evidence record published after terminal
success. Its absence leaves offline completion unknown while preserving the
original export outcome. Default SDK and CLI acquisition records retain their
existing shape, as do the JSON and workspace state schemas.
`LocalImageExportReplay` and `VerifyLocalImageExportCompletion` are Internal
members of the existing local-export owner. Export retains evidence and preserves
the saved Findings.

`ViewRetainedImageFiles` is an Internal read-only SDK view over one explicit
completion record. It verifies complete uncompressed layer bytes and their
manifest order against the selected config. The schema-one view reports the
suppliers of visible regular files at the requested input positions. Raw
filenames and member contents remain in the original archive.

The optional native archive `expected_image_identity` argument defaults to
`None`. `scan image --expected-config-id` binds the fresh verified Trivy report's config
identity before candidate projection and model Save. Existing archive-only and
synthetic profiles retain their prior behavior when the pin is absent. This does
not add runtime container discovery or a registry/image mutation API. See
[the operator recipe](LOCAL_IMAGE_REFERENCE.md) and
[ADR 0114](adr/0114-governed-local-image-reference-export.md).

The keyword-only `retainCompletion` option also selects an SDK receipt for
`ScanNativeImage`. Its default is `False`. Opted-in terminal success with
exact saved acknowledgements exposes the optional
`completion_record_reference` field on the typed result. The CLI and
`ToDict` use the original native scan reply. The Internal
`VerifyNativeImageScanCompletion` reader checks the selected receipt against
the original VERSION/SCAN records in an existing or relocated workspace.


## Offline attribution of image packages

`fuzzy1337.image_package_layer_view.ViewRetainedImagePackages` is an Internal
read-only SDK view over explicitly selected export and native image completion
records for one config image. The schema-one result uses the verified archive
layer order and original report occurrence coordinates. Canonical package
membership retains exact source provenance in the saved workspace and model.
The independent file and package outcomes report a verified coordinate or a
fixed unknown reason. The view applies the same limits to original and
relocated workspaces. See [ADR 0162](adr/0162-verified-offline-image-layer-attribution.md).

## Retained Docker inspect image use

`fuzzy1337.docker_runtime_view.ViewRetainedDockerImageUse` is an Internal
projection over one explicit Docker inspect acquisition, one explicit native
scan completion and the selected config image. Its schema-one result includes
saved workspace and model pins, exact original source references and
source-ordered container rows. Membership uses the current saved model and
state attributes describe the selected original inspect observation.
See [ADR 0165](adr/0165-retained-docker-image-use.md).

## Native directory-index observation

The additive Experimental profile-one check `native.directory-index`, capability
`web.directory-index-check`, is selected explicitly through
`scan web --check directory-index` or the existing native web SDK. It retains the
current exact literal-IP/query-free target, STANDARD policy/confirmation and
one-GET workflow. Only the new profile recognizes the `text/html` media category;
existing worker schema-one record shapes, default Git behavior, prior media
categories and profile-specific body/framing limits remain unchanged.

`fuzzy1337.adapters.directory_listing` declares only
`MAX_DIRECTORY_INDEX_BODY_BYTES` and `SupportedDirectoryIndex` as its Experimental
Python export surface. Its token scanner, parser class, callbacks and exception
are Internal. Source visibility and generated documentation do not grant a
separate execution or extension contract for those helpers.

The bounded predicate recognizes matching classic index headings and relative
basename-labelled entries in a complete supported HTML tree. A LOW exposure
Finding establishes neither confidential file contents nor general directory
listing coverage. Complete unmatched responses remain limited predicate results;
failed acquisition cannot become a successful negative. Original metadata may
be reopened offline, but discarded filenames and response bodies cannot be
reconstructed. See [the operator profile](NATIVE_WEB_CHECKS.md) and
[ADR 0136](adr/0136-bounded-native-directory-index-observation.md).


## Command-owned 1337Scope assessment demo

`fuzzy1337.demo_assessment` adds the Experimental schema-one
`AssessmentDemoPlan()` and `RunAssessmentDemo(path, output, *,
approve_standard_http=False, json_output=False)` surfaces under
[ADR 0137](adr/0137-command-owned-native-assessment-demo.md). Other helpers and
module constants remain Internal. The additive console and foreground-shell
action is `demo assessment <new-output-root> --approve-standard-http`; no
operator-selected target argument is admitted.

Exact explicit STANDARD approval authorizes only the command-owned two-route
loopback fixture. Current scope/consent, the native Git HEAD capability policy
and a separate actual confirmation intent for each endpoint remain authoritative.
The saved Finding must bind the exposed endpoint, original successful job and
registered worker evidence. A distinct 404 endpoint adds no Finding and grants
no resolution or remediation verdict for the original open LOW Finding.

Stop the fixture before reopening and exporting JSON, HTML and SARIF. Pin the
complete owner-read workspace/model state, recheck it around every export and
require matching receipt revision/snapshot identities before successful
completion. Drift refuses continuation while preserving already published
original files. Native evidence retains original worker metadata and HTTP body
hashes; the demo does not add HTTP body retention. Existing `demo local`, SAFE
approval, source/model schemas, native check identifiers and report contracts
retain their current behavior. See [the demo guide](DEMO.md); the complete
canonical attack-path showcase remains separate work.


## 1337Scope native web CI profile

The additive Experimental `ci scan --profile native-web` selection uses the
existing native Git HEAD or Prometheus workflow and its unchanged exact STANDARD
plan-confirmation, scope, consent and policy controls. The Experimental
`fuzzy1337.ci_native_web.EvaluateNativeWebCriterion` consumer verifies the original
current successful job, exact selected owner and deadlines, invocation, stdout/stderr
manifests and bytes, and exact
saved source/detection observations before selecting current-run Findings.
It preserves saved manual triage and excludes an earlier retained positive from
a current negative execution's predicate.

The distinct `native-web:<sha256>` reference binds the original job, invocation
and acquisition references; existing artifact/native-image result identities and
report schemas are unchanged. Re-normalization verifies original worker metadata,
not an HTTP-body predicate whose source body was deliberately not retained.
This result identity grants no authority and establishes no publisher
authentication, global scan completeness, whole-application accuracy or reachable
risk. Current permission and the complete saved-model basis are rechecked during
publication. JSON/SARIF/JUnit contain that same complete snapshot; historical
Findings remain report facts without entering an unrelated current-run criterion.

Existing configuration/image profiles retain their required input contracts,
refusal codes and no-clobber exports; native-web rejects artifact-only options.
See [CI scanning](CI_SCAN.md) and
[ADR 0138](adr/0138-current-run-native-web-ci-predicate.md).


## Saved syslog source import

The owned saved RFC 5424 version-one operation is Experimental, separately from
the ASCII TSV IOC family. Public SDK symbols are
`syslog_records.ParseSavedSyslog` and `syslog_artifacts.SyslogSource` (including
`ToDict`), `SyslogAcquisition`, `ImportSavedSyslogFile` and `LoadSavedSyslog`.
The documented source-only canonical JSON, profile-specific original/receipt and
`trace syslog import|inspect` are Experimental version one. All other symbols and
the `syslog_commands` transport are Internal. See
[the source guide](SYSLOG_SAVED_IMPORT.md) and
[ADR 0156](adr/0156-owned-saved-rfc5424.md).
This adds no Core Event/Identity/incident/timeline or global custody contract,
no producer/actor authentication and no live acquisition.

`fuzzy1337.syslog_order.ViewRetainedSyslogOrder` is an Experimental read-only
view over two to four separately pinned original receipts and source SHA-256
values. Its schema-one result preserves original source provenance and record
coordinates. UTC ties use source selection order followed by original record
order. Records without usable UTC have a separate ordered-by-source group.
See [ADR 0164](adr/0164-retained-syslog-source-order.md).

## Saved external SARIF source import

The Experimental `bridge sarif import|inspect` commands admit only ADR 0157's
bounded saved SARIF 2.1.0 source-assertion profile. Original bytes and a separate
`bridge-sarif-local-v1` receipt use the existing evidence store. Retained replay
requires explicit original/receipt/SHA pins; unknown source fields remain null.
No vendor rule, severity, suppression or baseline assigns canonical Finding,
triage, risk, target or executor authority. URI/path/schema/help strings are
never dereferenced. Existing model/report/export/ToolAdapter schemas are unchanged.
`fuzzy1337.bridge_sarif`, `fuzzy1337.bridge_commands` and all their helpers are
Internal; the distinct `bridge-sarif-source-cli-v1` terminal outcome is
Experimental. No new public Python DTO, transport or canonical truth store is added.
