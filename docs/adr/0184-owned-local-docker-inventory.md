# ADR 0184 — Collect one registered Docker workload through a local Unix socket

## Decision

The Linux operator supplies a full container ID, an existing HOST reference, a physical Unix socket and the absolute path and SHA-256 of a trusted Docker executable. The source descriptor binds those selections and the fixed profile. The operator registers the descriptor with the existing scope authority and separately assigns the SAFE `runtime.docker-inspect` capability to `inventory.docker-live` with the `local-docker-read` privilege. Planning reads no workload. Collection requires explicit approval and the actual workspace/model revisions.

Run only `docker container inspect` on that ID with a fixed format and private empty CLI configuration. Revalidate the source grant, policy, selected binary, socket and workspace at launch. Use the existing bounded subprocess executor and capture selected configuration, state, image configuration digest, resource relationships and endpoint file mode. If a selected network lacks a full identifier, the entire network map is unknown. A partial set of memberships would misrepresent its completeness. The projection omits environment, labels, commands and health logs. The bound is 1 MiB and the process deadline is ten seconds.

Keep the exact projected stdout under the original Docker inspect evidence contract and attach a distinct collection receipt carrying the invocation digest, terminal execution state, owner, scope and policy references, selected workload and executable, and socket metadata. The existing importer owns model validation, image association, triage and replay. A confirmed capture can be imported again from the retained manifest after an import failure. Socket mode records local filesystem permissions. Effective daemon authorization and reachability require independent observations.

## Verification

Focused tests exercise exact-ID selection and refusal of missing permissions, changed executable, wrong socket, failed providers, unexpected fields and response identity mismatches. The installed-product check on a Linux Docker runner creates its own local image, runs one isolated non-root container, stops it, and compares each retained state against independent Docker observations before removing the fixture. The receipt is written after cleanup.
