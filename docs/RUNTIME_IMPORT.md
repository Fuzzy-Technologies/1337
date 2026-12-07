# Owned offline runtime import

[ADR 0078](adr/0078-owned-offline-runtime-import.md) defines a bounded product
command over the existing [Docker inspect SDK](DOCKER_INVENTORY.md). The Internal
`fuzzy1337.runtime_commands.RuntimeParser` and `RunRuntimeCommands` support explicit
`runtime import docker-inspect` and `runtime import kubernetes-list` profiles in the installed
`1337` console and interactive shell. `1337 runtime --help` describes the exact
selections without opening local state. The shell forwards only explicit
arguments and protects runtime arguments from local/native history and replay.
The Kubernetes profile is defined by
[ADR 0079](adr/0079-owned-offline-kubernetes-runtime-import.md) over the unchanged
[owned Kubernetes List SDK](KUBERNETES_INVENTORY.md).

## Explicit selections

New-file grammar:

```text
1337 runtime import docker-inspect WORKSPACE --file FILE
  --owner ACTOR_REFERENCE --read-consent-reference CONSENT_REFERENCE
  --host OBJECT_REFERENCE --scope SCOPE_ID --run RUN_REFERENCE
  --expected-revision MODEL_REVISION
  --expected-workspace-revision WORKSPACE_REVISION
  [--provider-version DECLARED_VERSION]
```

Retained-source grammar:

```text
1337 runtime import docker-inspect WORKSPACE --evidence sha256:MANIFEST
  --host ORIGINAL_HOST_REFERENCE --scope ORIGINAL_SCOPE_ID --run ORIGINAL_RUN
  --expected-revision MODEL_REVISION
  --expected-workspace-revision WORKSPACE_REVISION
```

The existing canonical HOST must be an explicit literal IP object; no host is
created or discovered. Scope must exist in that workspace and is attribution,
without issuance or reuse of scanner execution authority. Both expected revisions
are exact caller selections. New-file mode requires the existing non-secret
`ArtifactReadConsent` actor/record contract. Retained mode supplies no new-file
read consent or provider-version override.

The file must be one regular singly linked physical file with non-following
parent checks. Its actual local observation times surround bounded reading;
path observations before/after and handle observations opened/finished must each
retain their full device/inode/size/mtime/ctime identity and single link. Path and
handle views use the existing artifact-read identity comparison; Windows may
differ in ctime across those APIs only, while each API's own ctime remains stable.
Observed file changes, resource excess or unsupported JSON fail. Original bytes
are retained unchanged with role `docker-inspect`, media `application/json`,
source `inventory.docker-inspect` and source version
`owned-docker-container-inspect-v1`. Provider version is an optional explicit
caller declaration; omission stays unknown. No daemon command or original
scanner execution is claimed. Environment, labels, commands, health output and
filenames are never projected into model attributes or command outcomes.

Retained mode verifies the exact immutable manifest and original bytes before
SDK interpretation. Source/version/time/scope remain manifest-owned. Previously
interpreted selections retain their original host/run context, allowing exact
portable replay. An original record not yet represented in the model can receive
its explicitly supplied first normalization context. Original source retention
grants no current artifact, daemon, policy or network permission.

One inert `runtime-import-source` observation on the existing HOST binds the
original manifest ID, content hash and exact offline provenance. File mode
retains explicit non-secret actor/read-consent references; an externally acquired
retained record leaves them unknown. Exact replay preserves original descriptions
without creating a read grant. Same-byte acquisitions remain distinct manifests.
This source fact is folded into the SDK's same one in-memory revision, followed
by one model save; it adds no receipt, job or competing store.

## Explicit Kubernetes List selections

```text
1337 runtime import kubernetes-list WORKSPACE
  (--file FILE --owner ACTOR_REFERENCE --read-consent-reference CONSENT_REFERENCE
   | --evidence sha256:MANIFEST)
  --cluster OBJECT_REFERENCE --scope SCOPE_ID --run RUN_REFERENCE
  --expected-revision MODEL_REVISION
  --expected-workspace-revision WORKSPACE_REVISION
  [--provider-version DECLARED_VERSION]
```

Kubernetes selection requires an existing declared ASSET with
`asset_type=kubernetes-cluster`, a bounded literal `cluster_id` and matching
`kubernetes-cluster:<cluster_id>` identity. No cluster, context or HOST is created
or selected implicitly. `--cluster` is required for this profile, while `--host`
belongs only to Docker inspect. Validate the current anchor before any raw read.

The same explicit read consent, physical identity guards, actual observation
times and one-MiB ceiling apply. Retain original `kubernetes-list` /
`application/json` bytes with source `inventory.kubernetes-list` and source version
`owned-kubernetes-list-v1`. Selected retained manifests are identity/profile
preflighted without reading blobs, then checked against the owning workspace/scope
before existing retained-evidence verification. Retained mode supplies no new-file
consent or provider-version override and preserves original cluster/run context.

The unchanged SDK accepts only its bounded supported `v1` / `List` export profile.
Unsupported kinds, incomplete pagination, malformed or contradictory resources
fail normalization without a saved graph. Original bytes are **not redacted**:
callers must provide non-sensitive owned exports. A refused export can still have
confirmed original acquisition; the command does not pretend that raw retention
was rolled back. The command launches no kubectl/API operation, including
Secret/ConfigMap retrieval.

One original-manifest-bound `runtime-import-source` observation is retained on
the selected cluster ASSET. Resource/container declarations, nominal RBAC and
configured selector/Ingress/Service/NetworkPolicy associations keep SDK meanings.
Effective permissions, enforcement, image digest domains and unassessed physical
reachability remain UNKNOWN. Prior facts and operator triage survive refresh;
same-byte acquisitions remain distinct original manifests.

## Saves and terminal outcomes

Both source modes preflight every already known Docker/Kubernetes original
before generic workspace/report verification can read evidence. The scan covers
workspace manifest IDs, model custody IDs even after a lost workspace
acknowledgement, and retained workspace/model raw references. It checks the
closed profile, original manifest identity/context, one-MiB ceiling, actual blob
size/physical ownership and compatible same-digest or same-locator aliases before
raw access.
Every manifest named by original runtime custody must match that custody's old
profile, source hash/version, attribution, read descriptions and anchor before
role classification. A different role cannot make a custody-owned original
unrelated evidence. The unchanged validator also accepts legacy null read fields.
Each older original retains its own scope/provider attribution; budget checks
neither adopt missing custody nor grant execution authority. Unrelated evidence
keeps its existing owner's limits. Existing Docker custody fields and both SDK
profiles remain unchanged.

The handler verifies owning model/workspace bases, applies the existing bounded
SDK in memory, saves through model CAS, then retains verified raw/manifest/scope/
object references through workspace CAS. Both owners are reopened for observed
snapshot changes. An acknowledged original replays without changing the model,
including after a later import updates canonical attributes. Replay still
verifies the original bytes and saved contributions. A model-only acknowledgement
can recover its missing references through the workspace owner. References from
other unacknowledged imports remain pending. A fully acknowledged exact replay
preserves both owners' bytes.
Configured image/package identities, finding disposition and unknown facts retain
the SDK's meanings; configured associations do not prove reachability.

JSON terminal summaries use schema version `1` and separate `acquisition_commit`,
`model_commit` and `workspace_commit` values: `not-attempted`, `confirmed`,
`not-committed` or `unknown`. Summary fields contain immutable IDs, hashes,
counts/revisions and fixed diagnostic categories rather than raw source or
rejected argument values. Retained selection confirms existing acquisition
verification without claiming a new read of a selected external file.

Success returns `0`; invalid grammar/read-consent/configuration returns `2`;
integrity, normalization, conflict/busy or save failure returns `4`; interruption
returns `130`. Failed interpretation can leave legitimately acquired raw evidence.
A save error can occur after replacement: unknown acknowledgement is honest,
and the operator must reopen before retrying. A confirmed model commit followed
by failed workspace retention remains a failed partial result. The handler never
deletes evidence, removes someone else's writer lock or rolls back another
owner's state. Separate model/workspace CAS does not promise one atomic global
transaction.

## Review retained Docker isolation declarations

Select the exact Docker inspect acquisition returned by a successful workspace
import. The review verifies the acknowledged manifest, raw bytes and current
saved container memberships.

```bash
1337 runtime review-docker-isolation WORKSPACE --evidence sha256:MANIFEST --json
```

Rows retain the inspect array index and existing container, host containment
and image-use references. A selected no-new-privileges, AppArmor or Seccomp
option retains its original `SecurityOpt` list index. The recorded
`AppArmorProfile` category stays separate from the requested option.
Custom names, paths and profile contents stay in the original evidence.
A missing list has `security_opt_recorded: false`. An empty recorded list
has `security_opt_recorded: true` and null declarations. Effective isolation
is reported as `not-assessed`. See [ADR 0178](adr/0178-retained-docker-isolation.md).

## Review retained Docker lifecycle diagnostics

Select one exact Docker inspect manifest acknowledged by a successful
workspace import. The read-only review verifies its saved import observation,
exact original bytes, scope and current container, host containment and
image-use membership. It also works after workspace relocation.

```bash
1337 runtime review-docker-lifecycle WORKSPACE --evidence sha256:MANIFEST --json
```

The schema-1 result identifies the saved revisions, original manifest, source
hash, observation, host and scope. Rows retain their original array order,
canonical membership references and the reported running, status and health
fields. Each row's `lifecycle` object records these additional observations:

| Result field             | Source field       |
| ------------------------ | ------------------ |
| `reported_restart_count` | `RestartCount`     |
| `reported_restarting`    | `State.Restarting` |
| `reported_paused`        | `State.Paused`     |
| `reported_oom_killed`    | `State.OOMKilled`  |

Each provided value has a `source_pointer` into the original JSON, such as
`/0/State/OOMKilled`. Missing or null fields remain unknown. The count accepts
integers from zero through 9,007,199,254,740,991, and flags accept JSON booleans.
Invalid values fail the review with `integrity` and exit code `4`. These are
reports from the selected acquisition. Raw health logs and state error text
are available only in the original evidence. The diagnostics are computed
from the retained bytes at review time.

## Review a retained Kubernetes rollout

Select the exact manifest returned by a successful Kubernetes List import.
The review uses the verified original and its acknowledged workspace and model
memberships. An existing or relocated workspace supplies all required input.

```bash
1337 runtime review-kubernetes-rollout WORKSPACE --evidence sha256:MANIFEST --json
```

The result is bounded to 128 KiB. It includes the manifest and original byte
hash, the saved owner pins, and the workload reference and original resource
observation for each captured `apps/v1` Deployment and StatefulSet, in UID
order. `configured_replicas`
comes from `spec.replicas`. `metadata_generation` comes from `metadata.generation`.
The `reported_*` fields come from the captured `status`. They include
`observedGeneration`, `replicas`, `updatedReplicas`, `readyReplicas` and
`availableReplicas`, plus `unavailableReplicas` for Deployments and
`currentReplicas` for StatefulSets. Kubernetes defines these fields in the
[Deployment API](https://kubernetes.io/docs/reference/kubernetes-api/apps/deployment-v1/)
and [StatefulSet API](https://kubernetes.io/docs/reference/kubernetes-api/apps/stateful-set-v1/).

Null and omitted values are reported as `null`. Counts and generations require
nonnegative int32 and int64 values, respectively. Conditions, revision names
and unrelated status fields stay in the original evidence. Effective rollout,
status freshness and physical reachability remain unknown. Equal generations
still describe the retained source only.

Malformed selected fields refuse the review and remain compatible with v1
List import and replay. Success returns `0`, invalid selection returns `2`,
invalid evidence or an observed owner conflict returns `4`, and interruption
returns `130`. Failure includes a fixed category. The review is read-only across
model, workspace and evidence owners. See [ADR 0079](adr/0079-owned-offline-kubernetes-runtime-import.md#retained-workload-rollout-review).

## Observe a local Kubernetes resource

Select one existing cluster ASSET in the workspace and a JSON kubeconfig for that
cluster. The context must reference a single cluster at a literal loopback HTTPS
address and a single user with a client certificate and key. Specify physical
PEM files in the same directory as the kubeconfig. The client verifies the
server certificate and requires TLS 1.2 or newer. It reads no default context.

Register the exact URL (including the page limit for a list) and the literal
IP address as allowed targets in the workspace scope. Grant the appropriate
SAFE capability to `runtime.kubernetes` with no additional privileges. The
identity needs only the matching Kubernetes `get` or namespaced `list` right.

| Purpose                     | Capability                         | Selected API path                           |
| --------------------------- | ---------------------------------- | ------------------------------------------- |
| Named resource metadata     | `runtime.kubernetes.metadata`      | One object by kind, namespace and name      |
| One namespace page          | `runtime.kubernetes.inventory`     | One namespaced collection with `?limit=N`   |
| Named or page configuration | `runtime.kubernetes.configuration` | Same named or collection selection          |
| Deployment replica counts   | `runtime.kubernetes.scale`         | One named Deployment's `/scale` subresource |

```bash
1337 runtime observe-kubernetes-resource WORKSPACE --cluster "$CLUSTER_REFERENCE" \
  --kind Deployment --namespace owned-inventory --name owned-demo \
  --context local --kubeconfig ./kubernetes/context.json --policy ./runtime-policy.json \
  --scope live --evidence "$INVENTORY_MANIFEST" --json

1337 runtime inventory-kubernetes-namespace WORKSPACE --cluster "$CLUSTER_REFERENCE" \
  --kind Pod --namespace owned-inventory --limit 8 --configuration \
  --context local --kubeconfig ./kubernetes/context.json --policy ./runtime-policy.json \
  --scope live --json

1337 runtime review-kubernetes-rollout WORKSPACE --evidence "$INVENTORY_MANIFEST" \
  --namespace owned-inventory --deployment owned-demo --context local \
  --kubeconfig ./kubernetes/context.json --policy ./runtime-policy.json --scope live --json
```

The named read can select a previously unknown object. An optional acknowledged
original binds the observation to the saved cluster and UID and compares its
opaque resource version. A different UID fails the operation. For Namespace,
ClusterRole and ClusterRoleBinding, omit the namespace and specify the object
name. Cluster-wide list operations are outside the profile.

The page limit ranges from one to eight. A partial page sets `complete` to
false. Pagination tokens stay private and are never followed. Metadata-only
reads request Kubernetes PartialObjectMetadata. Add `--configuration` to
request the independently authorized allowlist of workload declarations,
container images and flags, service ports, RBAC declarations and subject
counts. `reported_pod_phase` comes from Pod status. Configured images and
authorization rules do not determine runtime image use or effective privileges.

The CLI reports the context, workspace, cluster, policy, scope, exact target,
time and response SHA-256. One five-second deadline covers the verified GET.
Named metadata and scale responses are limited to 16 KiB, namespace pages
and configuration responses to 64 KiB. No model or evidence writes occur.
The optional scale operation compares the saved Deployment UID with the Scale
response. It returns both opaque resource versions, their equality, and desired
and reported replicas, including zero. A changed version with the same UID is a
new observation. A missing version in an older original leaves equality unknown. With only `--evidence`,
the rollout command continues to read the saved inventory offline.

## Correlate a retained Docker inspect with a native scan

Use the Internal SDK view with the exact original Docker inspect evidence
manifest and successful native image completion receipt. Both acquisitions
must belong to the selected workspace and can have separate original scopes.
Supply the config image identity explicitly.

```python
from fuzzy1337.docker_runtime_view import ViewRetainedDockerImageUse

view = ViewRetainedDockerImageUse(
    workspace_root, inspect_record_reference, scan_completion_record_reference, config_image,
)
```

The SDK verifies the original import source observation, the original native
scan completion and the same config digest. It also verifies current saved
canonical container and image memberships and exact original observations.
If a container now references a different image, an old relationship alone
cannot establish the selected membership. Rows carry original inspect array
positions, containment and image-use references, and the original reported
running, status and health fields. These fields describe the selected inspect
acquisition. The same view supports the retained originals after workspace
relocation. See [ADR 0165](adr/0165-retained-docker-image-use.md).

## Correlate retained Kubernetes declarations with a native scan

Select one acknowledged Kubernetes List, one successful native image scan
completion and one literal `repository@sha256:…` declaration. Both originals
must belong to the same saved workspace. Their original scopes may differ.

```python
from fuzzy1337.kubernetes_runtime_view import ViewRetainedKubernetesImageUse

view = ViewRetainedKubernetesImageUse(
    workspace_root, list_record_reference, scan_completion_record_reference,
    repository_digest,
)
```

The Internal SDK requires the exact repository and digest text in the original
Kubernetes declaration and the scan stdout's `Metadata.RepoDigests`. It also
requires the selected declarations, containment relations and original
observations to remain attributable in the saved workspace. The view relates a
Pod or workload template declaration to a provider-reported alias. The registry
descriptor kind and running image remain unknown. The native receipt separately
identifies its admitted config image. The result is bounded, read-only and
portable after workspace relocation. See [ADR 0172](adr/0172-retained-kubernetes-image-declarations.md).

Supply the optional `manifestRecordReference` argument to bind the declared
digest to an acknowledged original OCI image manifest. The manifest must share
the native scan acquisition’s artifact scope. The Kubernetes List keeps its
separately granted cluster scope. The view verifies the manifest’s
`config.digest` against the config saved by the successful native scan. A
Running Pod with a matching regular container name, running state, containerd
ID and reported manifest image ID can then expose `reported_runtime_use`.
Templates, missing status and waiting instances keep this field null.
The full fields, limits and custody requirements are in ADR 0172 above.

## Functional proof and remaining scope

The Docker isolation and lifecycle reviews and Kubernetes rollout review
reopen the selected original manifest before returning their results. A
missing or changed manifest refuses the entire review. The original blob
is read only during its initial verification.

The Docker and Kubernetes image-use reviews also reopen the selected
runtime manifest, the image scan completion receipt and the capture
manifests. The reviews verify those original records before publishing
the image-use associations.

Tests exercise the actual installed console subprocess and public handler with
the handwritten owned Docker
fixture/oracle, source acquisition, SDK normalization, durable owner saves,
reopen/relocation/retained replay and existing JSON/SARIF export. The known-answer
configured-condition oracle remains six positives, zero false positives/misses
and three explicit negatives. Missing facts and selected unassessed reachability
remain UNKNOWN; prior image facts and operator triage survive refreshed evidence.
Failure tests cover input/path/consent/host/scope/source refusal, bounded original
reads, exact provenance, competing writers and acknowledgement loss before and
after real committed saves. Network/process tripwires enforce offline behavior.
The installed-console workflow creates workspace/scope through their public
commands, seeds an explicit synthetic literal HOST through the SDK, and exercises
new-file import, prior image facts, refreshed triage, relocation, exact retained
replay, authoritative reopen and JSON/SARIF export. Console refusal cases include
missing consent/source, stale model/workspace pins, physical links, malformed
input and existing owner locks. Registered dispatcher tests retain truthful
unknown acknowledgements before/after actual owner replacement and interruption.

These checks cover the Docker export importer. The [local Docker collector](#collect-a-selected-local-docker-workload)
has its own running and stopped container acceptance.

The Kubernetes console workflow preserves its independent 25-object, 46-relation,
three-finding oracle and one source custody observation: three true positives,
zero false positives/misses and three explicit negatives. It exercises original
file acquisition, cluster/scope setup, model/workspace CAS, refreshed triage,
relocation, source-deleted retained replay, public reopen and JSON/SARIF consumers.
Refusal and tripwire tests cover profile/context preflight before raw reads,
unsupported exports, stale bases, physical links, owner locks and acknowledgement
loss before/after actual replacement. For the live Kubernetes collector, see
[local API acceptance](KUBERNETES_INVENTORY.md#repeat-the-installed-kubernetes-inventory-acceptance).
Actual privileges, reachability and image use require separate evidence.

## Verify runtime relationships on a disposable node

The Docker acceptance compares a running container and the same stopped
container with their original inventory receipts. It checks the configured
image, network, volume and port associations in the saved model. The Kubernetes
acceptance compares a named Deployment and Pod with a second, read-only API
observation of their UIDs, resource versions, container image and security-context
fields. A CRI inspection on the node independently confirms the running
container ID. The other Pod selects a hostname absent from the node labels. The
scheduler reports it as unschedulable, with phase Pending and no container ID. Each Kubernetes case exports the relocated workspace and verifies
the digest of its original inventory.

Run the two checks locally. Use a disposable Linux amd64 node named
`owned-node` running K3s v1.32.13+k3s1 with containerd and kubectl. The
kubeconfig must select its loopback server at `https://127.0.0.1:6443`.
The Kubernetes check requires administrative access in that disposable cluster,
OpenSSL, a C compiler with static libc, and the matching kubectl and k3s binaries.
The Docker check requires a local Docker Engine, access to its Unix socket,
the Docker CLI and a C compiler with static libc.
Install the candidate wheel non-editably into the test environment.
From the checked-out source, create an image containing the static C idle
program, import it into that node and run the installed product workflow.

```bash
mkdir -p _build/runtime-evidence
python -m tests.functional.owned_kubernetes_idle_image _build/runtime-evidence/idle.tar
k3s ctr --namespace k8s.io images import _build/runtime-evidence/idle.tar
FUZZY1337_OWNED_K3S_CONFIG=/path/to/disposable-node.yaml \
FUZZY1337_OWNED_K3S_RECEIPT="$PWD/_build/runtime-evidence/kubernetes.json" \
python -m pytest -n0 --no-cov -o addopts= tests/functional/owned_runtime_relationships.py \
  --junitxml=_build/runtime-evidence/kubernetes.xml
python -m tests.functional.owned_docker_inventory --receipt _build/runtime-evidence/docker.json
```

The test creates objects in a fresh `owned-relationships` namespace and issues
a short-lived certificate for a reader restricted to GET on the three named
resources. Deletion uses the UID returned by each create. The test reuses
a namespace name and confirms that a stale UID cannot delete its replacement.
The working directory holds that certificate and the original CRI
record during verification. The Kubernetes receipt includes resource identities,
original and response digests, the CRI state and hashed container identity.
The result describes reported runtime state and configured relationships.
Effective permissions, network reachability and vulnerability coverage require
independent evidence.

## Collect a selected local Docker workload

On Linux, `runtime collect-docker` can observe one explicitly selected container on a local Docker Engine. Supply a full container ID, the canonical HOST for that engine, an absolute physical Unix socket path and the exact installed Docker executable and its SHA-256. Start with a read-free plan.

```text
1337 runtime collect-docker WORKSPACE --container FULL_CONTAINER_ID --host HOST_REFERENCE
  --docker DOCKER_EXECUTABLE --docker-sha256 EXECUTABLE_SHA256 --socket SOCKET --plan --json
```

Register and allow the returned artifact target in the workspace scope. Grant the SAFE `runtime.docker-inspect` capability for adapter `inventory.docker-live` and privilege `local-docker-read` in the operator policy. The same selection can then be run with an explicit read consent and the current revisions.

```text
1337 runtime collect-docker WORKSPACE --container FULL_CONTAINER_ID --host HOST_REFERENCE
  --docker DOCKER_EXECUTABLE --docker-sha256 EXECUTABLE_SHA256 --socket SOCKET
  --scope SCOPE_ID --policy POLICY_JSON --owner ACTOR --read-consent-reference CONSENT
  --run RUN --expected-revision MODEL_REVISION --expected-workspace-revision WORKSPACE_REVISION
  --approve-local-read --json
```

The result contains the exact projected Docker stdout manifest in `inventory_manifest` and the live execution record in `receipt`. The latter binds the selected container and host, recorded socket mode, executable digest and stdout digest. Captured configuration excludes environment, labels, commands and health logs. The inventory includes configured privilege and resource relationships. The image identity is a Docker config digest. When `capture_workspace_commit` is `confirmed` and subsequent import fails, fix the reported cause and use `runtime import docker-inspect --evidence` with the original host, scope, run and current revisions. The retained retry performs no Docker operation. See [ADR 0184](adr/0184-owned-local-docker-inventory.md).
