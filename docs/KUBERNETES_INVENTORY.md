# Owned Kubernetes inventory

`fuzzy1337.kubernetes_inventory` provides an Experimental offline library profile
for one explicitly supplied, caller-owned Kubernetes JSON export. It performs no
cluster discovery, API request, kubectl execution, policy update or native process
operation. The separate [local Kubernetes commands](RUNTIME_IMPORT.md#observe-a-local-kubernetes-resource)
read one named resource or one bounded namespace page through an explicitly
selected context. See the local acceptance procedure below.

The caller supplies an existing persisted model snapshot and declared ASSET anchor
in the same workspace. The anchor has `asset_type=kubernetes-cluster`, a literal
bounded `cluster_id`, and identity key `kubernetes-cluster:<cluster_id>`. The
importer revalidates the current persisted basis before evidence reads and again
before applying the candidate. Model persistence remains caller-owned CAS.

On malformed input, the SDK reports a fixed diagnostic. The decoder and address-parser
exceptions cannot expose the rejected document or field through that diagnostic. The
original remains in the evidence store under the existing read permissions.

## Original source profile

Supply immutable evidence with role `kubernetes-list`, media type
`application/json`, source `inventory.kubernetes-list` and source version
`owned-kubernetes-list-v1`. The source workspace, scope, optional provider version,
observation time and exact evidence reference must match `ModelProvenance`.
Offline provenance has no invocation digest or execution result.

The original is a nonempty mixed `v1/List` or a typed collection for a resource kind
and API version in the table below. A native `apps/v1/DeploymentList`, for example,
supplies the kind and version for its items. Any explicit item types must agree with
the envelope. Mixed lists require explicit types on each item.
Every item requires a unique lowercase UUID UID and unique kind/name/namespace
coordinate. A List with a nonempty continuation token or remaining items is
refused. JSON duplicate keys, non-finite numbers and malformed selected fields
fail closed. Unsupported item kinds fail before resource normalization.

The complete JSON tree retains its UTF-8, depth, node and 4,096-byte-per-string
bounds. Ignored strings can contain JSON-escaped line breaks, tabs and other
valid string characters: for example, a multiline release-note annotation does
not invalidate an otherwise supported saved export. These values remain only in
the original evidence and are never normalized, evaluated or printed. Selected
names, image declarations, labels and other inventory facts still require their
existing single-line field grammar. Malformed JSON, invalid Unicode scalar values
and strings above the byte ceiling continue to refuse the complete import.

| API version                    | Supported resource kinds                           |
| ------------------------------ | -------------------------------------------------- |
| `v1`                           | Namespace, Pod, Service, ServiceAccount            |
| `apps/v1`                      | Deployment, StatefulSet, DaemonSet, ReplicaSet     |
| `autoscaling/v2`               | HorizontalPodAutoscaler                            |
| `batch/v1`                     | Job, CronJob                                       |
| `discovery.k8s.io/v1`          | EndpointSlice                                      |
| `networking.k8s.io/v1`         | Ingress, NetworkPolicy                             |
| `policy/v1`                    | PodDisruptionBudget                                |
| `rbac.authorization.k8s.io/v1` | Role, ClusterRole, RoleBinding, ClusterRoleBinding |

Secret, ConfigMap, Node, Endpoints, custom resources, other collection shapes
and other versions are outside this profile. No Secret value is normalized or
acquired by the importer. Original evidence is preserved exactly and is **not
redacted**: the caller must provide an owned, non-sensitive export. Unsupported
kind rejection cannot remove values from a record the caller already acquired.

## Selected facts and relationships

Resource identities include the cluster reference, supported API version, kind
and UID. Namespace/resource containment and owner references describe the supplied
export. Owner references require exact exported UID/kind/name/scope agreement;
missing owners remain unresolved and never create synthetic resources.

Pod and workload templates retain declared regular, init and ephemeral containers,
configured image references and explicit security booleans. Templates remain
declarations; they never become runtime Pods. Missing flags and ServiceAccount
names stay unknown. Image tags, manifest-like configuration and opaque CRI
`imageID` status values never become image config or manifest identities.

An opt-in [retained rollout review](RUNTIME_IMPORT.md#review-a-retained-kubernetes-rollout)
reads recorded replica counts and generations from an already acknowledged
Deployment or StatefulSet original. The review alone interprets those fields,
so historical replay uses the original v1 inventory rules.

A declared image can name a bracketed IPv6 registry, with or without a numeric
port: for example, `[2001:db8::10]:5000/owned/app:retained` or
`[2001:0DB8::11]/owned/sidecar@sha256:...`. The address is checked locally as
an IPv6 literal, while the complete original image string is retained exactly.
No registry name is resolved, address contacted, repository fetched or digest
domain inferred. Malformed brackets/addresses, zone identifiers, URI schemes and
unsupported image suffixes refuse the complete candidate. Original byte/string
limits, ordinary registry declarations and retained profile identity are unchanged.
This syntax follows the bracketed registry domain in the
[image-reference grammar](https://github.com/distribution/reference/blob/main/reference.go)
and [registry-domain expression](https://github.com/distribution/reference/blob/main/regexp.go);
it does not establish that the declared registry or image exists.

Services retain configured type, literal cluster IP and selected ports. Their
nonempty equality selector maps can match explicit labelled Pods in the same
export and namespace. Workload and NetworkPolicy LabelSelectors support
`matchLabels` plus ANDed `In`, `NotIn`, `Exists` and `DoesNotExist` requirements.
`NotIn` admits an absent key on known label data; missing label data stays unknown.
Empty Service selectors select no automatic backend. Label keys/values and
selector requirements are used transiently and are never projected.

EndpointSlices retain their reported address type, endpoint record count and
counts of explicit ready, explicit not-ready and unspecified readiness flags.
An empty endpoint array has zero counts. An omitted or null array has unknown
counts. The profile admits the API's IPv4, IPv6 and deprecated FQDN address
types and up to 1,000 records per slice within the original document limits.
These are facts reported in the supplied export, with physical reachability
unknown. See the [EndpointSlice API](https://kubernetes.io/docs/reference/kubernetes-api/discovery/endpoint-slice-v1/).

A `kubernetes.io/service-name` label can link the slice to a Service in the
same namespace and the same export. Endpoint addresses, ports, topology and
target references stay in the original evidence. See [EndpointSlice ownership](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/#ownership).

PodDisruptionBudgets retain the configured `minAvailable` or `maxUnavailable`
as an original nonnegative 32-bit count or percentage from 0% to 100%, plus the
explicit `IfHealthyBudget` or `AlwaysAllow` unhealthy-Pod eviction policy.
Omitted values stay unknown. A null or omitted selector contributes no Pod
associations. An empty `policy/v1` selector matches all exported Pods in the
same namespace, including Pods with missing label data. A nonempty selector
uses the existing LabelSelector profile on known labels within that namespace.
The associated Pods describe configuration. Current availability and effective
enforcement stay unknown. Status fields and raw label values stay in the
original evidence. See the [PodDisruptionBudget API](https://kubernetes.io/docs/reference/kubernetes-api/policy/pod-disruption-budget-v1/).

HorizontalPodAutoscalers retain configured minimum and maximum replica counts
separately from the current and desired counts reported in the supplied status.
Missing optional counts stay unknown. Counts fit the nonnegative int32 range,
with a positive maximum at least as large as any supplied minimum. An explicit
`apps/v1` scale target can link to an exported Deployment, StatefulSet or
ReplicaSet with the same kind and name in the autoscaler's namespace. An omitted
target API version or absent workload leaves the reference unresolved.
Effective scaling and status freshness stay unknown. Metrics, scaling behavior
and status conditions stay in the original evidence. See the
[HorizontalPodAutoscaler API](https://kubernetes.io/docs/reference/kubernetes-api/autoscaling/horizontal-pod-autoscaler-v2/).

RBAC objects retain supplied nominal rules, role references and exported
ServiceAccount subject associations. A RoleBinding can reference a ClusterRole
while retaining its namespace fact, and can name a ServiceAccount from another
namespace. Missing references remain unresolved. User/Group subject counts are
retained without copying their names. Aggregation, effective permissions and
authorization decisions remain unknown.

A nominal RBAC resource can name a hyphenated custom resource plural or its
subresource, for example `inventory-records` or `inventory-records/status`.
Hyphenated plurals use the Kubernetes DNS label grammar. The saved rule preserves
the original resource strings and makes no lookup of any resource definition.
See the Kubernetes [RBAC resource syntax](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)
and [custom resource name validation](https://github.com/kubernetes/apiextensions-apiserver/blob/master/pkg/apis/apiextensions/validation/validation.go).

Ingress retains Service backend/port associations. NetworkPolicy retains selected
Pods, explicit policy types and ingress/egress rule counts. Resource backends,
policy peer evaluation, CNI enforcement, route execution and TLS secret material
are not interpreted. Configured associations use existing CONTAINS/RELATED_TO
relations. When the same canonical endpoints carry several descriptions, the
relation retains an `associations` collection with separate original observations.

Direct configured privileged-container, host-namespace and nominal RBAC wildcard
conditions yield OPEN advisory Findings. RBAC suffix globs are included. No
condition proves effective permission, isolation failure, exploitability or
physical exposure. Existing operator triage survives refreshed original evidence.
The existing reachability consumer keeps explicitly selected edges UNKNOWN until
separate admissible original proof supplies an assessment.

Arbitrary labels, annotations, environment, commands, Secret references, tokens,
User/Group names and CRI imageIDs remain outside normalized attributes and errors.
Earlier canonical facts remain attributed to their existing sources; this bounded
profile does not withdraw previous inventory or establish snapshot completeness.

## Applying an explicit owned record

The workspace and cluster must already exist. Acquisition is an explicit caller
action; the importer does not search for exports or create storage.

```python
from pathlib import Path

from fuzzy1337.kubernetes_inventory import ApplyVerifiedKubernetesList
from fuzzy1337.model import LocalModelStore

# record is the existing immutable kubernetes-list evidence manifest;
# provenance exactly joins its source/scope/time/version/reference to the cluster.
workspace_root = Path("owned-workspace")
model_store = LocalModelStore(workspace_root)
basis = model_store.Open()
proposed, delta = ApplyVerifiedKubernetesList(
    basis,
    record,
    provenance,
    cluster_reference=cluster_reference,
    workspace_root=workspace_root,
)
saved = model_store.Save(proposed, expected_revision=basis.revision)
```

This code is a library call pattern, not an executable acquisition recipe.
`KubernetesInventoryLimits` has fixed maxima of 1 MiB original bytes, 128 exported
resources, 16 total containers per Pod/template, 32 selected collection entries
and 2,048 canonical relationships. The keyword-only `max_endpoints_per_slice`
defaults to 1,000 and can tighten the separate EndpointSlice record ceiling.
The decoder also caps depth at 24, nodes at 20,000 and original strings at 4,096
UTF-8 bytes. Zero, booleans, larger limits, subclass overrides and forged frozen
fields fail.
Excess or invalid input produces no partial saved graph. Existing model/evidence
owners enforce their additional canonical integrity and persistence limits.

Exact replay is a no-op and remains valid after workspace relocation. Original
bytes/manifests, source attribution and persisted findings remain unchanged by
import. The separate [owned runtime command](RUNTIME_IMPORT.md) now composes
explicit file or retained-manifest selection with this unchanged SDK, existing
declared cluster and independent CAS owners. The SDK adds no runtime dependency
or model schema version and performs no acquisition itself.

Design: [ADR 0074](adr/0074-owned-kubernetes-list-inventory.md).


## Repeat the installed Kubernetes inventory acceptance

Run this procedure on a Linux amd64 machine with OpenSSL, curl, Git, Python 3.13
and uv. It downloads three pinned upstream binaries, creates a temporary local
control plane, creates two synthetic Pods and registers a read-only mTLS identity.
The only network requests made by the installed inventory CLI go to the
certificate-verified loopback API. No kubelet or workload image pull is required.

```bash
mkdir -p _build/kubernetes-local
bash tools/prepare_owned_kubernetes.sh _build/kubernetes-local/bin
uv sync --locked --extra dev --no-install-project --python 3.13
uv build --wheel --out-dir _build/kubernetes-local/wheel
uv pip install --reinstall --offline --no-deps --python .venv/bin/python _build/kubernetes-local/wheel/*.whl
FUZZY1337_KUBERNETES_TEST_BIN="$PWD/_build/kubernetes-local/bin" \
  FUZZY1337_KUBERNETES_TEST_RECEIPT="$PWD/_build/kubernetes-local/receipt.json" \
  .venv/bin/python -m pytest -n0 --no-cov -o addopts="" -q \
  tests/functional/owned_kubernetes_inventory.py --junitxml=_build/kubernetes-local/junit.xml
```

Choose fresh destinations for the binary directory and receipt. The test
imports a real DeploymentList, compares the saved UID and resource version
with the live resource, and verifies metadata and selected configuration for
11 resource kinds. It checks a partial and complete Pod inventory page and a
separate live scale observation. It compares all 26 successful reads with
the API server's own metadata audit. A Secret selection, an unregistered
context, an unregistered namespace and a revoked grant each refuse before
an API request. Inspect `receipt.json` for the actual versions, digests,
page sizes, per-kind UIDs and cleanup result. The public receipt excludes
credentials, raw responses, environment, private labels and continuation tokens.
