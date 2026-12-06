# ADR 0074: Owned Kubernetes List inventory

Status: Accepted for the experimental offline input profile

## Context

Tasks #151 and #152 need attributable Kubernetes inventory, nominal RBAC and
configured relationships. A supplied export cannot establish completeness,
effective authorization, CNI enforcement, running container image identity or
physical reachability. Kubernetes objects can contain credentials and arbitrary
private annotations, labels, commands and environment values.

## Decision

Add one explicit `ApplyVerifiedKubernetesList` library interface for immutable
`kubernetes-list` / `application/json` evidence in the current workspace. Require
source `inventory.kubernetes-list`, source version `owned-kubernetes-list-v1` and
exact scope, provider version, observation time and original reference matches.
Offline attribution has no invented invocation or execution result. Revalidate
exact runtime contract types and reconstruct frozen contracts before owner reads.
The caller declares an existing ASSET anchor with `asset_type=kubernetes-cluster`,
a bounded literal `cluster_id` and identity key `kubernetes-cluster:<cluster_id>`.

Accept only a nonempty bounded `v1` / `List` document. Require every exported
resource to have a unique UID, kind/name/namespace coordinate and supported API
version. Unsupported kinds, including Secret and ConfigMap, fail before resource
normalization. Reuse existing ASSET and SERVICE types, canonical observations,
Findings and CONTAINS / RELATED_TO associations. Resource identities include the
declared cluster reference, API version, kind and UID. Never synthesize missing
resources or interpret an export as a complete live cluster inventory.

The supported kinds are Namespace, Pod, Service, ServiceAccount; apps/v1
Deployment, StatefulSet, DaemonSet and ReplicaSet; batch/v1 Job and CronJob;
networking.k8s.io/v1 Ingress and NetworkPolicy; and rbac.authorization.k8s.io/v1
Role, ClusterRole, RoleBinding and ClusterRoleBinding. Normalize selected container
image declarations and explicit security booleans, service ports, nominal RBAC
rules and ServiceAccount references. Labels and selector requirements are used
only transiently to compute same-export pod matches; no label value is projected.
Owner references require exported UID/kind/name/namespace agreement. Ingress
service backends and policy-selected pods describe configuration only.

Keep missing values unknown. Do not infer a default ServiceAccount, effective
permissions, aggregate ClusterRole semantics, NetworkPolicy enforcement or CRI
image digest domains. User/Group subject names, credentials, arbitrary labels,
annotations, environment, commands, Secret references and imageID status values
are not projected. Direct configured privileged/host-namespace and RBAC wildcard
Findings are OPEN advisories and preserve existing operator triage on refresh.

Validate the complete source and batch before one in-memory application. Existing
workspace/evidence/model owners remain authoritative; the caller performs CAS
persistence. Explicit RELATED_TO selection by ProjectReachability remains UNKNOWN
without separately admissible original proof. The importer performs no API call,
subprocess, kubectl action, policy grant, remediation or schema transition.

## Consequences

Original bytes and owning manifests survive import, model save/reopen and workspace
relocation. Replay is deterministic and a no-op. Strict byte, node, depth, string,
resource, collection and relationship ceilings reject excess rather than producing
partial success. Forged contracts, foreign workspaces, incomplete paginated Lists,
contradictory identities and unsupported selected structures fail closed.

The complete original JSON scan validates UTF-8 strings and their byte budgets
without imposing selected-field single-line semantics on ignored values. This
admits bounded multiline annotations as inert original data, consistent with
[Kubernetes annotation strings](https://kubernetes.io/docs/concepts/overview/working-with-objects/annotations/).
Every selected source-field reader retains its control-character restrictions.
No annotation text is projected, executed or included in diagnostics; exact
original custody, limits, supported kinds and portable replay remain unchanged.

Both tasks remain partial: live discovery, full privilege validation, arbitrary
resource/API support and physical network/security acceptance need separate work.

Semantics are grounded in the primary Kubernetes references for
[RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/),
[labels and selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/),
[Services](https://kubernetes.io/docs/concepts/services-networking/service/),
[NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
and [owners](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/).

## EndpointSlice inventory

Extend the owned v1 `List` with `discovery.k8s.io/v1` EndpointSlice resources.
Slices use the existing cluster-scoped UID identity, ASSET attributes, export
provenance and model persistence. Select only the reported address type, record
count and explicit readiness counts. Bound each slice by a caller-tightenable
ceiling of 1,000 records within the existing byte, depth and node limits.
The existing general collection budget stays separate. Readiness remains
unspecified when omitted from the export. Individual endpoint details stay in
the original evidence.

Resolve the standard Service label to an exported Service in the same
namespace. Record a descriptive association through the existing relation
owner with physical reachability unknown. The existing owner-reference profile
continues to apply to supported owners. See [EndpointSlices](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/)
and the [EndpointSlice API](https://kubernetes.io/docs/reference/kubernetes-api/discovery/endpoint-slice-v1/).

## PodDisruptionBudget inventory

Admit `policy/v1` PodDisruptionBudget in the existing original List profile.
Use the existing namespace and exported UID identity, model/evidence owners and
selector associations. Preserve bounded IntOrString thresholds and the two
supported configured unhealthy-Pod eviction policies. A null or omitted selector
supplies no matches. An explicitly empty selector supplies all exported Pods in
its namespace without requiring labels, consistent with the `policy/v1` API.
Nonempty requirements use the existing bounded matching for known label data.
Status, availability and enforcement remain outside the configured association.
Import and replay reuse the existing owner-reference validation and source profile.
See the [PodDisruptionBudget API](https://kubernetes.io/docs/reference/kubernetes-api/policy/pod-disruption-budget-v1/).

## HorizontalPodAutoscaler inventory

Admit `autoscaling/v2` HorizontalPodAutoscaler resources in the existing original
List and preserve their namespaced UID identity. Retain the supplied scale target
reference, configured replica bounds and separately reported replica counts.
Omitted optional values remain unknown. Resolve only explicit `apps/v1`
Deployment, StatefulSet and ReplicaSet targets with the matching kind, name and
namespace in the same export. Use the existing descriptive relation and original
provenance. Effective scaling and status freshness remain unknown. Keep metrics,
scaling behavior and unselected status in the original evidence, and preserve the
existing owner-reference profile. See the
[HorizontalPodAutoscaler API](https://kubernetes.io/docs/reference/kubernetes-api/autoscaling/horizontal-pod-autoscaler-v2/).


## Native typed resource lists

The offline importer also accepts one complete native collection at the exact
API version of the selected resource kind. The envelope supplies omitted item
types. Explicit item types must agree with it. Mixed `v1/List` inputs keep their
existing per-item type requirements, quotas and original-byte custody.
