# fuzzy1337.kubernetes_inventory

This Experimental offline input profile imports one caller-owned Kubernetes
mixed `v1/List` or supported typed Kubernetes JSON collection into the existing Security Object Model. It
performs no live discovery, cluster API call, kubectl execution or policy update.

`KubernetesInventoryLimits` and `ApplyVerifiedKubernetesList` are the supported
surface. All other helpers remain Internal. The importer requires an existing
declared cluster ASSET, the current persisted model basis, an immutable owning
`kubernetes-list`/`application/json` record and exact source/workspace/scope/version/
time/reference attribution. Exact typed inputs, frozen contracts and fixed
byte/resource/collection ceilings are revalidated before owning reads. Selected
source shapes and the current model basis are validated before atomic application.
The caller owns canonical model CAS persistence.

Supported namespaces, workloads, Pods, container declarations, Services, Ingress,
ServiceAccounts, nominal RBAC and NetworkPolicy metadata reuse existing canonical
types. Resource identities include the declared cluster and literal exported UID.
Same-export selector and owner-reference associations retain their configured
meaning; missing references do not create resources. Labels are used transiently
for selector matching and never projected. Arbitrary labels, annotations,
environment, commands, credentials, User/Group names and CRI imageIDs remain
outside normalized metadata. Unsupported item kinds, including Secret, are
refused before resource normalization. Original evidence remains exact and is
not redacted; callers must supply non-sensitive owned exports.

Configured image text also admits a valid bracketed IPv6 registry, optionally
followed by a numeric port. Local syntax validation retains the complete source
spelling without registry resolution, fetching, runtime image identity or a
digest-domain assertion. All original byte/string limits and other image
admission rules remain unchanged; malformed literals refuse the whole candidate.

The bounded original JSON scan permits escaped multiline annotation text without
copying it into inventory. UTF-8 and per-string byte limits still apply to ignored
strings; selected facts retain their existing single-line validation. Original
bytes are preserved without normalization through import and portable replay.

Direct OPEN advisory findings describe configured conditions and preserve operator
triage on refresh. Effective permissions, ClusterRole aggregation, CNI enforcement
and image digest domains remain unknown. Relations grant no authorization or
physical reachability; existing reachability projections remain UNKNOWN without
separate admitted proof. One in-memory transition supports exact no-op replay and
workspace relocation without a model schema change. For a local API read, use the separate scoped Kubernetes observation commands.

See [Owned Kubernetes inventory](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/KUBERNETES_INVENTORY.md)
and [ADR 0074](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/adr/0074-owned-kubernetes-list-inventory.md).

::: fuzzy1337.kubernetes_inventory
