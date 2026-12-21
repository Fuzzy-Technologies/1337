# Retained Kubernetes service and authorization evidence

`ViewRetainedKubernetesPolicy` reads an acknowledged Kubernetes List, observed
client and workload records, one Traefik access event, and one Kubernetes API
server audit event. It verifies the recorded HTTP delivery through the selected
Ingress, Service and Pod. The API decision concerns one read of a named
ConfigMap by the bound Pod's ServiceAccount.

The view checks source digests, original UIDs and resource versions, existing
canonical model relations and the original observations behind them. It keeps
actual service delivery and workload authorization in separate fields. A
configured NetworkPolicy retains the `UNKNOWN` enforcement state. An optional
image selection links the same Pod's reported container identity to its
verified native scan, OCI manifest and saved findings.

See the [operator procedure](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/KUBERNETES_POLICY_VIEW.md)
for the scope, profiles and proof admission rules.

::: fuzzy1337.kubernetes_policy_view
