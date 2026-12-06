# Scoped Kubernetes inventory

The installed CLI reads a named Kubernetes resource or one bounded page in a
selected namespace. It authenticates to a literal local address with the
operator's mTLS context and revalidates the scope and policy. A separate
configuration permission enables selected workload declarations, Pod phase,
service ports and role declarations. A named Deployment's scale can also be
compared with a retained original by UID and opaque resource version. Each observation records the response
digest. Raw responses, private metadata and credentials stay outside the result.

The functions below implement the internal contract for these CLI operations.
See the [operator guide](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/RUNTIME_IMPORT.md#observe-a-local-kubernetes-resource).

::: fuzzy1337._kubernetes_observation
