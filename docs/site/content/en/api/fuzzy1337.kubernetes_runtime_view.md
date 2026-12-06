# Internal retained Kubernetes image use

`ViewRetainedKubernetesImageUse` verifies a selected acknowledged List original,
a native image scan completion and a literal digest-qualified repository alias.
Rows retain original resource and container declarations and their saved
containment and observation references. With an alias alone, the running image
identity and registry descriptor kind remain unknown.

An optional `manifestRecordReference` supplies an acknowledged original OCI
manifest. Its digest must match the declaration and its config descriptor must
match the scanned config. Only an individually named regular container with
a running state and matching image ID in a Running Pod reports use. Waiting
containers and Deployment template declarations keep runtime use unknown.

`runtime review-kubernetes-rollout` reads the explicitly selected retained
List and shows saved Deployment and StatefulSet replica and generation
fields. Reported status stays attributable to the selected original.

::: fuzzy1337.kubernetes_runtime_view
