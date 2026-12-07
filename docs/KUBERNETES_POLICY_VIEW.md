# Review an observed Kubernetes service request

The Experimental runtime command compares the original records of a service
request to the selected configuration in an existing workspace. The supported
profile is one HTTP GET sent through Traefik and delivered to a named Pod through
a named ClusterIP Service. The application performs its own read of one known
ConfigMap in the same namespace. The native API audit event names the Pod and
ServiceAccount. An external HTTP client receives no workload identity or ability
to select what the application reads.

```text
1337 runtime review-kubernetes-policy WORKSPACE --evidence sha256:LIST
  --delivery sha256:DELIVERY --ingress-log sha256:INGRESS --audit sha256:AUDIT
  [--scan-completion sha256:SCAN --repository-digest DIGEST --image-manifest sha256:OCI]
  --json
```

All selections are original evidence already acknowledged by the workspace.
The review verifies selected bytes and reopens the existing model, then attaches
the original relation and observation reference for each chosen edge.

- The Kubernetes List contains the selected Namespace, Ingress, Service, Pod,
  NetworkPolicy, ServiceAccount, Role and, when selected, RoleBinding. Its
  `kube-system` Namespace UID identifies the observation boundary. Objects
  are keyed by both UID and resourceVersion. The ConfigMap pin contains name,
  UID and resourceVersion. Keep the ConfigMap data outside the export.
- `kubernetes-policy-delivery` holds the recording interval, original List digest,
  selected objects, actual client status and observed Pod record. Capture only
  synthetic or non-sensitive metadata. The receiver's request ID, API audit
  ID and observed status bind the two independent originals.
- `kubernetes-ingress-access` is one original JSON Traefik event. It must match
  the GET, request ID, active host rule, exact named numeric port, Service IP
  and request interval.
- `kubernetes-authorization-audit` is one original completed Metadata event.
  It records the exact GET, resource, Pod name and UID, ServiceAccount name and
  UID, and response. For HTTP 200 the server's RBAC reason and returned
  metadata must match the selected binding, role and original resource. HTTP 403
  cannot produce returned resource metadata.

The last three roles use `application/json`, source version `1` and source ID
`inventory.<role>`. Use the same owning workspace and scope and record an
observation interval covering the selected operation. Each role has a 16 KiB
limit. A declined proof returns a fixed integrity error.

The delivery object has `schema_version`, `cluster_uid`, `inventory_sha256`,
`namespace`, `client_started`, `client_finished`, `client_status`,
`components` and `receiver`. Each component has `name`, `uid` and
`resource_version`. The component names are `ingress`, `service`, `pod`,
`network_policy`, `service_account`, `role`, `role_binding` and `resource`.
`role_binding` may be null if the caller did not select one. The receiver
records `request_id`, `pod_uid`, `observed_at`, `audit_id`, `api_status` and
`resource`. For an allowed read, the receiver's resource contains the
`uid` and `resourceVersion` returned by the API in its metadata. For a denied
read it is null.

Confirmed delivery describes the observed request. Independently, the named
workload's read is `CONFIRMED` for HTTP 200 and `BLOCKED` for HTTP 403. The result
keeps the configured NetworkPolicy's enforcement `UNKNOWN`. The delivery step
links both saved route relations, the controller original and the receiver
original. The workload decision links the Pod, its ServiceAccount, Role,
selected RoleBinding when present and their recorded operation. The review
performs no cluster contact or graph discovery and does not change model or
workspace. Earlier or additional requests, other resource versions and other
identities require their own original records.

The optional image selection reuses the [retained runtime image verification](RUNTIME_IMPORT.md#correlate-retained-kubernetes-declarations-with-a-native-scan)
for a specifically observed container on that Pod, with its native completion
and exact OCI manifest. It displays the selected container and image references
and existing finding references on those exact subjects. An empty list records
no matching findings in the saved snapshot.

## Repeat the installed review

The local acceptance for #152 records two phases in one isolated guest. The
same Pod and ServiceAccount read the same ConfigMap before and after the
removal of the named RoleBinding. Traefik confirms both HTTP deliveries. A
named running sidecar is linked by digest to the retained image evidence from
[#377](https://github.com/Fuzzy-Technologies/1337/issues/377).
The replay attaches a configured posture advisory from the saved List and
verifies that an advisory for the HTTP handler is excluded from that sidecar's
results. These checks cover one recorded route and one explicit read.

```bash
FUZZY1337_KUBERNETES_POLICY_RECORDS=/owned/records \
FUZZY1337_RUNTIME_IMAGE_SOURCE=/owned/retained-image-evidence \
FUZZY1337_KUBERNETES_POLICY_RECEIPT=/owned/verified-policy.json \
python -m pytest -n0 --no-cov -o addopts="" \
  tests/functional/owned_kubernetes_policy_view.py \
  --junitxml=/owned/verified-policy.xml
```

Use the installed candidate wheel, the original records from the [local
acceptance task](https://github.com/Fuzzy-Technologies/1337/issues/152) and
the preserved `runtime-replay.zip` from #377.
