# Local Kubernetes policy-view acceptance

The successful run used one K3s v1.32.13+k3s1 cluster and its bundled Traefik
Ingress controller in a disposable Debian 13 virtual machine. QEMU used TCG
and no network interface. Two requests used the virtual node's local ingress.
A matched controller event and receiver record independently confirm each
HTTP 200 delivery through the same Service to the same Pod. The API server
audited the Pod-bound ServiceAccount's named GET of one ConfigMap using the
returned Audit-Id. Only its PartialObjectMetadata was returned.

| Observed operation | With named RoleBinding | After deleting the RoleBinding |
| --- | --- | --- |
| Ingress GET received by the Pod | HTTP 200 | HTTP 200 |
| Workload's named API GET | HTTP 200, allow | HTTP 403, forbid |
| Pod, ServiceAccount and ConfigMap identities | Recorded originals | Same |
| Named running sample sidecar | Scanned OCI manifest and config | Same |
| Temporary namespace | Created | Deleted before guest shutdown |

The records directory contains the selected original Ingress access and API
audit event bytes, the immutable Kubernetes export used for each observation
and the associated client/receiver description. The guest verified the
resourceVersions before and after each request. The product test uses the
existing runtime import and the installed Kubernetes policy review command.
It checks both original authorization events on their own exact source List and
rejects swapping the two events. The prior [Kubernetes NetworkPolicy checks](https://github.com/Fuzzy-Technologies/1337/issues/152#issuecomment-7474018780)
measured policy effects in separate clusters. This report retains the selected
policy relationship and only attributes the two observed deliveries to this
cluster.

The sidecar digest and independently retained native scan are reused from
[#377](https://github.com/Fuzzy-Technologies/1337/issues/377).
That native fixture reports no vulnerability findings. The local acceptance
derives two informational posture findings from an undeclared filesystem flag
in the real Kubernetes original. The selected sidecar finding is linked in
both results. An independently grounded finding for the separate HTTP
container is excluded. No ConfigMap values, authorizing token, credentials,
or key material are included.

The first diagnostic VM built the running Pod before the Helm install created
the Traefik Deployment. The second stopped when the receiver lacked a downward
API Pod UID. Both diagnostics are excluded. The third fresh cluster admitted
all selected observations, deleted the fixture namespace and reached
`M4EXIT 0`.

The [verification archive](kubernetes-policy-152-local.zip) contains the fixture sources and `REPRODUCE.md` with review commands.
