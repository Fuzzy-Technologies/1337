# Kubernetes network policy, access decisions and retained configuration

[Download the local verification package](m4-kubernetes-local.zip) for the original observations, manifests, receipts, JUnit files, verification scripts and the exported 1337 HTML report. The network runs used separate K3s v1.32.0+k3s1 clusters in QEMU virtual machines.

| Receiver ingress policy | Selected Pod | Control Pod |
| --- | --- | --- |
| Initial state | HTTP 200 | HTTP 200 |
| Deny ingress | Refused | Refused |
| Permit selected client | HTTP 200 | Refused |
| Both policies removed | HTTP 200 | HTTP 200 |

Each independent run had 16 client attempts. The receiver logged the 10 deliveries, with matching caller IPs and request identifiers. Both clients and the receiver kept the same identity and IP throughout their run. A separate local cluster recorded 12 settled Kubernetes API read decisions for two ServiceAccounts. The 5 permissions and 7 refusals agreed with the independent API server audit; after revocation the named Pod read returned 403.

The second network run exported six known objects. A fresh wheel built from [develop a718799](https://github.com/Fuzzy-Technologies/1337/commit/a71879966deb5c834caf239799fce465f0b7057b) preserved the selected bytes, both policy selector relationships and idempotent replay. The model describes the configuration and leaves CNI enforcement unknown. The observed HTTP behavior comes from the two clients and the receiver.

[First traffic cross-check](independent-first.json) · [Second traffic cross-check](independent-second.json) · [Authorization audit cross-check](independent-rbac.json) · [Installed develop import and replay](develop-import.json).

One concurrently started VM ended with exit 137 before export. Its incomplete data is excluded. The subsequent fresh sequential run completed the export and cleanup.
