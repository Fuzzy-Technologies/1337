# Local runtime configuration acceptance for issue 150

The installed wheel was verified on Linux amd64 with Docker Engine 27.5.1 and K3s v1.32.13+k3s1. The source candidate is `86066cbc70a0e9516d756217ca8a1a32d4439333`, based on `ec6ec03b7073a39f2162a81879fe4d925a455763`. All 219 installed package members matched wheel SHA-256 `375cb6d7ac6056e7d9806588c1b81b4ba62371c70287e205f2bf05ddbac5b0b9`.

| Local check | Passed | Evidence |
| --- | ---: | --- |
| Inventory, model, observation, contracts and repository style | 538 | [Targeted JUnit](targeted.junit.xml) |
| Guide, site and locale contracts | 141 | [Guide JUnit](guides.junit.xml) |
| One Docker container observed running and stopped | 1 | [Receipt](docker.json) · [JUnit](docker.junit.xml) |
| Kubelet Running, independent CRI identity and unschedulable Pending Pod | 1 | [Receipt](kubernetes.json) · [JUnit](kubernetes.junit.xml) |

Four named API reads cover the Deployment and Pod in each case. The test compares UID,
resourceVersion and the exact original digest, deletes the input, moves the workspace and
checks the model and evidence in both reports. It also checks the API rejects deletion with
an old UID when a namespace name is reused. Both fixtures verify their cleanup.

The public English and Russian workspace guides include the localized procedure.
The Russian API-reference entry currently uses the English fallback while translation review is open.

[Reproduction commands](commands.md) · [Environment](environment.json) · [Checksums](SHA256SUMS)
