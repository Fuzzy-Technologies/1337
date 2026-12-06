# Issue #377 local acceptance

The synchronized candidate is `41bd4b87d71a79023d881bdd32a01aecc3f3bc9b`.
Its latest integrated `develop` commit is
`af753c4083f36630fd7de3718f5b9cc53382a86e`. Its Git tree is
`347653e15a23f576f77ce4a8749cc9af5b3a8831`. The installed wheel SHA-256
is `791d4ab667590a8c5956b3da360081fd1ceb87c911bdfa01d011711ea6bccfc6`. The original local implementation
head before integration was `f3e2ec1589d3236b5802f863fc06be6bfc510fc1`.
The matching GitHub candidate [e38ec8b55d0f5d14cc0a5b3c037d87ffbdf419cc](https://github.com/Fuzzy-Technologies/1337/commit/e38ec8b55d0f5d14cc0a5b3c037d87ffbdf419cc) has the same Git tree.

The portable ZIP contains the original JSON and content-addressed workspace
records needed for all four functional checks. Its sources come exclusively
from the isolated synthetic Linux guests. The CRI original includes the
fixture node name and K3s-generated Service environment. The Docker and CRI
originals include their disposable guests’ standard runtime paths and
locally generated IDs. The recorded artifact grant covers only the inert
archive digest. [Download the replay](runtime-replay.zip) ·
[Member checksums](runtime-replay-files.json) · [Run the checks](commands.md)

| Acceptance criterion | Implemented scope and observed result | Evidence |
| --- | --- | --- |
| Supported source/version/field matrix | SPDX 2.3 flat and local graph, CycloneDX 1.5, 1.6 and 1.7, and native Trivy 0.75.x schema 2 have explicit import surfaces, field boundaries, content verification and digest-kind rules. Local positive and refusal cases exercise the installed CLI and SDK. | [SPDX flat](https://github.com/Fuzzy-Technologies/1337/pull/281), [SPDX graph](https://github.com/Fuzzy-Technologies/1337/pull/337), [CycloneDX 1.6](https://github.com/Fuzzy-Technologies/1337/pull/533), [1.7](https://github.com/Fuzzy-Technologies/1337/pull/654), [1.5](https://github.com/Fuzzy-Technologies/1337/pull/659), [native custody](https://github.com/Fuzzy-Technologies/1337/pull/320), [local JUnit](inventory-junit.xml) |
| Package, layer and file attribution | The accepted Docker-save/native profile keeps descriptor and tar domains distinct. New checks refuse missing export or scan acquisition records after package projection, even while the original data blobs remain present. | [Retained native completion](https://github.com/Fuzzy-Technologies/1337/pull/569), [layer attribution](https://github.com/Fuzzy-Technologies/1337/pull/572), [local JUnit](inventory-junit.xml) |
| License semantics | SPDX declared and concluded facts, CycloneDX per-occurrence roles, and Trivy package license strings retain their original coordinates. The explicit expression policy separately reports matches and unknowns. The physical Trivy case reported the fixture’s Apache-2.0 metadata. | [SPDX policy](https://github.com/Fuzzy-Technologies/1337/pull/398), [CycloneDX policy](https://github.com/Fuzzy-Technologies/1337/pull/403), [native policy](https://github.com/Fuzzy-Technologies/1337/pull/408), [declared/concluded roles](https://github.com/Fuzzy-Technologies/1337/pull/635), [local contract tests](contracts-junit.xml) |
| Bounded Docker and Kubernetes acquisition | The installed Docker collector planned and executed a consented read of one container on the selected daemon. Both capture and inventory receipts reopened. A namespace-scoped Kubernetes reader could GET two named Pods. A separate CRI inspection confirmed the running container ID and manifest. | [Docker live collector](https://github.com/Fuzzy-Technologies/1337/pull/671), [Docker image review](https://github.com/Fuzzy-Technologies/1337/pull/575), [Kubernetes declaration review](https://github.com/Fuzzy-Technologies/1337/pull/647), [runtime receipt](runtime-receipt.json) |
| Attribution, identity, triage, replay and partial outcomes | The OCI original must have the verified native scan’s artifact scope and the exact declared manifest digest. The named Kubernetes List preserves its own cluster scope. Portable reads check original writers, content-addressed acquisitions and the reopened model. Tests cover two distinct valid artifact scopes with identical bytes, swapped or missing acquisitions, original state after a later import, cancellation and storage failure. | [Earlier custody checks](https://github.com/Fuzzy-Technologies/1337/pull/661), [local inventory tests](inventory-junit.xml), [state boundary tests](state-junit.xml) |
| Complete selected runtime correlation | A real Docker Engine reported the known config in Running and Exited states. Both real K3s Pods had phase Running and the same manifest image ID. One named container was running and matched CRI; the other was waiting. The installed product linked only the running container to the scanned config. All four functional tests passed locally. Reported facts describe the recorded observations. | [Runtime replay JUnit](runtime-junit.xml), [independent observations and scan receipt](runtime-receipt.json) |
| Feature docs, oracle, review and CI | The author branch updates the source matrix, operator demo, ADR 0172, English/Russian reference and the machine-readable fixture oracle. The scope change from independent local review has a targeted refusal case. Final review and required CI refer to the synchronized PR head. | [PR #662](https://github.com/Fuzzy-Technologies/1337/pull/662), [check counts and coverage](receipt.json), [replay commands](commands.md) |

## Native provider evidence

The upstream release executable and pinned complete database ran directly in a
local isolated network namespace. The original reports identified
`requests==2.30.0` with `CVE-2023-32681` and `requests==2.31.0` without that
specific advisory. Both inputs consist of inert package metadata. [Boundary results](advisory-boundary.json)

The end-to-end admission used the same upstream binary in a separate two-vCPU
Linux VM. Its 36,864-byte database retained the one original advisory, package
entry and source metadata needed for this fixture. The installed product
accepted VERSION and SCAN under normal limits and issued completion
`sha256:a0d007854a4a0021a06bcddafe3ca970d9bf2eb7644ce35c7cbcf2ce8170b61b`.
The physical test reopened the six operation records, verified the archive,
package, source license and config, then imported the Docker and Kubernetes
observations. General vulnerability coverage remains unassessed. [Runtime receipt](runtime-receipt.json)

An additional controlled run used the complete 1,145,757,696-byte database in
the same two-vCPU VM profile. A direct SHA-256 verification took 19.92 seconds.
Two product attempts ended with a provider failure before either operation
started. Both returned exit 4 and produced zero completion records. The
initial one-vCPU cold run with the finite database also timed out in VERSION.
The receipts distinguish these outcomes and the successful finite product
case. [Provider outcomes](provider-outcomes.json)

The producer’s read-only material preview reproduced the pre-VERSION failure.
The original worker timed out with exit -9 after a six-second execution budget.
The full database alone took 18.45 seconds to hash in the guest. The current
host lacks KVM and the kernel child-observation interface required for direct
execution. [Material preflight measurements](material-preflight.json)
