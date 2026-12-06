#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

# Install the pinned Linux amd64 programs used by the local inventory acceptance.
set -euo pipefail
dest=${1:?Supply a new directory for the pinned binaries}
mkdir -m 700 -- "$dest"
cd -- "$dest"
base=https://dl.k8s.io/release/v1.32.0/bin/linux/amd64
for program in kubectl kube-apiserver; do
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
    --retry 3 "$base/$program" -o "$program"
done
archive=etcd-v3.5.17-linux-amd64.tar.gz
curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 \
  "https://github.com/etcd-io/etcd/releases/download/v3.5.17/$archive" -o "$archive"
sha256sum --strict --check <<'DIGESTS'
646d58f6d98ee670a71d9cdffbf6625aeea2849d567f214bc43a35f8ccb7bf70  kubectl
6a7a8d3ad88a85f6a52dd36a0a3f927826e65238b0ca84d02680657269964c91  kube-apiserver
eff6ac621d41711085d0f38fab17d8fa3705f6326c3ff11301a1f5a71fc94edd  etcd-v3.5.17-linux-amd64.tar.gz
DIGESTS
tar -xOzf "$archive" etcd-v3.5.17-linux-amd64/etcd >etcd
printf '%s\n' '17d19f93c2919f9f40f650521a56417508770ea1a658e62ef80919286a7ee79d  etcd' | sha256sum --strict --check
chmod 700 kubectl kube-apiserver etcd
