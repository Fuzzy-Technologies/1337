---
layout: guide
lang: en
title: Move and reopen a workspace
translations: "/workspaces/"
---

# Move and reopen a workspace

The workspace holds the saved model and evidence for a review. HTML and JSON exports are separate files. If you want a colleague to verify the inputs, send the workspace as well as the report.

## Move a complete review

1. Finish writing the review before copying its files.
2. Copy the complete example directory, including `workspace/`, `reports/` and `inputs/`. Keep the internal filenames and directory structure.
3. From the new parent directory, open the workspace with the installed Python interpreter.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
```

Check the returned model revision and the evidence verification result. If you have the original receipt, compare the revision and the recorded evidence identifiers. If opening fails, preserve the complete directory and diagnose the reported error before using an export.

## Export again after a move

```sh
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

Choose a new output file. In the unchanged [saved demo](../saved-web/), the new export matches the original `portal-review/reports/model.json` byte for byte. See [report formats](../reports/) to hand the result to an engineer or a CI system.

## Verify runtime state after relocation

On a disposable K3s node, import the local image into containerd and run the test
with that node's kubeconfig. The named API read checks the declared image and
security settings. A separate CRI inspection confirms the running container by
ID. The Pod whose selector matches no node reports Pending with no container ID.
After moving the workspace, compare the original SHA-256 in the report with the
receipt. [K3s and Docker commands](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/RUNTIME_IMPORT.md#verify-runtime-relationships-on-a-disposable-node).
