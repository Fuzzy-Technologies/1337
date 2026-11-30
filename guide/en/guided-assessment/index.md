---
layout: guide
lang: en
title: Read a detector finding alongside a source score
---

# Read a detector finding alongside a source score

A detector labels an observation **LOW**. A separate, fictional training record for `CVE-1900-9999` supplies **CVSS 3.1 Base 8.1/10**. These values answer different questions. LOW describes the detector's observation. The Base score describes the conditions encoded by the training source. Associating the record with a finding does not establish that the CVE applies to a particular system.

## Read the source

The [training JSON file](https://raw.githubusercontent.com/Fuzzy-Technologies/1337/v0.4.0/docs/examples/guided-assessment.cve.json) contains the asserted vector and Base score. Its SHA-256 for this release is `d90d13e40dc2b6984d7f695182a982ebfed08e632053c42e22c5fdab8b21ead9`. You can read the original JSON directly to check what the source claims.

In an existing [workspace](../workspaces/) that already holds the training snapshot, take the snapshot and receipt IDs from the successful import. Substitute those two complete identifiers below.

```sh
python -m fuzzy1337 intel inspect portal-review/workspace --snapshot SNAPSHOT_ID --receipt RECEIPT_ID --identifier CVE-1900-9999 --json
```

Compare the displayed source SHA-256 with the digest of the training input. Check the origin, catalog version, CVSS vector and source score. The selected inspection records `target_applicability` as `not-evaluated`. Exporting the saved evidence does not change it.

## Read the report

In the HTML report, follow the finding to its subject and evidence references. Keep the detector's severity, the source score and the source attribution together when quoting the result. See the [intelligence commands](../intelligence/) for importing local data and [report export](../reports/) to hand the result to another reader.
