---
layout: guide
lang: en
title: Trace a finding and an independent source score
translations: "/guided-assessment/"
---

# Trace a finding and an independent source score

The [offline quickstart](../quickstart/) produces **seven informational findings**. In this example you import a separate fictional CVE with a **CVSS 3.1 Base score of 8.1/10**. Its vector describes the conditions reported by its source. Inspecting the record preserves that attribution and the original severity of the seven findings.

## Inspect the training source

Complete the quickstart and keep its original `portal-review/` directory. Save [the training JSON](training-cve.json) as `training-cve.json` beside `portal-review/`. The demo workspace initially contains the saved observations. The script below imports the separate training file and uses the snapshot and receipt IDs returned by that import.

Save the following as `review_source.py` in the same directory.

```python
import json
import subprocess
import sys


def Run(*arguments):
    """Run the installed CLI and read its structured result."""

    command = [sys.executable, "-m", "fuzzy1337", *arguments, "--json"]
    return json.loads(subprocess.check_output(command))


workspace = "portal-review/workspace"
digest = "d90d13e40dc2b6984d7f695182a982ebfed08e632053c42e22c5fdab8b21ead9"
receipt = Run(
    "intel", "import", workspace, "training-cve.json",
    "--feed", "cve-record-5", "--catalog-version", "training-1",
    "--origin", "synthetic", "--publisher", "Owned synthetic training data",
    "--source-url", "https://example.invalid/training.cve.json",
    "--license-name", "Apache-2.0 synthetic fixture",
    "--license-url", "https://example.invalid/LICENSE", "--scope", "scope:local",
    "--max-bytes", "1048576", "--expected-sha256", digest,
)
inspected = Run(
    "intel", "inspect", workspace, "--snapshot", receipt["snapshot_id"],
    "--receipt", receipt["receipt_id"], "--identifier", "CVE-1900-9999",
)
details = inspected["details"]
record = details["records"][0]
score = record["data"]["cvss"][0]
print(record["identifier"], score["base_score"], details["target_applicability"])
print(inspected["source_sha256"])
```

**Windows (PowerShell or the PyCharm terminal)**

```powershell
.\.venv-demo\Scripts\python.exe review_source.py
```

**Linux / macOS**

```sh
.venv-demo/bin/python review_source.py
```

The first line should read `CVE-1900-9999 8.1 not-evaluated`. The second is the SHA-256 of the verified training file, which should match `digest` above. The URL in the import describes the fictional source. This exercise reads only local files.

## Recalculate the score

The SDK can calculate the Base score independently from the eight metrics in the source vector. Add the following lines to the same script and run it again with a fresh demo workspace if you want to check the source's arithmetic.

```python
from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

vector = score["vector"]
print(CalculateCvss31Base(vector).DisplayScore())
```

The expected result is `8.1`.

## Read the report

Open `portal-review/reports/overview.html` and follow any finding to its input and evidence digest. Importing the score leaves those seven findings informational. The score you just inspected belongs to the training record. Recording an explicit association is a separate operation. See the [intelligence guide](../intelligence/) for how the workspace retains source attribution and [report export](../reports/) to hand the original findings to another reader.
