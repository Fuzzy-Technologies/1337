---
layout: guide
lang: zh-CN
title: 追溯发现项并核对独立来源的评分
translations: "/guided-assessment/"
---

<a id="trace-a-finding-and-an-independent-source-score"></a>

# 追溯发现项并核对独立来源的评分

[离线快速入门](../quickstart/)会生成**七项提示级发现**。本例导入一条独立的虚构 CVE 记录，其 **CVSS 3.1 基础分为 8.1（满分 10）**。向量反映来源记录中用于评分的条件。查看该记录会保留来源信息和原有发现的严重性等级。

<a id="inspect-the-training-source"></a>

## 查看教学数据的来源

完成快速入门并保留原始 `portal-review/` 目录。将[教学 JSON 文件](../../en/guided-assessment/training-cve.json)保存到该目录的同一级，文件命名为 `training-cve.json`。此时演示工作区包含留存的观测记录。以下脚本导入独立的教学文件，然后使用导入返回的快照 ID 和回执 ID 查看记录。

在同一目录下将以下代码保存为 `review_source.py`。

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

**Windows（PowerShell 或 PyCharm 终端）**

```powershell
.\.venv-demo\Scripts\python.exe review_source.py
```

**Linux / macOS**

```sh
.venv-demo/bin/python review_source.py
```

第一行应为 `CVE-1900-9999 8.1 not-evaluated`。第二行是已校验的教学文件的 SHA-256，应与脚本中的 `digest` 一致。导入命令中的 URL 仅用于标明虚构来源。此示例仅从本地文件读取数据。

<a id="recalculate-the-score"></a>

## 重新计算评分

SDK 可根据来源向量中的八项指标独立计算基础分。要复核来源的计算，请把下面几行追加到同一个脚本，然后在新建的演示工作区中再次运行该脚本。

```python
from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

vector = score["vector"]
print(CalculateCvss31Base(vector).DisplayScore())
```

预期结果为 `8.1`。

<a id="read-the-report"></a>

## 阅读报告

打开 `portal-review/reports/overview.html`，任选一项发现，追溯其输入编号和证据摘要。导入评分后，原有的七项发现仍为提示级。刚才查看的评分属于独立的教学记录。要建立明确的关联，需要另行记录关联。[情报指南（英文）](../../en/intelligence/)说明工作区如何保留来源归属，[报告导出指南](../reports/)说明如何把原有发现交给同事审阅。
