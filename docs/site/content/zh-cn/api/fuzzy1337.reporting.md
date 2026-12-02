# 关联证据的报告视图

## 查看保存的模型修订版本 { #inspect-a-saved-model-revision }

[`ReportSnapshot`](#fuzzy1337.reporting.ReportSnapshot) 在内存中为一个不可变的
`ModelState` 生成报告视图。模型的规范化 JSON 超过 8 MiB 时，构造函数会引发 `ValueError`。
使用 [`LocalModelStore.Open()`](fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open)
读取现有模型。可在运行[已保存 Web 数据演示](../index.md#try-the-release)的目录中运行本示例，
也可将 `root` 指向自己的工作区目录。

```python
from pathlib import Path

from fuzzy1337.model import LocalModelStore
from fuzzy1337.reporting import ReportSnapshot

root = Path("portal-review/workspace")
snapshot = ReportSnapshot(LocalModelStore(root).Open())
document = snapshot.ToDict()

print("Model revision:", document["model_revision"])
print("Snapshot SHA-256:", document["snapshot_sha256"])
print("Saved findings:", document["summary"]["findings"])
print("Scan completeness:", document["scan_completeness"])
```

摘要基于模型的规范化 JSON 计算，涵盖修订版本和溯源信息。空模型中已保存的发现项计数为零。
报告视图中的 `scan_completeness` 始终为 `not-assessed`。即使模型包含证据引用，初始的
`evidence_integrity.checked_references` 列表仍为空。

## 验证关联的证据 { #verify-linked-evidence }

[`VerifyReportEvidence()`](#fuzzy1337.reporting.VerifyReportEvidence) 接收
`ReportSnapshot` 和证据所属的工作区目录（`Path`）。它先核对工作区 ID 与快照中的 ID 是否一致，
随后从快照中对象、关系和观测记录的溯源信息提取证据引用并去重。对于每条引用，函数检查
blob 定位符是否符合规范，并把已保存数据的字节数和 SHA-256 摘要与引用中的值比对。
全部检查通过后，返回新的不可变 `ReportSnapshot`，记录已验证的引用。这是只读操作。
验证结果只反映检查时的字节完整性。

输入无效、工作区 ID 不匹配、工作区目录不存在、工作区存储路径不安全、工作区元数据格式错误，
或证据定位符不符合规范时，引发 `ValueError`。证据文件缺失、位于不安全的路径、无法读取
或已损坏时，引发 `EvidenceError`。工作区元数据缺失或无法读取时，引发 `OSError`。

::: fuzzy1337.reporting
