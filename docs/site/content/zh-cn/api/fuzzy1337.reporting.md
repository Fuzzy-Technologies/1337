# 关联证据的报告视图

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
