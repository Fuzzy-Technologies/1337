# 查询发现项

[`Findings()`](#fuzzy1337.findings.Findings) 读取内存中的 `ModelState`，
返回由规范化 `Finding` 记录组成的不可变元组，按对象的规范引用排序。
每条记录保留已保存的处置状态，溯源信息包含证据引用。省略 `status` 或传入 `None` 时，
返回所有处置状态的发现项。要按指定状态筛选，请传入 `FindingStatus` 的枚举成员，
例如 `FindingStatus.OPEN`。没有匹配项时，返回空元组。

`state` 或 `status` 的类型不符合要求时会引发 `ValueError`。例如，不能将字符串 `"open"` 用作筛选条件。

::: fuzzy1337.findings
