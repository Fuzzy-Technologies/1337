# fuzzy1337.model

此实验性模块采用第 1 版数据模式，为现有工作区提供与供应方无关的安全对象、带类型的关系、
不可变的观测记录、确定性标识、增量变更和可移植的模型持久化。

`ModelState.ApplyAdapterResult` 要求将供应方的引用显式映射到模型的规范标识，并要求溯源信息
与执行器的报告一致。范围和目标引用作为不透明的上下文传递，本身不授予权限。更新保留归属记录。

受支持的接口见 `docs/SECURITY_MODEL.md`，辅助实现归入 Internal 类别。
此模块不推断可达性或风险。

## 打开已保存的模型 { #open-a-saved-model }

[`LocalModelStore.Open()`](#fuzzy1337.model.LocalModelStore.Open) 从构造存储对象时以
`Path` 传入的现有工作区根目录中读取 `state/model/model.json`（最多 8 MiB）。方法验证
工作区元数据，核对模型中的工作区 ID，然后返回不可变的 `ModelState`，其中包含已保存的
模型修订版本、对象、关系和观测记录。这是只读操作，缓存和索引目录缺失时也能读取。

已保存的空模型可以正常打开。如果工作区有效但模型文件不存在，方法会引发
`FileNotFoundError`，它是 `OSError` 的子类。工作区元数据缺失或文件读取遇到其他错误时，
也会引发 `OSError`。工作区目录不存在、存储路径不安全、工作区元数据无效、模型损坏、
模型的数据模式不受支持、模型数据超过大小限制或工作区 ID 不匹配时，方法会引发 `ValueError`。

可使用返回的状态[在报告中查看保存的修订版本](fuzzy1337.reporting.md#inspect-a-saved-model-revision)。

::: fuzzy1337.model
