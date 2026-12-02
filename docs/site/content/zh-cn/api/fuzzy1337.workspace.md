# fuzzy1337.workspace

这是一个稳定性等级为 Experimental 的版本 1 库，负责管理可移植的工作区元数据。
它提供显式的创建、读取和保存操作，保存时会校验修订号。检查范围引用和对象引用
仅作为不透明的上下文，不授予执行权限，也不实现领域模型。工作区的生命周期操作可使用
`WorkspaceStore`、`WorkspaceConfiguration`、`WorkspaceState`，以及
`LocalWorkspaceStore.Create`、`.Open` 和 `.Save` 方法。其他辅助接口供内部使用。

[`LocalWorkspaceStore.Open()`](#fuzzy1337.workspace.LocalWorkspaceStore.Open)
从现有工作区的根目录读取 `workspace.json`（文件大小上限为 1 MiB）。创建存储对象时以
`Path` 指定根目录。方法返回不可变的 `WorkspaceState`，包含经过校验的工作区 ID、
已保存的修订号、配置和引用。这是只读操作，仅检查元数据。缓存和索引目录可以缺失。
如需读取已保存的模型，请使用
[`LocalModelStore.Open()`](fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open)。

工作区目录不存在、存储路径不安全或元数据无效时，方法引发 `ValueError`。
`workspace.json` 缺失或无法读取时，引发 `OSError`。

::: fuzzy1337.workspace
