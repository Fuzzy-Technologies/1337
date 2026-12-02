# 离线导入固件部署清单

此实验性 SDK 的第 1 版将调用方提供的 JSON 清单导入现有工作区。导入器将原始 JSON 留存为证据，
并在共享模型中记录可追溯来源的“软件构建产物 → 固件 → 计算单元”关系链。工作区 ID 和稳定键均取自输入记录。
两个产物的 SHA-256 值由输入记录声明。导入器校验的是单独留存的原始 JSON 字节。

调用 `ImportFirmwareInventory(workspaceRoot, payload)` 时，请传入 1 到 65,536 字节的
UTF-8 JSON。顶层必须恰好包含 `schema_version`（整数 `1`）、`workspace_id`、`source_id`、
`source_version`、`scope_reference`、`observed_at`（含 UTC 偏移量）、`build_artifact`、
`firmware` 和 `deployments`。`build_artifact` 包含 `key` 和 `declared_sha256`，
`firmware` 还包含 `version`。每条部署记录包含 `compute_unit_key`，须提供 1 到 32 个
互不重复的计算单元键。产物键、计算单元键和来源 ID 采用相同的小写标识符规则。
再次导入与已保存来源逐字节相同的 JSON 时，导入器先校验原有证据，再返回模型的当前修订号。

::: fuzzy1337.firmware_inventory
    options:
      members:
        - FirmwareInventoryImport
        - ImportFirmwareInventory
