# fuzzy1337.firmware_inventory

实验性版本 1 SDK 将调用方提供的 JSON 清单导入现有工作区。导入会把原始 JSON 保存为
证据，并在共享模型中记录带来源信息的「软件构建产物 → 固件 → 计算单元」链路。工作区
标识和稳定键均取自输入记录。两个产物的 SHA-256 值均由来源声明，导入会校验单独保留
的原始 JSON 字节。

调用 `ImportFirmwareInventory(workspaceRoot, payload)` 时，可传入最多 65536 字节的
UTF-8 JSON。顶层字段必须为 `schema_version`（整数 `1`）、`workspace_id`、`source_id`、
`source_version`、`scope_reference`、`observed_at`（含 UTC 偏移量）、`build_artifact`、
`firmware` 和 `deployments`。`build_artifact` 包含 `key` 和 `declared_sha256`，
`firmware` 还包含 `version`。每条部署记录包含 `compute_unit_key`，须提供 1 到 32 个
互不重复的计算单元键。产物键、计算单元键和来源标识采用相同的小写标识符规则。如果
重放与已保存记录逐字节相同的输入，导入会先校验原有证据，再返回模型的当前修订号。

::: fuzzy1337.firmware_inventory
    options:
      members:
        - FirmwareInventoryImport
        - ImportFirmwareInventory
