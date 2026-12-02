# fuzzy1337.robotics_inventory

此模块提供实验性构造函数，用于在共享模型中记录附有证据引用的机器人系统资产清单。
`BuildRoboticsInventoryObject` 为机器人、计算单元和固件制品创建 `Asset` 记录。
`BuildRoboticsInventoryRelation` 显式记录包含关系或部署关系。调用方通过 `ModelState`
应用这些记录，并通过 `LocalModelStore` 保存。

这两个构造函数都要求 `ModelProvenance` 含有至少一条证据引用。
`contains` 从 `robot` 指向 `compute-unit`，`deployed-on` 从 `firmware` 指向 `compute-unit`。
每条关系的两端必须属于同一工作区。构造函数仅记录调用方提供的资产及其关系，不读取证据，
也不与硬件交互。

::: fuzzy1337.robotics_inventory
    options:
      members:
        - BuildRoboticsInventoryObject
        - BuildRoboticsInventoryRelation
        - RoboticsInventoryKind
