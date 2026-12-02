# fuzzy1337.robotics_inventory

此模块提供实验性构造函数，用于在共享模型中应用机器人与信息物理系统资产清单规范第 1 版。
`BuildRoboticsInventoryObject` 为机器人、计算单元、固件和更新制品、中间件实体、传感器、
执行器、安全控制装置及控制通道创建 `Asset` 记录。`BuildRoboticsInventoryRelation`
记录调用方提供的有向关系。允许的角色和方向见 `docs/ROBOTICS_INVENTORY.md`。
调用方使用 `ModelState` 应用记录，并通过 `LocalModelStore` 保存。

两个构造函数都要求 `ModelProvenance` 含有证据引用。关系两端必须属于同一工作区。
构造函数保留输入声明，不读取证据，也不调用硬件或中间件。

::: fuzzy1337.robotics_inventory
    options:
      members:
        - BuildRoboticsInventoryObject
        - BuildRoboticsInventoryRelation
        - RoboticsInventoryKind
