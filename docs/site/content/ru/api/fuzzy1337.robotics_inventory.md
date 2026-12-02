# fuzzy1337.robotics_inventory

Экспериментальные функции для учёта робототехнических активов в общей модели
с привязкой к доказательствам. `BuildRoboticsInventoryObject` создаёт записи
`Asset` для роботов, вычислительных блоков и артефактов прошивок.
`BuildRoboticsInventoryRelation` явно фиксирует связь включения в состав
или развёртывания. Записи применяются через `ModelState` и сохраняются через
`LocalModelStore`.

Обе функции требуют `ModelProvenance` хотя бы с одной ссылкой на доказательство.
Связь `contains` направлена от `robot` к `compute-unit`, а связь `deployed-on`
ведёт от `firmware` к `compute-unit`. Оба конца каждой связи должны принадлежать
одному рабочему пространству. Функции фиксируют переданные сведения об
активах и их связях без чтения доказательств и взаимодействия с оборудованием.

::: fuzzy1337.robotics_inventory
    options:
      members:
        - BuildRoboticsInventoryObject
        - BuildRoboticsInventoryRelation
        - RoboticsInventoryKind
