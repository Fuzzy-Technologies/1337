# fuzzy1337.robotics_inventory

Experimental constructors for the Robotics/CPS inventory profile v1 in the
shared model. `BuildRoboticsInventoryObject` creates Assets for robots, compute
units, firmware and update artifacts, middleware entities, sensors, actuators,
safety controls and control channels. `BuildRoboticsInventoryRelation` records
the supplied directed relationship. `docs/ROBOTICS_INVENTORY.md` defines the
role and direction vocabulary. Callers apply and save the records through
`ModelState` and `LocalModelStore`.

Both constructors require `ModelProvenance` with an evidence reference. The
relationship endpoints belong to the same workspace. The constructors
preserve the supplied declarations, perform no evidence reads and make no
hardware or middleware calls.

::: fuzzy1337.robotics_inventory
    options:
      members:
        - BuildRoboticsInventoryObject
        - BuildRoboticsInventoryRelation
        - RoboticsInventoryKind
