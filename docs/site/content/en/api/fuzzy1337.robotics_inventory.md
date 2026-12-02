# fuzzy1337.robotics_inventory

Experimental constructors for evidence-attributed robotics inventory in the
shared model. `BuildRoboticsInventoryObject` creates Assets for robots, compute
units, and firmware artifacts. `BuildRoboticsInventoryRelation` records an
explicit containment or deployment relationship. Callers apply and save the
records through `ModelState` and `LocalModelStore`.

Both constructors require `ModelProvenance` with an evidence reference.
`contains` links a `robot` to a `compute-unit`, and `deployed-on` links
`firmware` to a `compute-unit` in the same workspace. The constructors record
supplied inventory facts without reading evidence or interacting with hardware.

::: fuzzy1337.robotics_inventory
    options:
      members:
        - BuildRoboticsInventoryObject
        - BuildRoboticsInventoryRelation
        - RoboticsInventoryKind
