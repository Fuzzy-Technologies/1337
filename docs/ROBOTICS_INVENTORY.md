# Robotics/CPS inventory profile v1

This Experimental profile implements the saved inventory portion of
[ADR 0011](adr/0011-domain-profiles-for-robotics-and-cyber-physical-systems.md).
It records supplied, attributed declarations in the [shared Security Object
Model](SECURITY_MODEL.md). The profile version names this contract. The saved
records use model schema version `1` with the fields below.

## Asset roles and identities

`BuildRoboticsInventoryObject` creates an `ObjectKind.ASSET` with
`domain_profile: "robotics"`, its role in `robotics_kind`, and the exact key
`robotics/<role>/<key>`. The caller supplies a stable workspace-local key within
each role and reserves that prefix for this profile. Include a stable source
namespace in the key when inventory namespaces can overlap. The workspace,
canonical Asset kind, and role-qualified key determine the object reference.
Names used in source documents can change independently of that identity.

| `robotics_kind`          | Inventory record                                        |
| ------------------------ | ------------------------------------------------------- |
| `robot`                  | Robot or cyber-physical assembly                        |
| `compute-unit`           | Embedded or attached compute unit                       |
| `firmware`               | Firmware artifact or revision                           |
| `update-artifact`        | Packaged update artifact                                |
| `middleware-domain`      | Logical middleware domain                               |
| `middleware-node`        | Logical middleware component                            |
| `middleware-participant` | Middleware participant recorded independently of a node |
| `topic`                  | Named publish/subscribe interface                       |
| `service`                | Named request/response interface                        |
| `action`                 | Named goal-oriented middleware interface                |
| `sensor`                 | Sensor assembly or device                               |
| `actuator`               | Actuator assembly or device                             |
| `controller`             | Control component                                       |
| `safety-control`         | Safety control recorded as an inventory item            |
| `control-channel`        | Documented logical control interface or channel         |
| `trust-identity`         | Identity or trust anchor described by the source        |
| `physical-component`     | Physical assembly or component designated by the source |

## Directed relationships

`BuildRoboticsInventoryRelation` takes a typed `RelationKind` and two distinct
profile Assets from the same workspace. Each row gives the only permitted
source-to-destination role combinations for that wire value. Lists on either
side denote alternatives. A relation's canonical reference includes its kind,
source reference, and destination reference. The same ordered pair can carry
multiple kinds with independent attribution.

| Wire value                    | Source                                                                         | Destination                                                                                                   | Recorded declaration                                               |
| ----------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `contains`                    | `robot`                                                                        | `compute-unit`, `sensor`, `actuator`, `controller`, `safety-control`, `control-channel`, `physical-component` | The source catalog lists the destination as a member.              |
| `contains`                    | `middleware-domain`                                                            | `middleware-node`, `middleware-participant`, `topic`, `service`, `action`                                     | The source catalog places the item in the logical domain.          |
| `deployed-on`                 | `firmware`, `middleware-node`                                                  | `compute-unit`                                                                                                | The source lists the artifact or component at the compute unit.    |
| `publishes-to`                | `middleware-node`, `middleware-participant`                                    | `topic`                                                                                                       | The source lists a publication association.                        |
| `subscribes-to`               | `middleware-node`, `middleware-participant`                                    | `topic`                                                                                                       | The source lists a subscription association.                       |
| `declared-trust`              | `compute-unit`, `middleware-node`, `middleware-participant`, `update-artifact` | `trust-identity`                                                                                              | The source lists the identity in the item's trust metadata.        |
| `declared-update`             | `update-artifact`                                                              | `firmware`, `compute-unit`                                                                                    | The source lists the artifact against the designated item.         |
| `declared-communication`      | `compute-unit`                                                                 | `compute-unit`                                                                                                | The source lists a directed communication association.             |
| `declared-communication`      | `middleware-node`                                                              | `middleware-node`, `service`, `action`, `control-channel`                                                     | The source lists a directed communication association.             |
| `declared-reachability`       | `compute-unit`                                                                 | `compute-unit`                                                                                                | The source supplies a directed reachability statement.             |
| `declared-reachability`       | `middleware-node`                                                              | `middleware-node`                                                                                             | The source supplies a directed reachability statement.             |
| `declared-control`            | `controller`                                                                   | `actuator`                                                                                                    | The source documents the actuator as assigned to the controller.   |
| `declared-control`            | `safety-control`, `control-channel`                                            | `controller`                                                                                                  | The source associates the item with the controller.                |
| `declared-physical-influence` | `actuator`                                                                     | `physical-component`                                                                                          | The source documents the actuator's associated physical component. |

Publication and subscription edges both point from the named middleware item
to the topic. This direction records the declared association. Source and
destination in the `declared-*` kinds preserve the direction of the source
record. `declared-reachability` is an inventory wire value outside 1337's
reachability transition vocabulary. All profile relations can be selected in a
saved lens view. A lens projection returns matching canonical references.
Resolve them in the same snapshot to read their provenance. Projection assigns
no authority or independent verification to a claim.

## Source attribution and interoperability

Every object and relationship supplied to a profile constructor needs
`ModelProvenance` with an `EvidenceReference`. The evidence belongs to the
workspace's canonical evidence store. The constructors retain the references
and do no I/O. Use the existing evidence store to verify the referenced bytes.
Apply the returned records through `ModelState.Apply`, which requires the
relationship endpoints to exist in the resulting workspace snapshot. Use
`LocalModelStore` to save and reopen the snapshot. The shared `Relation`
contract requires distinct endpoints and evidence on `deployed-on` and the
eight new wire values, including at reload. The profile constructor checks
role pairs. The model preserves attributable observation history on update.

The profile keeps the three existing Asset roles and both existing relation
values. Earlier model and lens readers continue to read their existing values
and reject documents containing unknown relation enum values. The vocabulary
adds no inference, verification of trust or effectiveness, route/impact
assessment, target access, or operations on robotics hardware or middleware.

Pentest, DFIR, DevSecOps and Purple Team all accept the same explicit saved
`LensQuery`. Select Assets with `attributes_match={"domain_profile": "robotics"}`
and select one or more `RelationKind` values when needed. A relation appears when
the query selects both endpoints. Lens defaults retain their existing purpose.

## Middleware terminology

Adapters can map saved metadata from any stack into these roles. For DDS-based
ROS 2 deployments, the ROS graph and DDS source records can describe separate
objects. Preserve the layer in the caller's key when a label is shared across
layers or domains. A ROS 2 node may share a DDS participant with other nodes, so
the profile uses separate roles and assumes no one-to-one mapping.

| Source terminology                                 | Inventory classification                                         |
| -------------------------------------------------- | ---------------------------------------------------------------- |
| ROS 2 node                                         | `middleware-node`                                                |
| DDS DomainParticipant                              | `middleware-participant`                                         |
| ROS 2 domain ID or DDS domain                      | `middleware-domain`                                              |
| ROS 2 or DDS topic                                 | `topic`                                                          |
| ROS 2 publisher/subscription with a known node     | `publishes-to` / `subscribes-to` from a `middleware-node`        |
| DDS DataWriter/DataReader with a known participant | `publishes-to` / `subscribes-to` from a `middleware-participant` |
| ROS 2 service or action                            | `service` or `action`, with its declared identity                |

See the ROS 2 design references on [node-to-participant mapping](https://design.ros2.org/articles/Node_to_Participant_mapping.html),
[topics and services](https://design.ros2.org/articles/topic_and_service_names.html)
and [actions](https://design.ros2.org/articles/actions.html), and the [OMG DDS specification](https://www.omg.org/spec/DDS/1.4/About-DDS).

## Deterministic examples

The [saved example](examples/robotics_inventory.py) records a robot, compute
unit and firmware alongside ordinary host and software inventory. The
[profile fixture](../tests/contract/fixtures/robotics.inventory.v1.json)
exercises every family and wire value in the mixed-workspace integration test.
Its identifiers and source records are synthetic.

## Review a simulated approval change

The [remediation example](examples/robotics_remediation.py) compares a fixed
maintenance indication before and after the virtual controller requires approval.
It also runs an approved indication as a health check. Every case starts with
an unlit indicator. The simulator runs entirely in process and the resulting
states describe a virtual indicator. Choose a new workspace for each run.

```bash
mkdir -p artifacts
python docs/examples/robotics_remediation.py artifacts/indicator-review --authorize-synthetic
1337 report export artifacts/indicator-review --format json --output artifacts/indicator-review.json
```

The saved scope names the exact synthetic manifest. The ordinary workspace
keeps that manifest, the original trace and the original firmware inventory.
The report includes the build and deployment declarations, the modeled
control edge, and its three `synthetic-indicator-case` observations. Each
observation names the measured controller outcome and virtual indicator state.
An explicit Asset query selects the same model and observations through the
four workflow lenses. The [comparison oracle](../tests/contract/fixtures/robotics.remediation.v1.json)
defines the three expected outcomes for the integration test.

## Reproduce the ROS 2/DDS control comparison

[Russian operator notes](../labs/targets/ros2-indicator/README.ru.md)

The local ROS 2 lab packages the checked-out capture source into a deterministic
Python archive. Two independent processes use Jazzy and Fast DDS to exchange
one fixed maintenance indication and its acknowledgement. The receiving node
records whether its virtual indicator lit. Each phase starts in the off state.

| Phase              | Maintenance output setting | ROS receipt | Virtual indicator |
| ------------------ | -------------------------- | ----------- | ----------------- |
| Before             | Enabled                    | `lit`       | Lit               |
| Maintenance locked | Disabled                   | `off`       | Off               |
| Restored health    | Enabled                    | `lit`       | Lit               |

Use the installed 1337 package under Python 3.13 and an isolated Linux Docker
runtime. Pre-pull the pinned official ROS 2 image. The run has only the loopback
interface and reads one archive. The controller changes an in-memory value.

```bash
mkdir -p artifacts/ros2-indicator
out="$PWD/artifacts/ros2-indicator"
lab=labs/targets/ros2-indicator/review.py
ros_image=ros@sha256:6b984aab87f13b4edb77bb2d1ab3a20b63d548d54a5a0d4b5a76ac64a880c9c2

python "$lab" build "$out/capture.pyz"
docker pull --platform linux/amd64 "$ros_image"
docker run --rm --pull never --platform linux/amd64 --network none \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m -e HOME=/tmp -e ROS_LOG_DIR=/tmp/ros-log \
  --mount "type=bind,source=$out/capture.pyz,target=/lab/capture.pyz,readonly" \
  "$ros_image" python3 /lab/capture.pyz --authorize-synthetic > "$out/capture.json"

python "$lab" record "$out/capture.pyz" "$out/capture.json" "$out/workspace" \
  --authorize-synthetic
1337 report export "$out/workspace" --format json --output "$out/report.json"
FUZZY1337_ROS2_CAPTURE="$out/capture.json" python -m pytest --no-cov -q \
  tests/integration/test_ros2_indicator_lab.py
```

Use a fresh output directory to repeat the run. The two processes must agree
on all three observed states before the lab prints a receipt. A failure to
exchange messages or confirm a response fails the run. The recording command
checks the selected source, exact runnable archive, runtime versions and all
three observations before saving a scope tied to their digests.

The shared model relates the source, build, deployed archive, virtual compute,
ROS nodes and topics, controller and virtual output. Each hop references
retained originals. The same three observations can be selected in all four
ordinary workflow lenses. The report can verify the originals after moving the
workspace. The receipt and model preserve the actual start, finish, and
observation times in UTC. Replaying the same retained capture keeps those
original times. Separate runs can be compared on the three measured outcomes.
