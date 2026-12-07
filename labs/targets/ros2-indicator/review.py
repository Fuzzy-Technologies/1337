# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Build the fixed virtual indicator and admit its retained local ROS 2 evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import replace
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import cast
from zipfile import ZipFile, ZipInfo

from fuzzy1337.artifact_inputs import ReadArtifactFile
from fuzzy1337.evidence import EvidenceIntegrityError, EvidenceProvenance, LocalEvidenceStore
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    Observation,
    Relation,
    RelationKind,
    SecurityObject,
)
from fuzzy1337.robotics_inventory import (
    BuildRoboticsInventoryObject,
    BuildRoboticsInventoryRelation,
    RoboticsInventoryKind,
)
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from fuzzy1337.workspace import LocalWorkspaceStore, UniqueWorkspaceObject, WorkspaceConfiguration

SOURCE = Path(__file__).with_name("capture.py")
SOURCE_PATH = "labs/targets/ros2-indicator/capture.py"
PROFILE = "ros2-virtual-indicator"
WORKSPACE = "synthetic-ros2-indicator"
SOURCE_ID = "synthetic.ros2-indicator"
RMW = "rmw_fastrtps_cpp"
PACKAGES = {"rclpy": "7.1.13", RMW: "8.4.5", "std_msgs": "5.3.8"}
NAMESPACE = "/m4_virtual_indicator"
SIGNAL = "scheduled-maintenance-indication"
TOPICS = {"request": NAMESPACE + "/request", "receipt": NAMESPACE + "/receipt"}
PHASES = (
    ("before", True, "lit"),
    ("maintenance-locked", False, "off"),
    ("restored-health", True, "lit"),
)
MAX_CAPTURE_SECONDS = 60
ROLES = {
    "update": RoboticsInventoryKind.UPDATE_ARTIFACT,
    "virtual-compute": RoboticsInventoryKind.COMPUTE_UNIT,
    "jazzy-local": RoboticsInventoryKind.MIDDLEWARE_DOMAIN,
    "source": RoboticsInventoryKind.MIDDLEWARE_NODE,
    "receiver": RoboticsInventoryKind.MIDDLEWARE_NODE,
    "request": RoboticsInventoryKind.TOPIC,
    "receipt": RoboticsInventoryKind.TOPIC,
    "maintenance": RoboticsInventoryKind.CONTROL_CHANNEL,
    "maintenance-lock": RoboticsInventoryKind.SAFETY_CONTROL,
    "controller": RoboticsInventoryKind.CONTROLLER,
    "actuator": RoboticsInventoryKind.ACTUATOR,
    "indicator": RoboticsInventoryKind.PHYSICAL_COMPONENT,
}
CONTROL_EDGE = (RelationKind.DECLARED_CONTROL, "maintenance", "controller")
ROBOTICS_LINKS = (
    (RelationKind.DECLARED_UPDATE, "update", "virtual-compute"),
    (RelationKind.CONTAINS, "jazzy-local", "source"),
    (RelationKind.CONTAINS, "jazzy-local", "receiver"),
    (RelationKind.CONTAINS, "jazzy-local", "request"),
    (RelationKind.CONTAINS, "jazzy-local", "receipt"),
    (RelationKind.DEPLOYED_ON, "source", "virtual-compute"),
    (RelationKind.DEPLOYED_ON, "receiver", "virtual-compute"),
    (RelationKind.PUBLISHES_TO, "source", "request"),
    (RelationKind.SUBSCRIBES_TO, "receiver", "request"),
    (RelationKind.PUBLISHES_TO, "receiver", "receipt"),
    (RelationKind.SUBSCRIBES_TO, "source", "receipt"),
    (RelationKind.DECLARED_COMMUNICATION, "receiver", "maintenance"),
    CONTROL_EDGE,
    (RelationKind.DECLARED_CONTROL, "maintenance-lock", "controller"),
    (RelationKind.DECLARED_CONTROL, "controller", "actuator"),
    (RelationKind.DECLARED_PHYSICAL_INFLUENCE, "actuator", "indicator"),
)


def ReadSelected(path: Path, name: str, limit: int) -> bytes:
    """Read one selected physical file through the normal bounded artifact reader."""

    content = BytesIO()
    ReadArtifactFile(path.absolute(), name, content, max_bytes=limit)

    return content.getvalue()


def BuildArchive(source: bytes) -> bytes:
    """Return a timestamp-independent, executable archive of the exact source."""

    output = BytesIO()
    files = (
        ("__main__.py", b"from indicator_capture import Main\nraise SystemExit(Main())\n"),
        ("indicator_capture.py", source),
    )

    with ZipFile(output, "w") as archive:
        for name, content in files:
            member = ZipInfo(name)
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            archive.writestr(member, content)

    return output.getvalue()


def ReadUtc(value: object) -> datetime:
    """Read the exact UTC timestamp format emitted by the isolated collector."""

    if not isinstance(value, str):
        raise ValueError("the retained ROS 2 time must be text")

    instant = datetime.fromisoformat(value)

    if instant.tzinfo != timezone.utc or instant.isoformat(timespec="microseconds") != value:
        raise ValueError("the retained ROS 2 time is outside the UTC profile")

    return instant


def ReadCapture(original: bytes, artifactDigest: str) -> tuple[str, str, list[dict[str, object]]]:
    """Admit only the pinned runtime and matching observations for all three phases."""

    try:
        observed = json.loads(original.decode("utf-8"), object_pairs_hook=UniqueWorkspaceObject)
        started = ReadUtc(observed["started_at"])
        finished = ReadUtc(observed["finished_at"])
        times = tuple(ReadUtc(case["observed_at"]) for case in observed["cases"])

    except (TypeError, KeyError, ValueError, RecursionError):
        pass

    else:
        order = (started, *times, finished)

        if (len(times) == len(PHASES) and tuple(sorted(order)) == order
                and (finished - started).total_seconds() <= MAX_CAPTURE_SECONDS):
            return CheckCapture(observed, artifactDigest, started, finished, times)

    raise ValueError("the retained ROS 2 capture does not match the fixed scenario")


def CheckCapture(observed: dict, artifactDigest: str, started: datetime, finished: datetime,
                 times: tuple[datetime, ...]) -> tuple[str, str, list[dict[str, object]]]:
    """Match the pinned scenario only after validating the measured chronological window."""

    cases = [{
        "phase": name, "maintenance_enabled": enabled,
        "observed_at": instant.isoformat(timespec="microseconds"),
        "controller": {
            "node": NAMESPACE + "/virtual_indicator", "implementation": RMW, "input": SIGNAL,
            "initially_lit": False, "finally_lit": result == "lit",
        },
        "source": {
            "node": NAMESPACE + "/maintenance_source", "implementation": RMW,
            "published": SIGNAL, "response": result,
        },
    } for (name, enabled, result), instant in zip(PHASES, times, strict=True)]
    startedAt = started.isoformat(timespec="microseconds")
    finishedAt = finished.isoformat(timespec="microseconds")
    required = {
        "schema_version": 1, "profile": PROFILE, "artifact_sha256": artifactDigest,
        "topics": TOPICS, "started_at": startedAt, "finished_at": finishedAt,
        "runtime": {"distribution": "jazzy", "packages": PACKAGES, "interfaces": ["lo"]},
        "cases": cases,
    }

    if observed != required or CanonicalModelJson(observed) != CanonicalModelJson(required):
        raise ValueError("the retained ROS 2 capture does not match the fixed scenario")

    return startedAt, finishedAt, observed["cases"]


def RecordCapture(workspaceRoot: Path, source: bytes, artifact: bytes,
                  capture: bytes) -> dict[str, object]:
    """Verify source, executable and capture bindings before creating a scoped workspace."""

    if artifact != BuildArchive(source):
        raise ValueError("the selected executable does not match the checked-out capture source")

    digest = hashlib.sha256(artifact).hexdigest()
    started, finished, cases = ReadCapture(capture, digest)
    manifest = CanonicalModelJson({
        "schema_version": 1, "profile": PROFILE, "source_path": SOURCE_PATH,
        "source_sha256": hashlib.sha256(source).hexdigest(), "artifact_sha256": digest,
        "capture_sha256": hashlib.sha256(capture).hexdigest(),
    })
    target = Target(TargetKind.ARTIFACT, "manifest-sha256:" + hashlib.sha256(manifest).hexdigest())
    workspaces = LocalWorkspaceStore(workspaceRoot)
    workspace = workspaces.Create(WorkspaceConfiguration("ROS 2 virtual indicator"), WORKSPACE)
    scope = LocalScopeStore(workspaceRoot).Create(ScopeSnapshot(
        "ros2-indicator", WORKSPACE, targets=(target,), allow=(target,),
        authorization=ScopeAuthorization(AuthorizationState.GRANTED, "operator:local-example",
                                         "selection:authorize-synthetic"),
    ))

    if not scope.Check(target, at=datetime.fromisoformat(finished)).Allowed():
        raise ValueError("the selected ROS 2 record is outside the saved scope")

    attributed = EvidenceProvenance(
        WORKSPACE, scope.Reference(), SOURCE_ID, "1", None, started, finished,
    )
    store = LocalEvidenceStore(workspaceRoot / "evidence")
    originals = (
        store.Put(source, "ros2-indicator-source", "text/x-python", attributed),
        store.Put(artifact, "ros2-indicator-executable", "application/zip", attributed),
        store.Put(capture, "ros2-indicator-capture", "application/json", attributed),
        store.Put(manifest, "ros2-indicator-selection", "application/json", attributed),
    )

    for record, payload in zip(originals, (source, artifact, capture, manifest), strict=True):
        if store.Get(record.evidence_id) != record or store.Read(record.reference) != payload:
            raise EvidenceIntegrityError("a retained ROS 2 original could not be reopened")

    sourceRecord, executable, captured, selection = originals
    provenance = ModelProvenance(
        SOURCE_ID, selection.evidence_id, finished, scope.Reference(), target.Reference(), "1",
        (selection.reference, captured.reference),
    )
    buildProvenance = replace(
        provenance, evidence_references=(selection.reference, sourceRecord.reference,
                                         executable.reference, captured.reference),
    )
    assets = {key: BuildRoboticsInventoryObject(
        WORKSPACE, role, key, provenance=provenance,
    ) for key, role in ROLES.items()}
    repository = SecurityObject(
        ObjectIdentity(WORKSPACE, ObjectKind.ASSET, "repository/1337/ros2-indicator"),
        {"source_path": SOURCE_PATH, "sha256": sourceRecord.reference.sha256}, (buildProvenance,),
    )
    build = SecurityObject(
        ObjectIdentity(WORKSPACE, ObjectKind.ASSET, "build-artifact/ros2-indicator"),
        {"artifact_kind": "software-build", "sha256": digest}, (buildProvenance,),
    )

    for key, attributes in (
        ("update", {"sha256": digest}),
        ("jazzy-local", {"transport": "ros2-dds", "packages": PACKAGES,
                         "namespace_interfaces": ["lo"]}),
        ("source", {"node": NAMESPACE + "/maintenance_source"}),
        ("receiver", {"node": NAMESPACE + "/virtual_indicator"}),
        ("request", {"name": TOPICS["request"]}),
        ("receipt", {"name": TOPICS["receipt"]}),
        ("indicator", {"effect_kind": "virtual-indicator"}),
    ):
        asset = assets[key]
        assets[key] = replace(asset, attributes={**asset.attributes, **attributes})

    links = {item: BuildRoboticsInventoryRelation(
        item[0], assets[item[1]], assets[item[2]], provenance=provenance,
    ) for item in ROBOTICS_LINKS}
    links[ROBOTICS_LINKS[0]] = replace(links[ROBOTICS_LINKS[0]], provenance=(buildProvenance,))
    related = tuple(Relation(
        RelationKind.RELATED_TO, left.Reference(), right.Reference(), {"relationship": meaning},
        (attribution,),
    ) for left, right, meaning, attribution in (
        (repository, build, "built-from-retained-source", buildProvenance),
        (build, assets["update"], "same-retained-executable", buildProvenance),
        (assets["virtual-compute"], assets["source"], "observed-node-hosting", provenance),
        (assets["request"], assets["receiver"], "observed-message-delivery", provenance),
    ))
    control = links[CONTROL_EDGE].Reference()
    effect = assets["indicator"].Reference()
    observedProvenance = replace(provenance, run_reference=captured.evidence_id)
    observations = tuple(Observation(
        "ros2-virtual-control", control,
        {**case, "virtual_effect_reference": effect,
         "effect_state": "reached" if cast(dict, case["controller"])["finally_lit"] else "blocked"},
        replace(observedProvenance, observed_at=str(case["observed_at"])),
    ) for case in cases)
    models = LocalModelStore(workspaceRoot)
    current = models.Create()
    candidate, _ = current.Apply(
        objects=(*assets.values(), repository, build),
        relations=(*links.values(), *related), observations=observations,
    )
    saved = models.Save(candidate, expected_revision=current.revision)
    workspaces.Save(replace(
        workspace, scope_references=(scope.Reference(),),
        evidence_references=tuple(item.reference for item in originals),
        evidence_record_references=tuple(item.evidence_id for item in originals),
    ))

    return {
        "scope_reference": scope.Reference(), "model_revision": saved.revision,
        "path": [item.Reference() for item in (
            repository, build, assets["update"], assets["virtual-compute"], assets["source"],
            assets["request"], assets["receiver"], assets["maintenance"], assets["controller"],
            assets["actuator"], assets["indicator"],
        )],
        "control_reference": control, "virtual_effect_reference": effect,
        "observations": {str(case["phase"]): item.Reference()
                         for case, item in zip(cases, observations, strict=True)},
        "evidence": {item.reference.role: item.evidence_id for item in originals},
    }


def Main() -> int:
    """Build the archive or import verified originals from an isolated capture."""

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    build = actions.add_parser("build", allow_abbrev=False)
    build.add_argument("artifact", type=Path)
    record = actions.add_parser("record", allow_abbrev=False)
    record.add_argument("artifact", type=Path)
    record.add_argument("capture", type=Path)
    record.add_argument("workspace", type=Path)
    record.add_argument("--authorize-synthetic", required=True, action="store_true")
    options = parser.parse_args()

    try:
        source = ReadSelected(SOURCE, "capture.py", 65536)

        if options.action == "build":
            with options.artifact.open("xb") as stream:
                stream.write(BuildArchive(source))

            return 0

        artifact = ReadSelected(options.artifact, "capture.pyz", 65536)
        capture = ReadSelected(options.capture, "capture.json", 4096)
        receipt = RecordCapture(options.workspace, source, artifact, capture)

    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))

    print(json.dumps(receipt, sort_keys=True, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
