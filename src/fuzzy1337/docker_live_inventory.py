# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read one explicitly registered local Docker container into the owned inventory importer."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import stat
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import TextIO

from fuzzy1337.adapters import (
    AdapterInvocation,
    AdapterRequest,
    EvidenceReference,
    ExecutionState,
    ImpactLevel,
)
from fuzzy1337.artifact_inputs import ArtifactPathInfo, ArtifactReadConsent, PhysicalIdentity
from fuzzy1337.docker_inventory import (
    Container,
    Decode,
    DockerInventoryLimits,
    FullId,
    InventoryBatch,
)
from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore, RequireEvidenceDigest
from fuzzy1337.executors import (
    CapabilityDescriptor,
    ExecutionAuthorization,
    ExecutionResources,
    ExecutionTermination,
    InvocationDigest,
    LocalExecutionRequest,
    LocalExecutor,
)
from fuzzy1337.local_image_commands import ExplicitLocalPath
from fuzzy1337.local_image_material import MAX_DOCKER_EXECUTABLE_BYTES
from fuzzy1337.local_image_policy import LocalImageEnvironment
from fuzzy1337.model import CanonicalModelJson, LocalModelStore, ModelProvenance
from fuzzy1337.native_image_capture import SelectedFile
from fuzzy1337.nucleiscan import ReadNucleiPolicy
from fuzzy1337.policy import Digest
from fuzzy1337.runtime_commands import (
    RequireRuntimeAnchor,
    RunRuntimeCommands,
    RuntimeArgumentParser,
    RuntimeFailure,
    RuntimeProfile,
)
from fuzzy1337.scope import LocalScopeStore, Target, TargetKind
from fuzzy1337.workspace import LocalWorkspaceStore, RequireWorkspaceText

_CAPABILITY = CapabilityDescriptor("runtime.docker-inspect", "inventory.docker-live",
                                   ImpactLevel.SAFE, required_privileges=("local-docker-read",))
_PROFILE = "docker-local-container-inspect-v1"
_CONFIG_FIELDS = ("Privileged", "ReadonlyRootfs", "CapAdd", "CapDrop", "PidMode", "IpcMode",
                  "UsernsMode", "NetworkMode", "SecurityOpt")
_FIELDS = ",".join('"' + name + '":{{json (index .HostConfig "' + name + '")}}'
                   for name in _CONFIG_FIELDS)
# The CLI's raw-map fallback rejects missing keys. Optional fields use Go's index function.
_TEMPLATE = (
    '[{"Id":{{json .Id}},"Image":{{json .Image}},'
    '"Config":{"User":{{json (index .Config "User")}},'
    '"ExposedPorts":{{json (index .Config "ExposedPorts")}}},'
    '"HostConfig":{' + _FIELDS + '},"AppArmorProfile":{{json (index . "AppArmorProfile")}},'
    '"RestartCount":{{json (index . "RestartCount")}},"State":{"Running":{{json .State.Running}},'
    '"Status":{{json .State.Status}},"Paused":{{json (index .State "Paused")}},'
    '"Restarting":{{json (index .State "Restarting")}},'
    '"OOMKilled":{{json (index .State "OOMKilled")}},'
    '"Health":{{with index .State "Health"}}{"Status":{{json .Status}}}{{else}}null{{end}}},'
    '"NetworkSettings":{"Ports":{{json (index .NetworkSettings "Ports")}},"Networks":'
    '{{$nets := index .NetworkSettings "Networks"}}{{$known := true}}{{range $nets}}'
    '{{if not (index . "NetworkID")}}{{$known = false}}{{end}}{{end}}{{if and $known $nets}}{ '
    '{{$sep := ""}}{{range $name,$net := $nets}}{{$sep}}{{$sep = ","}}'
    '{{json $name}}:{"NetworkID":{{json $net.NetworkID}},'
    '"IPAddress":{{json (index $net "IPAddress")}},'
    '"GlobalIPv6Address":{{json (index $net "GlobalIPv6Address")}}}{{end}}}{{else}}null{{end}}},'
    '"Mounts":{{$mounts := index . "Mounts"}}{{if eq $mounts nil}}null{{else}}['
    '{{range $i,$m := $mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},'
    '"Source":{{json (index $m "Source")}},"Destination":{{json $m.Destination}},'
    '"RW":{{json (index $m "RW")}},"Name":{{json (index $m "Name")}}}{{end}}]{{end}}}]'
)


def ProjectionFields(value: object, allowed: dict[str, type]) -> dict[str, object]:
    """Accept only the selected names and exact JSON types before writing provider stdout.

    Args:
        value: One provider object or a missing optional section.
        allowed: The projected keys and their permitted non-null types.

    Returns:
        The validated object, or an empty mapping for a missing section.
    """

    if value is None:
        return {}

    if not isinstance(value, dict) or set(value).difference(allowed):
        raise RuntimeFailure("unexpected-output")

    for key, leaf in value.items():
        if leaf is not None and type(leaf) is not allowed[key]:
            raise RuntimeFailure("unexpected-output")

    return value


def VerifyProjection(row: dict[str, object]) -> None:
    """Refuse raw environment, labels, health logs and other unrequested provider output.

    Args:
        row: One decoded container from the bounded stdout of the pinned provider.
    """

    fields = {"Id": str, "Image": str, "Config": dict, "HostConfig": dict,
              "AppArmorProfile": str, "RestartCount": int, "State": dict,
              "NetworkSettings": dict, "Mounts": list}
    ProjectionFields(row, fields)
    ProjectionFields(row.get("Config"), {"User": str, "ExposedPorts": dict})
    host = ProjectionFields(row.get("HostConfig"), {"Privileged": bool, "ReadonlyRootfs": bool,
        "CapAdd": list, "CapDrop": list, "PidMode": str, "IpcMode": str, "UsernsMode": str,
        "NetworkMode": str, "SecurityOpt": list})

    for key in ("CapAdd", "CapDrop", "SecurityOpt"):
        names = host.get(key)

        if isinstance(names, list) and any(type(name) is not str for name in names):
            raise RuntimeFailure("unexpected-output")

    state = ProjectionFields(row.get("State"), {"Running": bool, "Status": str, "Paused": bool,
                             "Restarting": bool, "OOMKilled": bool, "Health": dict})
    ProjectionFields(state.get("Health"), {"Status": str})
    settings = ProjectionFields(row.get("NetworkSettings"), {"Ports": dict, "Networks": dict})
    networks, ports, mounts = settings.get("Networks"), settings.get("Ports"), row.get("Mounts")

    if isinstance(networks, dict):
        for network in networks.values():
            ProjectionFields(network, {"NetworkID": str, "IPAddress": str,
                                       "GlobalIPv6Address": str})

    if isinstance(ports, dict):
        for bindings in ports.values():
            if bindings is None:
                continue

            if not isinstance(bindings, list):
                raise RuntimeFailure("unexpected-output")

            for binding in bindings:
                ProjectionFields(binding, {"HostIp": str, "HostPort": str})

    if isinstance(mounts, list):
        for mount in mounts:
            ProjectionFields(mount, {"Type": str, "Source": str, "Name": str,
                                     "Destination": str, "RW": bool})


def SourceTarget(options: argparse.Namespace) -> Target:
    """Bind the host, container, executable bytes and endpoint as one scope registration.

    Args:
        options: Explicit source selections from the closed command grammar.

    Returns:
        The exact artifact target to register and allow.
    """

    descriptor = {"profile": _PROFILE, "container_id": FullId(options.container),
                  "host": options.host, "executable": str(options.docker),
                  "executable_sha256": options.docker_sha256, "socket": str(options.socket)}
    RequireEvidenceDigest(options.docker_sha256)

    return Target(TargetKind.ARTIFACT, "manifest-sha256:" + Digest(descriptor))


def SocketMaterial(path: Path) -> tuple[int, int, int, int, int, int]:
    """Observe the selected physical endpoint and its mode without contacting it.

    Args:
        path: Explicit absolute socket path with a physical parent chain.

    Returns:
        Device, inode, mode, owner, group and change time of the Unix socket.
    """

    ArtifactPathInfo(path.parent, directory=True)
    metadata = path.lstat()

    if not stat.S_ISSOCK(metadata.st_mode) or not metadata.st_ino:
        raise ValueError("the selected Docker endpoint must be a physical Unix socket")

    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid, metadata.st_gid,
            metadata.st_ctime_ns)


def RunLiveDocker(arguments: Sequence[str], output: TextIO, *, jsonOutput: bool,
                  clock: Callable[[], datetime]) -> int:
    """Plan or collect a selected container, retaining separate capture and import receipts.

    Args:
        arguments: Explicit runtime collection arguments.
        output: Destination for the bounded terminal summary.
        jsonOutput: Request a machine-readable terminal result.
        clock: Current aware decision and observation time.

    Returns:
        Zero on success, two for configuration, three for denial, four for failure,
        or 130 on interruption.
    """

    parser = RuntimeArgumentParser(prog="1337 runtime collect-docker", add_help=False)
    parser.add_argument("workspace", type=Path)

    for name in ("container", "host", "docker-sha256"):
        parser.add_argument("--" + name, required=True)

    for name in ("docker", "socket"):
        parser.add_argument("--" + name, required=True, type=ExplicitLocalPath)

    for name in ("owner", "read-consent-reference", "scope", "run"):
        parser.add_argument("--" + name)

    parser.add_argument("--expected-revision", type=int)
    parser.add_argument("--expected-workspace-revision", type=int)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--approve-local-read", action="store_true")
    result: dict[str, object] = {"schema_version": 1, "command": "runtime.collect-docker",
                                "status": "failed", "failure": "configuration"}

    try:
        options = parser.parse_args(arguments)
        target = SourceTarget(options)
        selection = (options.owner, options.read_consent_reference, options.scope, options.run,
                     options.expected_revision, options.expected_workspace_revision, options.policy)

        if options.plan:
            if options.approve_local_read or any(item is not None for item in selection):
                raise ValueError("a plan excludes execution arguments")

            result.update(status="planned", failure=None, target=target.ToDict(),
                          capability=_CAPABILITY.identifier)
            status = 0

        else:
            if not options.approve_local_read or any(item is None for item in selection):
                raise RuntimeFailure("authorization", 3)

            consent = ArtifactReadConsent(options.owner, options.read_consent_reference)
            RequireWorkspaceText(options.run, "run")
            result["failure"] = "acquisition"
            status = Collect(options, target, consent, clock, result)

    except RuntimeFailure as error:
        result.update(status="failed", failure=error.category)
        status = error.status

    except (OSError, ValueError, RuntimeError):
        status = 2 if result["failure"] == "configuration" else 4

    except KeyboardInterrupt:
        result.update(status="failed", failure="interrupted")
        status = 130

    if jsonOutput:
        output.write(CanonicalModelJson(result).decode() + "\n")

    else:
        output.write(f"Docker inventory: {result['status']}\n")

        if result.get("target"):
            output.write(CanonicalModelJson(result["target"]).decode() + "\n")

        if result["failure"]:
            output.write(f"Failure: {result['failure']}\n")

    return status


def Collect(options: argparse.Namespace, target: Target, consent: ArtifactReadConsent,
            clock: Callable[[], datetime], result: dict[str, object]) -> int:
    """Check current owner, material and authority before launch and before using stdout.

    Args:
        options: Parsed actor, policy, selected source and owner revisions.
        target: Registered descriptor for this exact runtime and container.
        consent: Current actor and original read approval reference.
        clock: Current aware decision and observation time.
        result: Caller-owned summary recording partial results and acknowledgement.

    Returns:
        Zero when the capture and normalized inventory are both acknowledged.
    """

    store = LocalWorkspaceStore(options.workspace)
    root = store.root
    workspace = store.Open()
    model = LocalModelStore(root).Open()
    scope = LocalScopeStore(root).Open(options.scope)
    policy = ReadNucleiPolicy(options.policy)
    host = RequireRuntimeAnchor(model, "docker-inspect", options.host)

    if model.workspace_id != workspace.workspace_id or scope.workspace_id != workspace.workspace_id:
        raise RuntimeFailure("integrity")

    if (model.revision, workspace.revision) != (
        options.expected_revision, options.expected_workspace_revision
    ):
        raise RuntimeFailure("revision-conflict")

    expires = clock() + timedelta(seconds=policy.max_authorization_seconds)

    def RequireAuthority() -> None:
        """Refuse a missing, expired, changed or revoked exact source/policy privilege."""

        permission = next((entry for entry in policy.permissions
                           if entry.capability_id == _CAPABILITY.identifier
                           and entry.adapter_id == _CAPABILITY.adapter_id), None)

        if LocalScopeStore(root).Open(options.scope) != scope or (
            ReadNucleiPolicy(options.policy) != policy or clock() >= expires
            or not scope.Check(target, at=clock()).Allowed()
            or permission is None
            or permission.granted_privileges != _CAPABILITY.required_privileges
            or ImpactLevel.PASSIVE in (policy.maximum_impact, permission.maximum_impact)
        ):
            raise RuntimeFailure("authorization", 3)

        if store.Open() != workspace or LocalModelStore(root).Open() != model:
            raise RuntimeFailure("revision-conflict")

    RequireAuthority()
    socket = SocketMaterial(options.socket)
    binary = SelectedFile(options.docker, "docker-executable", MAX_DOCKER_EXECUTABLE_BYTES)

    if binary.sha256 != options.docker_sha256 or not options.docker.stat().st_mode & 0o111:
        raise RuntimeFailure("material")

    with tempfile.TemporaryDirectory(prefix="docker-inventory-", dir=root) as directory:
        scratch = Path(directory)
        config = scratch / "docker-config"
        config.mkdir(mode=0o700)
        (scratch / "home").mkdir(mode=0o700)
        (config / "config.json").write_bytes(b"{}\n")
        invocation = AdapterInvocation(_CAPABILITY.adapter_id, AdapterRequest(
            _CAPABILITY.identifier, target.Reference(), ImpactLevel.SAFE, {"profile": _PROFILE}),
            (str(options.docker), "--host", "unix://" + str(options.socket),
             "--config", str(config),
             "container", "inspect", "--format", _TEMPLATE, options.container),
            timeout_seconds=10)
        digest = InvocationDigest(invocation)
        authority = ExecutionAuthorization("authorization:" + Digest((digest, scope.ToDict(),
            policy, consent)), scope.Reference(), policy.Reference(), digest,
            _CAPABILITY.required_privileges)
        request = LocalExecutionRequest(invocation, _CAPABILITY, authority,
            workspace=scratch.relative_to(root).as_posix(),
            environment=LocalImageEnvironment(scratch),
            resources=ExecutionResources(DockerInventoryLimits().max_bytes, 8192))

        def Verify(current: LocalExecutionRequest) -> None:
            """Recheck exact immutable input and original executable/socket before contact."""

            RequireAuthority()

            if current is not request or SocketMaterial(options.socket) != socket or (
                PhysicalIdentity(ArtifactPathInfo(options.docker)) != binary.physical_identity
                or (config / "config.json").read_bytes() != b"{}\n"
            ):
                raise RuntimeFailure("material")

        started = clock().isoformat()
        response = asyncio.run(LocalExecutor(root).Execute(request, pre_launch=Verify))
        finished = clock().isoformat()

        if response.termination is not ExecutionTermination.PROCESS_EXIT or (
            response.execution.state is not ExecutionState.SUCCEEDED
            or response.execution.exit_code != 0
        ):
            raise RuntimeFailure("provider")

        Verify(request)
        rows = Decode(response.stdout, DockerInventoryLimits(), sourceOrder=True)

        if len(rows) != 1 or rows[0].get("Id") != options.container:
            raise RuntimeFailure("container-identity")

        VerifyProjection(rows[0])
        evidence = LocalEvidenceStore(root / "evidence")
        sourceId, sourceVersion, _ = RuntimeProfile("docker-inspect")
        stdoutDigest = hashlib.sha256(response.stdout).hexdigest()
        sourceRef = EvidenceReference("docker-inspect", "blobs/sha256/" + stdoutDigest,
                                      stdoutDigest, "application/json", len(response.stdout))
        provenance = ModelProvenance(sourceId, options.run, finished, scope.Reference(),
                                     host, None, (sourceRef,))
        Container(InventoryBatch(model, provenance), rows[0], host, DockerInventoryLimits())
        inventory = evidence.Put(response.stdout, "docker-inspect", "application/json",
            EvidenceProvenance(workspace.workspace_id, scope.Reference(), sourceId,
                               sourceVersion, None, started, finished))
        result["inventory_manifest"] = inventory.evidence_id
        result["failure"] = "receipt"
        payload = {"schema_version": 1, "profile": _PROFILE, "container_id": options.container,
            "host": host, "run": options.run, "scope": scope.Reference(),
            "policy": policy.Reference(), "target": target.ToDict(),
            "owner": consent.actor_ref, "read_consent": consent.record_ref,
            "executable_sha256": binary.sha256, "socket_identity": socket,
            "socket_mode": stat.S_IMODE(socket[2]),
            "socket_world_writable": bool(socket[2] & 0o002),
            "inventory_manifest": inventory.evidence_id,
            "stdout_sha256": inventory.reference.sha256}
        receipt = evidence.Put(CanonicalModelJson(payload), "docker-runtime-capture",
            "application/json", EvidenceProvenance(workspace.workspace_id, scope.Reference(),
            _CAPABILITY.adapter_id, _PROFILE, None, started, finished, digest, response.execution))
        result["receipt"] = receipt.evidence_id
        references = {item for item in workspace.evidence_references}
        references.update((inventory.reference, receipt.reference))
        ids = {*workspace.evidence_record_references, inventory.evidence_id, receipt.evidence_id}
        proposed = replace(workspace, evidence_references=tuple(sorted(references,
            key=lambda item: (item.locator, item.role))),
            evidence_record_references=tuple(sorted(ids)))
        Verify(request)
        result["capture_workspace_commit"] = "unknown"
        saved = store.Save(proposed)

        if store.Open() != saved or evidence.Get(receipt.evidence_id) != receipt:
            raise RuntimeFailure("receipt")

        result.update(capture_workspace_commit="confirmed", workspace_revision=saved.revision)
        stream = io.StringIO()
        status = RunRuntimeCommands(["import", "docker-inspect", str(root),
            "--evidence", inventory.evidence_id, "--host", host, "--scope", options.scope,
            "--run", options.run, "--expected-revision", str(model.revision),
            "--expected-workspace-revision", str(saved.revision)], stream, json_output=True,
            clock=clock)
        imported = json.loads(stream.getvalue())
        result["inventory"] = imported

        if status:
            raise RuntimeFailure("import", status)

        result.update(status="succeeded", failure=None,
                      workspace_revision=imported["workspace_revision"])

        return 0
