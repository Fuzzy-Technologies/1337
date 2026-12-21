# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Explicit workspace, consent and bounded endpoint or selected artifact product commands."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn, TextIO
from urllib.parse import urlsplit

from fuzzy1337.adapters import SerializeContract
from fuzzy1337.adapters.native_web import (
    NATIVE_DIRECTORY_INDEX_CHECK_ID,
    NATIVE_FILE_CANARY_CHECK_ID,
    NATIVE_HTML_REFLECTION_CHECK_ID,
    NATIVE_PROMETHEUS_CHECK_ID,
    NATIVE_SQL_BOOLEAN_SAMPLE_CHECK_ID,
    NATIVE_WEB_CHECK_ID,
    NativeWebEndpoint,
)
from fuzzy1337.artifact_inputs import ArtifactProfile, ArtifactReadConsent
from fuzzy1337.artifact_policy import ArtifactDenialReason, ArtifactDeniedError
from fuzzy1337.configuration_workflow import (
    ConfigurationScanSelection,
    ConfigurationScanSummary,
    RunSyntheticConfigurationScan,
)
from fuzzy1337.discovery import DiscoveryLimits
from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.image_workflow import ImageScanSelection, ImageScanSummary, RunSyntheticImageScan
from fuzzy1337.jobs import JobEvent, JobEventKind
from fuzzy1337.model import LocalModelStore, ObjectKind
from fuzzy1337.native_web import (
    NativeWebAuthorityDeniedError,
    NativeWebScanLimits,
    NativeWebScanSummary,
    PlanNativeWebScan,
    RunNativeWebScan,
)
from fuzzy1337.nucleiscan import (
    NucleiAuthorityDeniedError,
    NucleiScanLimits,
    NucleiScanSummary,
    NucleiUnavailableError,
    PlanNucleiScan,
    ReadNucleiPolicy,
    ReadNucleiProfile,
    RunNucleiScan,
)
from fuzzy1337.policy import ImpactPolicy, PolicyConfirmation, PolicyDeniedError
from fuzzy1337.portscan import (
    PlanPortScan,
    PortScanAuthorityDeniedError,
    PortScanLimits,
    PortScanSummary,
    PortScanUnavailableError,
    RunPortScan,
)
from fuzzy1337.quickscan import QuickScanSummary, RunQuickScan, VerifyWorkspaceEvidence
from fuzzy1337.scope import (
    AuthorizationState,
    LocalScopeStore,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    WorkspaceBusyError,
    WorkspaceConfiguration,
    WorkspaceConflictError,
)

if TYPE_CHECKING:
    from fuzzy1337.native_configuration_workflow import NativeConfigurationScanSummary
    from fuzzy1337.native_image_workflow import NativeImageScanSummary


class ProductArgumentParser(argparse.ArgumentParser):
    """Keep rejected product arguments out of diagnostic output as well as shell history."""

    def Error(self, message: str) -> NoReturn:
        """Reject malformed arguments without reflecting unknown credential-bearing values.

        Args:
            message: Untrusted argparse diagnostic, deliberately excluded from output.

        Returns:
            This callback never returns; invalid arguments terminate command parsing.

        Raises:
            SystemExit: Usage and a generic actionable diagnostic exit with status two.
        """

        super().error("Invalid command arguments; use --help for explicit required inputs.")

    # argparse owns this callback name; implementation keeps project method naming.
    error = Error


def Endpoint(value: str) -> Target:
    """Accept only explicit literal-IP HTTP(S) paths without credential-bearing URL fields.

    Args:
        value: Operator-selected non-secret endpoint literal.

    Returns:
        Canonical typed URL target; no name resolution or network request occurs.

    Raises:
        ValueError: The URL contains a hostname, query, fragment or credential field.
    """

    parsed = urlsplit(value)

    if (
        parsed.query or parsed.fragment
        or parsed.username is not None or parsed.password is not None
    ):
        raise ValueError("discovery URL must not contain queries, fragments or credentials")

    ipaddress.ip_address(parsed.hostname or "")

    return Target(TargetKind.URL, value)


def Ports(value: str) -> tuple[int, ...]:
    """Parse only an explicit bounded comma-separated integer TCP port selection.

    Args:
        value: One through 1024 decimal port literals; no ranges, names, or extra flags.

    Returns:
        Immutable ports, with numeric and uniqueness validation owned by the adapter.

    Raises:
        ValueError: The selected grammar or bounded input size is unsupported.
    """

    values = value.split(",")

    if not 1 <= len(values) <= 1024 or any(
        not item.isascii() or not item.isdecimal() or len(item) > 5 for item in values
    ):
        raise ValueError("ports require a bounded explicit comma-separated integer list")

    return tuple(int(item) for item in values)


def WriteJson(output: TextIO, document: object) -> None:
    """Write one complete strict JSON line with immediate presentation flushing.

    Args:
        output: Operator output stream.
        document: Detached machine-readable fields without raw evidence contents.
    """

    output.write(json.dumps(document, sort_keys=True, allow_nan=False) + "\n")
    output.flush()


def CreateWorkspace(path: Path, workspace_id: str, display_name: str) -> dict[str, object]:
    """Initialize existing workspace/model stores without authorizing or contacting targets.

    Args:
        path: New workspace root beneath an existing operator-owned parent.
        workspace_id: Durable lowercase workspace identifier.
        display_name: Non-secret display metadata.

    Returns:
        Created authoritative metadata with initialized empty model.
    """

    store = LocalWorkspaceStore(path)
    state = store.Create(WorkspaceConfiguration(display_name), workspace_id)
    LocalModelStore(store.root).Create()

    return state.ToDict()


def OpenWorkspace(path: Path) -> dict[str, object]:
    """Reopen and verify the existing shared model and every retained evidence acquisition.

    Args:
        path: Existing operator-owned workspace root.

    Returns:
        Detached authoritative metadata and finite model/evidence counts.

    Raises:
        ValueError: Evidence belongs to another workspace or integrity is inconsistent.
        EvidenceError: An acquisition or raw content cannot be independently verified.
    """

    store = LocalWorkspaceStore(path)
    workspace = store.Open()
    model = LocalModelStore(store.root).Open()
    evidence = LocalEvidenceStore(store.root / "evidence")

    VerifyWorkspaceEvidence(workspace, evidence)

    return {
        "schema_version": 1,
        "workspace": workspace.ToDict(),
        "model_revision": model.revision,
        "object_counts": {kind.value: len(model.Objects(kind)) for kind in ObjectKind},
        "relation_count": len(model.relations),
        "verified_evidence_records": len(workspace.evidence_record_references),
    }


def CreateScope(path: Path, arguments: argparse.Namespace) -> dict[str, object]:
    """Record supplied targets/rules and explicit consent without inferring any approval.

    Args:
        path: Existing initialized workspace root.
        arguments: Parsed finite targets, actor, consent and validity fields.

    Returns:
        Created scope document, including unknown consent when no grant was supplied.
    """

    workspaceStore = LocalWorkspaceStore(path)
    workspace = workspaceStore.Open()
    targets = tuple(Endpoint(value) for value in arguments.allow_url) + tuple(
        Target(TargetKind.IP, value) for value in arguments.allow_ip
    ) + tuple(
        Target(TargetKind.ARTIFACT, value) for value in arguments.allow_artifact
    ) + tuple(
        NativeWebEndpoint(value, check_id=NATIVE_FILE_CANARY_CHECK_ID)[0]
        for value in getattr(arguments, "allow_canary_url", ())
    )
    exclusions = tuple(Endpoint(value) for value in arguments.exclude_url) + tuple(
        Target(TargetKind.IP, value) for value in arguments.exclude_ip
    ) + tuple(
        Target(TargetKind.ARTIFACT, value) for value in arguments.exclude_artifact
    ) + tuple(
        NativeWebEndpoint(value, check_id=NATIVE_FILE_CANARY_CHECK_ID)[0]
        for value in getattr(arguments, "exclude_canary_url", ())
    )

    if not targets or len(targets) + len(exclusions) > 64:
        raise ValueError("scope must supply between one and 64 explicit rules")

    authorization = ScopeAuthorization(
        AuthorizationState.GRANTED if arguments.grant_consent else AuthorizationState.UNKNOWN,
        arguments.owner, arguments.consent_reference, arguments.valid_from, arguments.valid_until,
    )

    snapshot = ScopeSnapshot(
        arguments.id, workspace.workspace_id, authorization, targets=targets, allow=targets,
        exclusions=exclusions,
    )

    snapshot = LocalScopeStore(workspaceStore.root).Create(snapshot)

    return snapshot.ToDict()


def CommandParser(command: str) -> argparse.ArgumentParser:
    """Build only the selected namespace's explicit local product commands.

    Args:
        command: Canonical workspace, scope or scan namespace.

    Returns:
        Finite parser which never dispatches a scanner by itself.
    """

    parser = ProductArgumentParser(prog=f"1337 {command}")
    actions = parser.add_subparsers(dest="action", required=True)

    if command == "workspace":
        create = actions.add_parser("create", help="Create a workspace and empty shared model.")
        create.add_argument("path", type=Path)
        create.add_argument("--id", required=True)
        create.add_argument("--name", required=True)
        actions.add_parser("open", help="Verify retained workspace/model/evidence.").add_argument(
            "path", type=Path,
        )

    elif command == "scope":
        create = actions.add_parser("create", help="Record explicit rules and operator consent.")
        create.add_argument("path", type=Path)
        create.add_argument("--id", required=True)
        create.add_argument("--allow-url", action="append", default=[])
        create.add_argument("--allow-canary-url", action="append", default=[],
                            help="Exact repository-owned loopback file-canary URL.")
        create.add_argument("--allow-ip", action="append", default=[])
        create.add_argument("--allow-artifact", action="append", default=[],
                            help="Explicit manifest-sha256:<lowercase-sha256> artifact target.")
        create.add_argument("--exclude-url", action="append", default=[])
        create.add_argument("--exclude-canary-url", action="append", default=[],
                            help="Exclude an exact owned loopback file-canary URL.")
        create.add_argument("--exclude-ip", action="append", default=[])
        create.add_argument("--exclude-artifact", action="append", default=[])
        create.add_argument("--grant-consent", action="store_true")
        create.add_argument("--owner")
        create.add_argument("--consent-reference")
        create.add_argument("--valid-from")
        create.add_argument("--valid-until")

    elif command == "scan":
        from fuzzy1337.native_crawl_commands import AddCrawlArguments

        crawl = actions.add_parser("crawl",
                                   help="Plan/run an explicitly selected SAFE native crawl.")
        AddCrawlArguments(crawl)
        quick = actions.add_parser("quick", help="Run bounded approved SAFE endpoint discovery.")
        quick.add_argument("path", type=Path)
        quick.add_argument("--scope", required=True)
        quick.add_argument("--owner", required=True)
        quick.add_argument("--target", action="append", required=True)
        quick.add_argument("--approve-safe-http", action="store_true")
        quick.add_argument("--tls-ca-der",
                           help="Base64 DER of one public CA for a single loopback HTTPS target.")
        quick.add_argument("--max-endpoints", type=int, default=8)
        quick.add_argument("--request-timeout", type=float, default=3.0)
        quick.add_argument("--interval", type=float, default=0.2)
        quick.add_argument("--timeout", type=float, default=30.0)
        quick.add_argument("--events-json", action="store_true")
        ports = actions.add_parser("ports", help="Plan/run finite STANDARD TCP-connect discovery.")
        ports.add_argument("path", type=Path)
        ports.add_argument("--scope", required=True)
        ports.add_argument("--owner", required=True)
        ports.add_argument("--target", required=True)
        ports.add_argument("--ports", type=Ports, required=True)
        ports.add_argument("--policy", type=Path, required=True)
        ports.add_argument("--executable", required=True)
        ports.add_argument("--timeout", type=int, default=30)
        ports.add_argument("--plan", action="store_true")
        ports.add_argument("--confirm-plan")
        ports.add_argument("--confirmation-reference")
        ports.add_argument("--events-json", action="store_true")
        nuclei = actions.add_parser("nuclei", help="Plan/run one reviewed STANDARD Nuclei profile.")
        nuclei.add_argument("path", type=Path)
        nuclei.add_argument("--scope", required=True)
        nuclei.add_argument("--owner", required=True)
        nuclei.add_argument("--target", required=True)
        nuclei.add_argument("--profile", type=Path, required=True)
        nuclei.add_argument("--policy", type=Path, required=True)
        nuclei.add_argument("--executable", required=True)
        nuclei.add_argument("--timeout", type=int, default=30)
        nuclei.add_argument("--rate-limit", type=int, default=2)
        nuclei.add_argument("--plan", action="store_true")
        nuclei.add_argument("--confirm-plan")
        nuclei.add_argument("--confirmation-reference")
        nuclei.add_argument("--events-json", action="store_true")
        web = actions.add_parser("web", help="Plan/run a first-party STANDARD web check.")
        web.add_argument("path", type=Path)
        web.add_argument("--check", choices=("git-head-exposure", "file-canary-disclosure",
                                           "prometheus-exposition", "directory-index",
                                           "html-reflection", "sql-boolean-sample"),
                         required=True)
        web.add_argument("--scope", required=True)
        web.add_argument("--owner", required=True)
        web.add_argument("--target", required=True)
        web.add_argument("--policy", type=Path, required=True)
        web.add_argument("--request-timeout", type=float, default=3.0)
        web.add_argument("--timeout", type=int, default=10)
        web.add_argument("--plan", action="store_true")
        web.add_argument("--confirm-plan")
        web.add_argument("--confirmation-reference")
        web.add_argument("--events-json", action="store_true")
        image = actions.add_parser("image", help="Plan/run an explicit synthetic or native image.")
        image.add_argument("path", type=Path)
        image.add_argument("--profile", choices=("synthetic", "native"), required=True,
                           help="Explicitly select fixture interpretation or native Trivy.")
        image.add_argument("--scope")
        image.add_argument("--owner", required=True)
        image.add_argument("--archive", required=True,
                           help="Synthetic absolute file or canonical native workspace path.")
        image.add_argument("--executable", type=Path, required=True,
                           help="Absolute selected trusted CPython or native Trivy executable.")
        image.add_argument("--producer", type=Path,
                           help="Absolute selected reviewed first-party image worker.")
        image.add_argument("--material", type=Path,
                           help="Absolute selected synthetic material policy.")
        image.add_argument("--read-consent-reference", required=True)
        image.add_argument("--cache-directory",
                           help="Explicit canonical native workspace-relative Trivy cache.")
        image.add_argument("--policy", type=Path,
                           help="Selected strict native ImpactPolicy, reread before authority use.")
        image.add_argument("--plan", action="store_true",
                           help="Native descriptive preview or scoped VERSION plan; no Trivy.")
        image.add_argument("--expected-config-id",
                           help="Explicit config SHA-256 pin checked before native model save.")
        image.add_argument("--approve-safe-image", action="store_true")
        image.add_argument("--timeout", type=int, default=30)
        image.add_argument("--report-format", choices=("json", "sarif"))
        image.add_argument("--report-output", type=Path)
        image.add_argument("--events-json", action="store_true")
        config = actions.add_parser("config",
                                    help="Run an explicit native or synthetic configuration scan.")
        config.add_argument("path", type=Path)
        config.add_argument("--profile", choices=("synthetic", "native"), required=True,
                            help="Explicitly select synthetic or pinned native interpretation.")
        config.add_argument("--type", "--kind", choices=("dockerfile", "kubernetes"), required=True,
                            help="Select Dockerfile or already-rendered Kubernetes source.")
        config.add_argument("--logical-path", required=True,
                            help="Exact selected source name in the reviewed input manifest.")
        config.add_argument("--source", type=Path, required=True,
                            help="Absolute explicitly selected configuration source file.")
        config.add_argument("--scope")
        config.add_argument("--owner", required=True)
        config.add_argument("--executable", type=Path, required=True,
                            help="Absolute selected trusted executable for the declared profile.")
        config.add_argument("--producer", type=Path,
                            help="Required synthetic-only reviewed first-party worker.")
        config.add_argument("--material", type=Path,
                            help="Required synthetic-only material policy.")
        config.add_argument("--policy", type=Path,
                            help="Explicit native policy, reread before each authority decision.")
        config.add_argument("--plan", action="store_true",
                            help="Native target preview or scoped VERSION plan without execution.")
        config.add_argument("--read-consent-reference", required=True)
        config.add_argument("--approve-safe-configuration", action="store_true")
        config.add_argument("--timeout", type=int, default=30)
        config.add_argument("--report-format", choices=("json", "sarif"))
        config.add_argument("--report-output", type=Path)
        config.add_argument("--events-json", action="store_true")

    else:
        raise ValueError("unsupported local command namespace")

    return parser


def RunCommands(
    command: str, argv: Sequence[str], output: TextIO, *, json_output: bool = False,
) -> int:
    """Execute local product commands with explicit safe machine and human output.

    Args:
        command: workspace, scope or scan namespace.
        argv: Namespace arguments excluding global --json.
        output: Explicit presentation stream, shared by CLI and foreground shell.
        json_output: Emit one JSON summary; scan --events-json emits a separate JSON-line stream.

    Returns:
        Zero for success, two for invalid inputs, three for denied scan, four for failure,
        or 130 for cancelled execution.

    Raises:
        SystemExit: Command parsing rejects missing or ambiguous arguments or prints help.
    """

    parser = CommandParser(command)
    arguments = parser.parse_args(argv)

    if command == "scope" and arguments.grant_consent and not all((
        arguments.owner, arguments.consent_reference, arguments.valid_from, arguments.valid_until,
    )):
        parser.error("--grant-consent requires owner, consent reference and both validity bounds")

    if command == "scan" and arguments.events_json and json_output:
        parser.error("choose --json or --events-json")

    if command == "scan" and arguments.action == "crawl":
        if arguments.plan and arguments.events_json:
            parser.error("planning emits one descriptive document without events")

        from fuzzy1337.native_crawl_commands import RunCrawlCommand

        return RunCrawlCommand(arguments, output, json_output=json_output)

    if command == "scan" and arguments.action in {"image", "config"} and (
        (arguments.report_format is None) != (arguments.report_output is None)
    ):
        parser.error("supply both report format and new output destination")

    if command == "scan" and arguments.action == "image":
        if arguments.profile == "synthetic":
            if not all((arguments.scope, arguments.producer, arguments.material)) or any((
                arguments.cache_directory is not None, arguments.policy is not None,
                arguments.plan, arguments.expected_config_id is not None,
            )):
                parser.error("synthetic image requires scope, producer and material only")

        else:
            if arguments.cache_directory is None or any((
                arguments.producer is not None, arguments.material is not None,
            )):
                parser.error("native image requires cache and excludes synthetic material")

            if (arguments.scope is None) != (arguments.policy is None) or (
                not arguments.plan and arguments.scope is None
            ):
                parser.error("native execution requires both scope and policy")

            if arguments.plan and any((arguments.events_json, arguments.report_format,
                                       arguments.approve_safe_image)):
                parser.error("planning emits one descriptive document without execution approval")

    if command == "scan" and arguments.action == "config":
        if arguments.profile == "synthetic":
            if not all((arguments.scope, arguments.producer, arguments.material)) or any((
                arguments.policy is not None, arguments.plan,
            )):
                parser.error("synthetic configuration requires scope, producer and material only")

        else:
            if arguments.producer is not None or arguments.material is not None:
                parser.error("native configuration excludes synthetic producer and material")

            if (arguments.scope is None) != (arguments.policy is None) or (
                not arguments.plan and arguments.scope is None
            ):
                parser.error("native configuration execution requires both scope and policy")

            if arguments.plan and any((arguments.events_json, arguments.report_format,
                                       arguments.approve_safe_configuration)):
                parser.error("native planning excludes execution approval, events and reports")

    if command == "scan" and arguments.action in {"nuclei", "web", "ports"}:
        if bool(arguments.confirm_plan) != bool(arguments.confirmation_reference):
            parser.error("supply both exact plan digest and confirmation record reference")

        if arguments.plan and (arguments.confirm_plan or arguments.events_json):
            parser.error("planning is read-only and emits one exact plan document")

    try:
        if command == "workspace":
            document = (CreateWorkspace(arguments.path, arguments.id, arguments.name)
                        if arguments.action == "create" else OpenWorkspace(arguments.path))

        elif command == "scope":
            document = CreateScope(arguments.path, arguments)

        else:
            if arguments.action == "config" and arguments.profile == "native":
                from fuzzy1337.native_configuration import NativeConfigurationSelection
                from fuzzy1337.native_configuration_material import NativeConfigurationMaterialError
                from fuzzy1337.native_configuration_workflow import (
                    PlanNativeConfigurationScan,
                    ScanNativeConfiguration,
                    ValidateSelection,
                )

                nativeConfigurationSelection = NativeConfigurationSelection(
                    ArtifactProfile.DOCKERFILE if arguments.type == "dockerfile" else
                    ArtifactProfile.KUBERNETES, arguments.logical_path, arguments.source,
                    arguments.executable,
                    ArtifactReadConsent(arguments.owner, arguments.read_consent_reference))
                configurationRoot = LocalWorkspaceStore(arguments.path).root
                ValidateSelection(configurationRoot, arguments.owner,
                                  nativeConfigurationSelection, arguments.timeout)

                def NativeConfigurationReadPolicy() -> ImpactPolicy:
                    """Reread native policy independently of source consent and approval."""

                    return ReadNucleiPolicy(arguments.policy)

                if arguments.plan:
                    try:
                        configurationPlan = asyncio.run(PlanNativeConfigurationScan(
                            configurationRoot, arguments.owner, nativeConfigurationSelection,
                            scope_id=arguments.scope, policy_provider=NativeConfigurationReadPolicy
                            if arguments.policy is not None else None,
                            timeout_seconds=arguments.timeout))

                    except NativeConfigurationMaterialError:
                        WriteJson(output, {"schema_version": 1, "state": "failed",
                            "failure": {"code": "provider",
                                "message": "Selected native configuration material is unverified"}})

                        return 4

                    WriteJson(output, configurationPlan.ToDict())

                    return 0

            if arguments.action == "image" and arguments.profile == "native":
                from fuzzy1337.images import ImageIdentity
                from fuzzy1337.native_image_capture import NativeTrivySelection
                from fuzzy1337.native_image_observation import NativeImageObservationError
                from fuzzy1337.native_image_workflow import PlanNativeImageScan, ScanNativeImage

                expectedImage = (None if arguments.expected_config_id is None else
                    ImageIdentity(arguments.expected_config_id))
                nativeRoot = LocalWorkspaceStore(arguments.path).root
                nativeSelection = NativeTrivySelection(nativeRoot, arguments.executable,
                    arguments.archive, arguments.cache_directory,
                    ArtifactReadConsent(arguments.owner, arguments.read_consent_reference))

                def NativeReadPolicy() -> ImpactPolicy:
                    """Reread the explicit native policy without deriving consent from approval."""

                    return ReadNucleiPolicy(arguments.policy)

                if arguments.plan:
                    try:
                        nativePlan = asyncio.run(PlanNativeImageScan(nativeRoot,
                            arguments.owner, nativeSelection, scope_id=arguments.scope,
                            policy_provider=NativeReadPolicy if arguments.policy else None,
                            timeout_seconds=arguments.timeout,
                            expected_image_identity=expectedImage))

                    except NativeImageObservationError:
                        WriteJson(output, {"schema_version": 1, "state": "failed",
                            "failure": {"code": "provider",
                                        "message": "Selected native material is unverified"}})

                        return 4

                    WriteJson(output, nativePlan.ToDict())

                    return 0

            if arguments.action in {"nuclei", "web", "ports"}:
                checkId = (
                    NATIVE_FILE_CANARY_CHECK_ID if arguments.action == "web"
                    and arguments.check == "file-canary-disclosure" else NATIVE_WEB_CHECK_ID
                )

                if arguments.action == "web" and arguments.check == "prometheus-exposition":
                    checkId = NATIVE_PROMETHEUS_CHECK_ID

                if arguments.action == "web" and arguments.check == "directory-index":
                    checkId = NATIVE_DIRECTORY_INDEX_CHECK_ID

                if arguments.action == "web" and arguments.check == "html-reflection":
                    checkId = NATIVE_HTML_REFLECTION_CHECK_ID

                if arguments.action == "web" and arguments.check == "sql-boolean-sample":
                    checkId = NATIVE_SQL_BOOLEAN_SAMPLE_CHECK_ID

                if arguments.action == "ports":
                    target = Target(TargetKind.IP, arguments.target)

                else:
                    target = (NativeWebEndpoint(arguments.target, check_id=checkId)[0]
                              if arguments.action == "web" else Endpoint(arguments.target))

                def ReadPolicy() -> ImpactPolicy:
                    """Reread the selected strict local policy at every authority boundary."""

                    return ReadNucleiPolicy(arguments.policy)

            if arguments.action == "ports":
                portLimits = PortScanLimits(arguments.timeout)

                if arguments.plan:
                    portPlan = PlanPortScan(arguments.path, arguments.scope, target,
                        arguments.owner, arguments.ports, arguments.executable, ReadPolicy,
                        limits=portLimits)
                    WriteJson(output, portPlan.ToDict())

                    return 0

            elif arguments.action == "web":
                webLimits = NativeWebScanLimits(arguments.request_timeout, arguments.timeout)

                if arguments.plan:
                    webPlan = PlanNativeWebScan(arguments.path, arguments.scope, target,
                        arguments.owner, ReadPolicy, check_id=checkId, limits=webLimits)
                    WriteJson(output, webPlan.ToDict())

                    return 0

            elif arguments.action == "nuclei":
                profile = ReadNucleiProfile(arguments.profile)
                nucleiLimits = NucleiScanLimits(arguments.timeout, arguments.rate_limit)

                if arguments.plan:
                    plan = PlanNucleiScan(arguments.path, arguments.scope, target, arguments.owner,
                                         profile, arguments.executable, ReadPolicy,
                                         limits=nucleiLimits)
                    WriteJson(output, plan.ToDict())

                    return 0

            def OnEvent(event: JobEvent) -> None:
                """Stream actual ordered status or structured events without raw process output."""

                if arguments.events_json:
                    WriteJson(output, {"schema_version": 1, "type": "event",
                                       "event": json.loads(SerializeContract(event))})

                elif not json_output and event.kind in (
                    JobEventKind.STATE, JobEventKind.MODEL_DELTA, JobEventKind.PROGRESS,
                ):
                    output.write(
                        f"{event.sequence} {event.kind.value}: {SerializeContract(event.data)}\n"
                    )

                    output.flush()

            if arguments.action == "ports":
                summary: (PortScanSummary | NativeWebScanSummary | NucleiScanSummary
                          | QuickScanSummary | ImageScanSummary | ConfigurationScanSummary
                          | NativeImageScanSummary | NativeConfigurationScanSummary) = (
                    asyncio.run(RunPortScan(arguments.path, arguments.scope, target,
                        arguments.owner, arguments.ports, arguments.executable, ReadPolicy,
                        confirmation=PolicyConfirmation(arguments.confirm_plan,
                            arguments.confirmation_reference) if arguments.confirm_plan else None,
                        limits=portLimits, on_event=OnEvent))
                )

            elif arguments.action == "web":
                summary = asyncio.run(
                    RunNativeWebScan(
                        arguments.path, arguments.scope, target, arguments.owner, ReadPolicy,
                        confirmation=PolicyConfirmation(arguments.confirm_plan,
                            arguments.confirmation_reference) if arguments.confirm_plan else None,
                        check_id=checkId, limits=webLimits, on_event=OnEvent,
                    )
                )

            elif arguments.action == "nuclei":
                summary = asyncio.run(
                    RunNucleiScan(
                        arguments.path, arguments.scope, target, arguments.owner, profile,
                        arguments.executable, ReadPolicy,
                        confirmation=PolicyConfirmation(arguments.confirm_plan,
                            arguments.confirmation_reference) if arguments.confirm_plan else None,
                        limits=nucleiLimits, on_event=OnEvent,
                    )
                )

            elif arguments.action == "image" and arguments.profile == "native":
                summary = asyncio.run(ScanNativeImage(nativeRoot, arguments.scope,
                    arguments.owner, nativeSelection, NativeReadPolicy,
                    approve_safe_image=arguments.approve_safe_image,
                    timeout_seconds=arguments.timeout, on_event=OnEvent,
                    report_format=arguments.report_format, report_output=arguments.report_output,
                    expected_image_identity=expectedImage))

            elif arguments.action == "image":
                selection = ImageScanSelection(Path(arguments.archive), arguments.executable,
                    arguments.producer, arguments.material,
                    ArtifactReadConsent(arguments.owner, arguments.read_consent_reference))
                summary = asyncio.run(RunSyntheticImageScan(
                    arguments.path, arguments.scope, arguments.owner, selection,
                    approve_safe_image=arguments.approve_safe_image,
                    timeout_seconds=arguments.timeout, on_event=OnEvent,
                    report_format=arguments.report_format, report_output=arguments.report_output,
                ))

            elif arguments.action == "config" and arguments.profile == "native":
                summary = asyncio.run(ScanNativeConfiguration(configurationRoot, arguments.scope,
                    arguments.owner, nativeConfigurationSelection, NativeConfigurationReadPolicy,
                    approve_safe_configuration=arguments.approve_safe_configuration,
                    timeout_seconds=arguments.timeout, on_event=OnEvent,
                    report_format=arguments.report_format, report_output=arguments.report_output))

            elif arguments.action == "config":
                configurationSelection = ConfigurationScanSelection(
                    ArtifactProfile.SYNTHETIC_DOCKERFILE if arguments.type == "dockerfile" else
                    ArtifactProfile.SYNTHETIC_KUBERNETES, arguments.logical_path,
                    arguments.source, arguments.executable, arguments.producer, arguments.material,
                    ArtifactReadConsent(arguments.owner, arguments.read_consent_reference))
                summary = asyncio.run(RunSyntheticConfigurationScan(
                    arguments.path, arguments.scope, arguments.owner, configurationSelection,
                    approve_safe_configuration=arguments.approve_safe_configuration,
                    timeout_seconds=arguments.timeout, on_event=OnEvent,
                    report_format=arguments.report_format, report_output=arguments.report_output,
                ))

            else:
                summary = asyncio.run(RunQuickScan(
                    arguments.path, arguments.scope,
                    tuple(Endpoint(value) for value in arguments.target), arguments.owner,
                    approve_safe_http=arguments.approve_safe_http, tlsCaDer=arguments.tls_ca_der,
                    limits=DiscoveryLimits(
                        max_endpoints=arguments.max_endpoints,
                        request_timeout_seconds=arguments.request_timeout,
                        interval_seconds=arguments.interval, timeout_seconds=arguments.timeout,
                    ),
                    on_event=OnEvent,
                ))

            document = summary.ToDict()

            if arguments.events_json:
                WriteJson(output, {"schema_version": 1, "type": "summary", "summary": document})

            elif json_output:
                WriteJson(output, document)

            else:
                label = {"ports": "TCP Port Scan", "web": "Native Web Scan",
                         "nuclei": "Nuclei Scan",
                         "image": ("Native Image Scan" if arguments.action == "image"
                                   and arguments.profile == "native" else
                                   "Synthetic Image Scan"),
                         "config": ("Native Configuration Scan" if arguments.action == "config"
                                    and arguments.profile == "native" else
                                    "Synthetic Configuration Scan"),
                         "quick": "Quick Scan"}[arguments.action]
                output.write(f"{label} {summary.snapshot.state.value}; "
                             f"model revision {summary.model_revision}; "
                             f"evidence records {len(summary.snapshot.artifacts)}\n")

                output.flush()

            return summary.ExitCode()

    except ArtifactDeniedError as error:
        storageFailure = error.reason is ArtifactDenialReason.STORAGE
        domain = "configuration" if arguments.action == "config" else "image"
        WriteJson(output, {"schema_version": 1, "state": "failed", "failure": {
            "code": "storage" if storageFailure else "authorization",
            "message": "Native " + domain + " storage is unverified" if storageFailure else
                       "Current native " + domain + " authority denied execution"}})

        return 4 if storageFailure else 3

    except (NativeWebAuthorityDeniedError, NucleiAuthorityDeniedError,
            PortScanAuthorityDeniedError, PolicyDeniedError):
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "authorization",
                                       "message": "Current scan authority denied execution"}})

        return 3

    except NucleiUnavailableError:
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "provider",
                                       "message": "Selected Nuclei provider is unavailable"}})

        return 4

    except PortScanUnavailableError:
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "provider",
                                       "message": "Selected optional Nmap is unavailable"}})

        return 4

    except ValueError:
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "invalid_configuration",
                                       "message": "Invalid local command inputs or state"}})

        return 2

    except (OSError, EvidenceError, WorkspaceBusyError, WorkspaceConflictError):
        WriteJson(output, {"schema_version": 1, "state": "failed",
                           "failure": {"code": "storage",
                                       "message": "Could not open, verify or save local state"}})

        return 4

    if json_output:
        WriteJson(output, document)

    else:
        output.write(f"{command} {arguments.action}: succeeded\n")
        output.flush()

    return 0
