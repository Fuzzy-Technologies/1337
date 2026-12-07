# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise owned Docker inventory parser, source integrity and configured-condition boundaries."""

from __future__ import annotations

from dataclasses import replace
from traceback import format_exception

import pytest

from fuzzy1337.adapters import AdapterExecution, ExecutionState
from fuzzy1337.docker_inventory import ApplyVerifiedDockerInspect, DockerInventoryLimits
from fuzzy1337.evidence import EvidenceError, EvidenceRecord, LocalEvidenceStore
from fuzzy1337.findings import Findings
from fuzzy1337.images import ImageIdentity
from fuzzy1337.model import LocalModelStore, ModelProvenance, ObjectKind
from tests.docker_helpers import Acquire, OwnedContext, Payload


@pytest.fixture
def context(tmp_path):
    """Create only owned first-party evidence/model stores without Docker or network access."""

    return OwnedContext(tmp_path / "workspace")


def Apply(context, record=None, provenance=None, **kwargs):
    """Call the production importer with actual acquired bytes and explicit owning context.

    Args:
        context: Existing synthetic storage owners.
        record: Explicit acquired or hostile evidence record.
        provenance: Matching or hostile attribution.
        kwargs: Explicit public import options.

    Returns:
        Real in-memory model transition and delta.
    """

    root, state, host, _ = context

    if record is None:
        record, provenance = Acquire(context)

    return ApplyVerifiedDockerInspect(state, record, provenance,
        host_reference=host.Reference(), workspace_root=root, **kwargs)


def Change(payload, path, value):
    """Substitute an explicitly selected fixture field independently of production validation.

    Args:
        payload: Isolated handwritten mutable fixture document.
        path: Explicit nested dictionary/list path.
        value: Hostile or alternative synthetic input.
    """

    current = payload

    for component in path[:-1]:
        current = current[component]

    current[path[-1]] = value


@pytest.mark.parametrize(("path", "value"), [
    ((0, "Id"), "short"), ((0, "Image"), "owned:tag"), ((0, "Config"), []),
    ((0, "HostConfig"), []), ((0, "HostConfig", "Privileged"), 1),
    ((0, "HostConfig", "ReadonlyRootfs"), "false"),
    ((0, "HostConfig", "CapAdd"), "SYS_ADMIN"),
    ((0, "HostConfig", "CapAdd"), ["SYS_ADMIN", "CAP_SYS_ADMIN"]),
    ((0, "HostConfig", "CapDrop"), ["UNKNOWN_CAPABILITY"]),
    ((0, "HostConfig", "PidMode"), "container:short"),
    ((0, "HostConfig", "NetworkMode"), "invalid/mode"),
    ((0, "Config", "ExposedPorts"), []),
    ((0, "Config", "ExposedPorts"), {"1234/tcp": {"secret": "value"}}),
    ((0, "Config", "ExposedPorts"), {"1234/tcp": None}),
    ((0, "Config", "ExposedPorts"), {"65536/tcp": {}}),
    ((0, "Config", "User"), False), ((0, "Config", "User"), "invalid\nname"),
    ((0, "State"), []), ((0, "State", "Running"), 1),
    ((0, "State", "Status"), "invented"), ((0, "State", "Health"), []),
    ((0, "State", "Health", "Status"), "invented"),
    ((0, "NetworkSettings"), []), ((0, "NetworkSettings", "Networks"), []),
    ((0, "NetworkSettings", "Networks", "owned-network", "NetworkID"), "short"),
    ((0, "NetworkSettings", "Networks", "owned-network", "IPAddress"), "owned.invalid"),
    ((0, "NetworkSettings", "Networks", "owned-network", "IPAddress"), "::1"),
    ((0, "NetworkSettings", "Networks", "owned-network", "GlobalIPv6Address"), "192.0.2.2"),
    ((0, "NetworkSettings", "Networks", "owned-network", "GlobalIPv6Address"), "fe80::1%eth0"),
    ((0, "NetworkSettings", "Ports"), []),
    ((0, "NetworkSettings", "Ports"), {"0/tcp": []}),
    ((0, "NetworkSettings", "Ports"), {"65536/tcp": []}),
    ((0, "NetworkSettings", "Ports"), {"80/unknown": []}),
    ((0, "NetworkSettings", "Ports", "80/tcp"), {}),
    ((0, "NetworkSettings", "Ports", "80/tcp", 0, "HostPort"), "0"),
    ((0, "NetworkSettings", "Ports", "80/tcp", 0, "HostPort"), "65536"),
    ((0, "NetworkSettings", "Ports", "80/tcp", 0, "HostIp"), "owned.invalid"),
    ((0, "Mounts"), {}), ((0, "Mounts", 0, "Type"), "image"),
    ((0, "Mounts", 0, "Type"), None), ((0, "Mounts", 0, "Source"), "relative"),
    ((0, "Mounts", 0, "Source"), "/a/../b"),
    ((0, "Mounts", 0, "Source"), "/a//b"),
    ((0, "Mounts", 0, "Source"), "/a\\b"),
    ((0, "Mounts", 0, "RW"), 1), ((0, "Mounts", 2, "Name"), "bad/volume"),
])
def test_MalformedSelectedFactsFailWithoutModelMutation(context, path, value):
    """Every selected hostile fact is denied before any authoritative model write."""

    payload = Payload()
    Change(payload, path, value)
    record, provenance = Acquire(context, payload)

    with pytest.raises(ValueError):
        Apply(context, record, provenance)

    assert LocalModelStore(context[0]).Open() == context[1], "Rejected input mutated owner model"


@pytest.mark.parametrize("raw", [
    b"", b"[", b"[{}", b"\xff", b"{}", b"[]", b"[null]",
    b'[{"Id":"a","Id":"b"}]', b'[{"ignored":NaN}]', b'[{"ignored":1e999}]',
    b'[{"ignored":"\\ud800"}]', b"[" * 1001 + b"0" + b"]" * 1001,
])
def test_InvalidOriginalSourcesFailClosed(context, raw):
    """Truncated, malformed, duplicate, non-finite and invalid UTF-8 sources never import."""

    record, provenance = Acquire(context, raw)

    with pytest.raises(ValueError):
        Apply(context, record, provenance)


@pytest.mark.parametrize("field", ["max_bytes", "max_containers", "max_networks",
                                  "max_ports", "max_mounts"])
@pytest.mark.parametrize("value", [0, False, 1024 * 1024 + 1, 1.0])
def test_QuotaConstructorsRejectInvalidRuntimeTypesAndCeilings(field, value):
    """Public resource budgets reject booleans/coercion and values outside fixed ceilings."""

    with pytest.raises(ValueError):
        DockerInventoryLimits(**{field: value})


@pytest.mark.parametrize("limits", [DockerInventoryLimits(max_bytes=20),
    DockerInventoryLimits(max_containers=1), DockerInventoryLimits(max_ports=1),
    DockerInventoryLimits(max_mounts=1)])
def test_ExplicitBudgetsDoNotConvertExcessIntoPartialSuccess(context, limits):
    """Source and collection ceilings deny the whole input rather than truncating its inventory."""

    with pytest.raises(ValueError):
        Apply(context, limits=limits)


def test_NetworkNodeDepthAndStringBudgetsAreActuallyEnforced(context):
    """Selected networks and unselected parser material all remain bounded."""

    documents = []
    payload = Payload()
    payload[0]["NetworkSettings"]["Networks"]["second"] = {
        "NetworkID": "e" * 64, "IPAddress": "192.0.2.30"}
    documents.append((payload, DockerInventoryLimits(max_networks=1)))
    payload = Payload()
    payload[0]["ignored"] = [0] * 20000
    documents.append((payload, DockerInventoryLimits()))
    payload = Payload()
    nested = 0

    for _ in range(26):
        nested = [nested]

    payload[0]["ignored"] = nested
    documents.append((payload, DockerInventoryLimits()))
    payload = Payload()
    payload[0]["ignored"] = "x" * 4097
    documents.append((payload, DockerInventoryLimits()))
    payload = Payload()
    payload[0]["State"]["Health"]["Log"] = [{"Output": "line\n" + "x" * 4092}]
    documents.append((payload, DockerInventoryLimits()))

    for payload, limits in documents:
        record, provenance = Acquire(context, payload)

        with pytest.raises(ValueError):
            Apply(context, record, provenance, limits=limits)


@pytest.mark.parametrize("changes", [
    {"workspace_id": "foreign"}, {"source_id": "foreign.source"}, {"source_version": "2"},
    {"invocation_sha256": "a" * 64},
    {"execution": AdapterExecution(ExecutionState.SUCCEEDED, 0, 1)},
    {"execution": AdapterExecution(ExecutionState.TIMED_OUT, None, 1)},
    {"execution": AdapterExecution(ExecutionState.FAILED, 1, 1)},
])
def test_OfflineImportsRefuseForeignUnsupportedOrExecutedSourceClaims(context, changes):
    """Offline bytes cannot acquire execution or foreign-source authority."""

    record, provenance = Acquire(context, source_changes=changes)

    with pytest.raises(ValueError):
        Apply(context, record, provenance)


@pytest.mark.parametrize("changes", [
    {"source_id": "foreign.source"}, {"scope_reference": "scope:foreign"},
    {"provider_version": "foreign-version"}, {"target_reference": "target:foreign"},
    {"observed_at": "2026-10-14T09:00:01Z"}, {"evidence_references": ()},
    {"execution": AdapterExecution(ExecutionState.SUCCEEDED, 0, 1)},
])
def test_ModelAttributionMustMatchExactOriginalAcquisition(context, changes):
    """Matching bytes never allow a changed scope/source/time/version/host join."""

    record, provenance = Acquire(context)

    with pytest.raises(ValueError):
        Apply(context, record, replace(provenance, **changes))


@pytest.mark.parametrize(("role", "media_type"), [("stdout", "application/json"),
    ("docker-inspect", "text/plain")])
def test_RawRoleAndMediaTypeAreExact(context, role, media_type):
    """Alternate evidence roles/media cannot masquerade as the explicit inspect source profile."""

    record, provenance = Acquire(context, role=role, media_type=media_type)

    with pytest.raises(ValueError):
        Apply(context, record, provenance)


def test_OwningManifestCannotBeReplacedByMatchingBytesOrForgedProvenance(context):
    """Original blob presence alone never proves an invented evidence-manifest attribution."""

    record, provenance = Acquire(context)
    forged = EvidenceRecord(record.reference, replace(record.provenance,
        started_at="2026-10-14T08:59:59Z"))

    with pytest.raises(EvidenceError):
        Apply(context, forged, provenance)

    manifest = context[0] / "evidence" / "records" / (record.evidence_id[7:] + ".json")
    manifest.unlink()

    with pytest.raises(EvidenceError):
        Apply(context, record, provenance)


def test_CorruptOriginalBlobIsNotAcceptedAsCompleteRuntimeFacts(context):
    """Raw-byte digest mismatch fails through the actual unchanged evidence owner."""

    record, provenance = Acquire(context)
    path = context[0] / "evidence" / record.reference.locator
    path.write_bytes(path.read_bytes()[:-1])

    with pytest.raises(EvidenceError):
        Apply(context, record, provenance)


def test_DuplicateContainerMountAndBindingIdentitiesAreRefused(context):
    """Contradictory or duplicate producer identities cannot overwrite earlier batch entries."""

    payloads = []
    payload = Payload()
    payload[1]["Id"] = payload[0]["Id"]
    payloads.append(payload)
    payload = Payload()
    payload[0]["Mounts"][1]["Destination"] = payload[0]["Mounts"][0]["Destination"]
    payloads.append(payload)
    payload = Payload()
    payload[0]["NetworkSettings"]["Ports"]["80/tcp"] *= 2
    payloads.append(payload)

    for payload in payloads:
        record, provenance = Acquire(context, payload)

        with pytest.raises(ValueError):
            Apply(context, record, provenance)


def test_ForgedFrozenQuotaFieldsAndSubclassOverridesFailBeforeOwnerReads(context, monkeypatch):
    """Typed runtime inputs cannot bypass the fixed budgets through mutation or inherited guards."""

    class RelaxedLimits(DockerInventoryLimits):
        """Deliberately hostile typed subclass skipping the real quota constructor."""

        def __post_init__(self):
            """Skip the guarded base constructor for the negative boundary probe."""

            return None

    record, provenance = Acquire(context)
    forged = DockerInventoryLimits()
    object.__setattr__(forged, "max_bytes", 1024 * 1024 + 1)

    def RefuseRead(*args, **kwargs):
        """Fail if invalid quota validation reaches the actual storage owner.

        Args:
            args: Attempted owning read arguments.
            kwargs: Attempted owning read options.
        """

        raise AssertionError("Invalid quota reached owning reads")

    monkeypatch.setattr("fuzzy1337.docker_inventory.LocalWorkspaceStore.Open", RefuseRead)

    for limits in (forged, RelaxedLimits(max_bytes=1024 * 1024 + 1)):
        with pytest.raises(ValueError):
            Apply(context, record, provenance, limits=limits)


def test_ErrorRenderingNeverCopiesAnUnselectedOwnedPrivateMarker(context):
    """Ignored provider fields and malformed-address errors do not leak original source values."""

    marker = "OWNED_PRIVATE_SOURCE_MARKER"
    payload = Payload()
    payload[0]["Config"]["Labels"] = {"unselected": marker}
    payload[0]["Config"]["Cmd"] = [marker]
    record, provenance = Acquire(context, payload)
    state, _ = Apply(context, record, provenance)
    assert marker not in repr(state), "Unselected provider values leaked into normalized metadata"
    payload[0]["NetworkSettings"]["Networks"]["owned-network"]["IPAddress"] = marker
    record, provenance = Acquire(context, payload)

    with pytest.raises(ValueError) as failure:
        Apply(context, record, provenance)

    assert str(failure.value) == "Docker inventory address must be a literal IP", (
        "Docker selected-address refusal changed"
    )
    assert failure.value.__context__ is failure.value.__cause__ is None, (
        "Docker selected-address exception chain retains the rejected address"
    )
    rendered = "".join(format_exception(failure.value))
    assert marker not in rendered, "Rejected source value leaked through exception rendering"


@pytest.mark.parametrize(("raw", "message"), [
    (b'{"field":"inventory-example",', "Docker inspect source must be complete bounded UTF-8 JSON"),
    (b'{"field":"inventory-example\xff"}', "Docker inspect source must be complete bounded UTF-8 JSON"),
    (b'{"field":"inventory-example\\udfff"}', "Docker inventory selected text must be valid UTF-8"),
], ids=["truncated", "invalid-utf8", "escaped-surrogate"])
def test_PublicOriginalRefusalDetachesDecoderInput(context, raw, message):
    """Explicit source custody survives a decoder refusal without leaking input in its exceptions."""

    root, basis, _, evidence = context
    record, provenance = Acquire(context, raw)

    with pytest.raises(ValueError) as failure:
        Apply(context, record, provenance)

    assert str(failure.value) == message, "Docker decoder refusal changed"
    assert failure.value.__context__ is failure.value.__cause__ is None, (
        "Docker decoder exception chain retains original input"
    )
    assert evidence.Read(record.reference) == raw, "The original Docker evidence changed"
    assert LocalModelStore(root).Open() == basis, "A rejected Docker import changed the model"


def test_MalformedTypedAttributionIsRejectedBeforeOwningReadsOrPersistedState(context, monkeypatch):
    """Subclass-skipped and forged frozen provenance cannot produce an unreadable saved model."""

    class RelaxedProvenance(ModelProvenance):
        """Deliberately hostile subclass that bypasses canonical provenance invariants."""

        def __post_init__(self):
            """Skip the guarded provenance constructor only for the negative probe."""

            return None

    record, provenance = Acquire(context)
    fields = {name: getattr(provenance, name) for name in (
        "source_id", "run_reference", "observed_at", "scope_reference", "target_reference",
        "provider_version", "evidence_references", "execution")}
    fields["run_reference"] = ""
    malformed = RelaxedProvenance(**fields)
    forged = replace(provenance)
    object.__setattr__(forged, "run_reference", "")
    original = context[1]

    def RefuseRead(*args, **kwargs):
        """Trip if malformed typed attribution reaches the explicit storage owner.

        Args:
            args: Attempted owning read arguments.
            kwargs: Attempted owning read options.
        """

        raise AssertionError("Malformed attribution reached owning reads")

    with monkeypatch.context() as guard:
        guard.setattr("fuzzy1337.docker_inventory.LocalWorkspaceStore.Open", RefuseRead)

        for candidate in (malformed, forged):
            with pytest.raises(ValueError):
                Apply(context, record, candidate)

    assert LocalModelStore(context[0]).Open() == original, "Malformed attribution changed state"


@pytest.mark.parametrize(("user", "category", "root"), [
    ("", "root", True), ("root", "root", True), ("000:1000", "root", True),
    ("1000:1000", "numeric-nonroot", False), ("owned-user", "named", False),
    (None, None, False),
])
def test_UserCategoriesPreserveConfiguredIntentWithoutEffectiveUidClaims(context, user,
                                                                        category, root):
    """Named users stay unresolved; root detection never asserts actual namespace/effective UID."""

    payload = Payload()
    payload[0]["Config"]["User"] = user
    record, provenance = Acquire(context, payload)
    state, _ = Apply(context, record, provenance)
    container = next(item for item in state.objects
        if item.attributes.get("container_id") == "a" * 64)
    assert container.attributes["user_category"] == category, "User intent was misclassified"
    detected = any(item.check_id == "docker.configured.root-user" for item in Findings(state))
    assert detected is root, "Configured root check differs from the independent user oracle"


def test_ConfigAndManifestDigestsKeepTheirExistingSeparateIdentityDomains(context):
    """Config digest must equal existing ImageIdentity with a separate manifest identity."""

    state, _ = Apply(context)
    digest = "sha256:" + "d" * 64
    expected = ImageIdentity(digest, "config").Object(state.workspace_id)
    manifest = ImageIdentity(digest, "manifest").Object(state.workspace_id)
    images = [item for item in state.Objects(ObjectKind.ASSET)
              if item.attributes.get("asset_type") == "image"]
    assert [item.identity for item in images] == [expected], "Config image correlation broke"
    assert images[0].Reference() != manifest.Reference(), "Config and manifest domains conflated"


@pytest.mark.parametrize("name", ["state", "record", "provenance", "limits"])
def test_PublicBoundaryRefusesUntypedOwnerInputs(context, name):
    """Untyped contracts fail before any storage ownership or model update is attempted."""

    record, provenance = Acquire(context)
    fields = {"state": context[1], "record": record, "provenance": provenance,
              "limits": DockerInventoryLimits(), "host_reference": context[2].Reference(),
              "workspace_root": context[0]}
    fields[name] = None

    with pytest.raises(ValueError):
        ApplyVerifiedDockerInspect(**fields)


def test_ActualParsedOwnerReferenceIsBoundedBeforeEagerBlobRead(context, monkeypatch):
    """A small substituted caller reference cannot hide a larger actual owning manifest."""

    record, provenance = Acquire(context)
    large = context[3].Put(b"x" * 33, record.reference.role, record.reference.media_type,
                            record.provenance)
    small = replace(large, reference=replace(large.reference, size_bytes=5))
    object.__setattr__(small, "evidence_id", large.evidence_id)
    attribution = replace(provenance, evidence_references=(small.reference,))
    reads = []
    ownerRead = LocalEvidenceStore.Read

    def Read(self, reference):
        """Record actual raw owner reads after the importer quota interception.

        Args:
            self: Actual owning evidence store.
            reference: Actual parsed source reference.

        Returns:
            Original verified owner bytes if admission permits the read.
        """

        reads.append(reference)

        return ownerRead(self, reference)

    monkeypatch.setattr("fuzzy1337.evidence.LocalEvidenceStore.Read", Read)

    with pytest.raises(ValueError):
        Apply(context, small, attribution, limits=DockerInventoryLimits(max_bytes=32))

    assert not reads, "Oversized actual parsed manifest reached its eager raw owner read"


def test_AdditionalSupportedConfiguredValuesPreserveUnknownAndEmptyFacts(context):
    """Known namespace categories, finite numbers and explicit empty bindings are retained."""

    payload = Payload()
    payload[0]["HostConfig"].update({"Privileged": False, "PidMode": "container:" + "e" * 64,
        "IpcMode": "host", "UsernsMode": "host", "NetworkMode": "owned-network", "CapAdd": ["ALL"]})
    payload[0]["Mounts"][0]["Source"] = "/run/docker.sock/"
    payload[0]["NetworkSettings"]["Networks"]["owned-network"]["IPAddress"] = ""
    payload[0]["NetworkSettings"]["Networks"]["owned-network"]["GlobalIPv6Address"] = None
    payload[0]["NetworkSettings"]["Ports"]["443/tcp"] = []
    payload[0]["ignored"] = 0.5
    record, provenance = Acquire(context, payload)
    model, _ = Apply(context, record, provenance)
    container = next(item for item in model.objects
                     if item.attributes.get("container_id") == "a" * 64)
    assert container.attributes["pid_mode"] == "container", "Cross-container mode lost its category"
    assert container.attributes["network_mode"] == "named", "Named mode gained opaque selector"
    checks = {item.check_id for item in Findings(model)}
    assert {"docker.configured.host-ipc", "docker.configured.host-userns"} <= checks, (
        "Explicit host namespace configuration lost its direct checks"
    )
    assert "docker.configured.privileged" not in checks, "False privileged flag created a positive"
    service = next(item for item in model.objects if item.attributes.get("container_port") == 443)
    assert service.attributes["host_bindings"] == (), "Explicit empty bindings became unknown"


def test_ExposedPortsRetainOnlySuppliedBindings(context):
    """Docker reports exposed ports separately from host mappings on an internal network."""

    payload = Payload()
    row = payload[0]
    row["Config"]["ExposedPorts"] = {"1234/tcp": {}, "80/tcp": {}, "443/tcp": {}}
    row["NetworkSettings"]["Ports"]["443/tcp"] = []
    record, provenance = Acquire(context, payload)
    with pytest.raises(ValueError):
        Apply(context, record, provenance, limits=DockerInventoryLimits(max_ports=2))

    model, _ = Apply(context, record, provenance, limits=DockerInventoryLimits(max_ports=3))
    selected = {item.attributes["container_port"]: item for item in model.objects
                if "container_port" in item.attributes}
    container = next(item for item in model.objects if item.attributes.get("container_id")
                     == row["Id"])
    assert container.attributes["port_count"] == len(selected) == 3, (
        "The union of declared and reported ports must contain three distinct services"
    )
    assert selected[1234].attributes["host_bindings"] is None, (
        "Docker supplied no host binding for the exposed-only port"
    )
    assert selected[443].attributes["host_bindings"] == (), (
        "An explicitly empty host binding list must remain distinct from unknown"
    )
    assert selected[80].attributes["host_bindings"][0]["host_port"] == 8080, (
        "The original host binding for the published port must survive normalization"
    )
    assert any(edge.source_reference == container.Reference()
               and edge.target_reference == selected[1234].Reference()
               for edge in model.relations), (
        "An exposed-only service must remain associated with its container"
    )
