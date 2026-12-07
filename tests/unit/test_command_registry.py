# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Tests for command registry behavior."""

import pytest

from fuzzy1337.command_registry import COMMAND_REGISTRY, CommandDescriptor, CommandRegistry


def test_RegistryResolvesCanonicalNamesAndAliases():
    """Verify registry resolves canonical names and aliases."""

    scan = CommandDescriptor(
        identifier="scan",
        summary="Assess an authorized target.",
        usage="1337 scan <target>",
        aliases=("s",),
        capabilities=("scanner.authorized",),
    )
    registry = CommandRegistry((scan,))

    assert scan.Names == ("scan", "s"), (
        "registry resolves canonical names and aliases invariant failed."
    )
    assert registry.Resolve("SCAN") is scan, (
        "registry resolves canonical names and aliases invariant failed."
    )
    assert registry.Resolve(" s ") is scan, (
        "registry resolves canonical names and aliases invariant failed."
    )
    assert registry.Resolve("unknown") is None, (
        "registry resolves canonical names and aliases invariant failed."
    )
    assert registry.Resolve("two words") is None, (
        "registry resolves canonical names and aliases invariant failed."
    )


def test_RegistryRejectsAmbiguousOrInvalidNames():
    """Verify registry rejects ambiguous or invalid names."""

    command = CommandDescriptor("scan", "Assess a target.", "1337 scan <target>")

    with pytest.raises(ValueError, match="Duplicate"):
        CommandRegistry((command, CommandDescriptor("scan", "Again.", "1337 scan")))

    with pytest.raises(ValueError, match="Duplicate"):
        CommandRegistry((command, CommandDescriptor("report", "Report.", "1337 report", ("scan",))))

    with pytest.raises(ValueError, match="single tokens"):
        CommandRegistry((CommandDescriptor(" ", "Invalid.", "1337 invalid"),))


def test_RegistryCompletesAndSearchesDescriptors():
    """Verify registry completes and searches descriptors."""

    scan = CommandDescriptor(
        identifier="scan",
        summary="Assess an authorized target.",
        usage="1337 scan <target>",
        aliases=("s",),
        capabilities=("scanner.authorized",),
    )
    report = CommandDescriptor(
        identifier="report",
        summary="Render a security report.",
        usage="1337 report",
        capabilities=("report.html",),
    )
    registry = CommandRegistry((scan, report))

    assert registry.Complete("sc") == (scan,), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Complete("s") == (scan,), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Complete(" ") == (scan, report), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Complete("missing") == (), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Search("scan") == (scan,), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Search("html") == (report,), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Search("") == (scan, report), (
        "registry completes and searches descriptors invariant failed."
    )
    assert registry.Search("missing") == (), (
        "registry completes and searches descriptors invariant failed."
    )


def test_CoreRegistryDescribesOnlyCurrentlyAvailableCommands():
    """Verify core registry describes only currently available commands."""

    identifiers = [descriptor.identifier for descriptor in COMMAND_REGISTRY.Commands]
    assert identifiers == [
        "doctor", "help", "version", "shell", "update", "workspace", "scope", "image",
        "scan", "raw", "report",
        "business", "extension", "intel", "demo", "ci", "paths", "sbom", "api", "response",
        "runtime", "bridge", "trace",
    ], (
        "core registry describes only currently available commands invariant failed."
    )
    assert COMMAND_REGISTRY.Resolve("--version") is COMMAND_REGISTRY.Commands[2], (
        "core registry describes only currently available commands invariant failed."
    )
    assert COMMAND_REGISTRY.Resolve("shell") is COMMAND_REGISTRY.Commands[3], (
        "core registry describes only currently available commands invariant failed."
    )
    sbom = COMMAND_REGISTRY.Resolve("sbom")
    assert sbom is not None and sbom.usage == (
        "1337 sbom <image|import spdx-graph|import cyclonedx> <workspace>"
    ), "SBOM discovery must preserve the established usage synopsis"
    assert "CycloneDX inventory" in sbom.summary and COMMAND_REGISTRY.Search("cyclonedx") == (
        sbom,
    ), "The existing command palette must discover the implemented CycloneDX operator profile"
    assert all(COMMAND_REGISTRY.Search(profile) == (sbom,)
               for profile in ("cyclonedx-1.5", "cyclonedx-1.7")), (
        "The command palette must surface the additional explicit profiles"
    )
    assert sbom.capabilities == ("image.owned-spdx-graph-import",), (
        "Discovery must not manufacture a new capability or execution registration"
    )
    api = COMMAND_REGISTRY.Resolve("api")
    assert api is not None and "review-openapi" in api.usage and (
        COMMAND_REGISTRY.Search("review-openapi") == (api,)
    ), "The command registry must expose offline OpenAPI structure review"


def test_BridgeDiscoveryDescribesSavedSarifAndOfflineMcpReview():
    """Discover both owned bridge profiles without adding an execution capability."""

    bridge = COMMAND_REGISTRY.Resolve("bridge")
    assert bridge is not None and bridge.usage == (
        "1337 bridge sarif <import|inspect> <workspace>"
    ), "Discovery must preserve the saved SARIF command"
    assert all(bridge in COMMAND_REGISTRY.Search(name) for name in ("sarif", "mcp")), (
        "The operator can discover saved report intake and offline MCP review"
    )
    assert bridge.capabilities == (), "Bridge discovery must not grant an execution capability"
