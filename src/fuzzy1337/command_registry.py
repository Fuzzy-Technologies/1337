# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Central command metadata for the 1337 command-line experience."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

AVAILABILITY_NOTICE = (
    "Unavailable in this release\n"
    "  Extended web assessments            Not implemented\n"
    "  Automated authenticated API checks  Not implemented\n"
    "  Interactive attack-path showcase    Not implemented\n"
    "No check runs for these features. No result is produced.\n"
    "Do not count unavailable checks as passed.\n"
    "Saved report graphs remain available for offline review."
)


@dataclass(frozen=True, slots=True)
class CommandDescriptor:
    """Describe one user-facing command without coupling it to an implementation."""

    identifier: str
    summary: str
    usage: str
    aliases: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()

    @property
    def Names(self) -> tuple[str, ...]:
        """Return the canonical identifier followed by its accepted aliases.

        Returns:
            Canonical identifier followed by aliases in declaration order.
        """

        return (self.identifier, *self.aliases)


class CommandRegistry:
    """Resolve and discover command descriptors through one immutable registry."""

    def __init__(self, commands: Iterable[CommandDescriptor]) -> None:
        """Index command descriptors and reject ambiguous names.

        Args:
            commands: Descriptors to index in presentation order.

        Raises:
            ValueError: A normalized name is empty, contains whitespace or is duplicated.
        """

        self._commands = tuple(commands)
        self._by_name: dict[str, CommandDescriptor] = {}

        for descriptor in self._commands:
            for name in descriptor.Names:
                normalized = NormalizeName(name)
                if normalized in self._by_name:
                    raise ValueError(f"Duplicate command name: {name}")

                self._by_name[normalized] = descriptor

    @property
    def Commands(self) -> tuple[CommandDescriptor, ...]:
        """Return descriptors in their declared presentation order.

        Returns:
            Immutable descriptors in presentation order.
        """

        return self._commands

    def Resolve(self, name: str) -> CommandDescriptor | None:
        """Return a command by canonical name or alias without guessing invalid input.

        Args:
            name: Canonical command or alias normalized by trimming and lowercasing.

        Returns:
            Matching descriptor, or None for unknown or invalid input.
        """

        try:
            return self._by_name[NormalizeName(name)]

        except (KeyError, ValueError):
            return None

    def Complete(self, prefix: str) -> tuple[CommandDescriptor, ...]:
        """Return commands whose canonical name or alias starts with ``prefix``.

        Args:
            prefix: Case-insensitive prefix, with empty text selecting all commands.

        Returns:
            Matching descriptors in presentation order, each returned at most once.
        """

        normalized = prefix.strip().lower()
        return tuple(
            descriptor
            for descriptor in self._commands
            if not normalized
            or any(name.lower().startswith(normalized) for name in descriptor.Names)
        )

    def Search(self, query: str) -> tuple[CommandDescriptor, ...]:
        """Return a deterministic text search for future palettes and documentation.

        Args:
            query: Case-insensitive substring of names, summaries or capabilities.

        Returns:
            Name-prefix matches first, then other matches, preserving order within each group.
        """

        normalized = query.strip().lower()
        if not normalized:
            return self._commands

        matches: list[tuple[int, CommandDescriptor]] = []
        for descriptor in self._commands:
            fields = (*descriptor.Names, descriptor.summary, *descriptor.capabilities)
            haystack = " ".join(fields).lower()
            if normalized in haystack:
                rank = (
                    0
                    if any(name.lower().startswith(normalized) for name in descriptor.Names)
                    else 1
                )
                matches.append((rank, descriptor))

        return tuple(descriptor for _, descriptor in sorted(matches, key=lambda match: match[0]))


def NormalizeName(name: str) -> str:
    """Normalize an index key while rejecting empty or multi-token names.

    Args:
        name: Index key to strip and lowercase.

    Returns:
        Normalized single-token name.

    Raises:
        ValueError: The normalized name is empty or contains whitespace.
    """

    normalized = name.strip().lower()
    if not normalized or any(character.isspace() for character in normalized):
        raise ValueError("Command names must be non-empty single tokens")

    return normalized


COMMAND_REGISTRY = CommandRegistry(
    (
        CommandDescriptor(
            identifier="doctor",
            summary="Diagnose the local 1337 runtime and optional lab prerequisites.",
            usage="1337 doctor",
            capabilities=("core.diagnostics",),
        ),
        CommandDescriptor(
            identifier="help",
            summary="Show the currently available 1337 commands.",
            usage="1337 help",
            capabilities=("core.help",),
        ),
        CommandDescriptor(
            identifier="version",
            summary="Show the installed 1337 distribution version.",
            usage="1337 --version",
            aliases=("--version",),
            capabilities=("core.version",),
        ),
        CommandDescriptor(
            identifier="shell",
            summary="Start the interactive 1337 workbench shell.",
            usage="1337 shell",
            capabilities=("workbench.interactive",),
        ),
        CommandDescriptor(
            identifier="update",
            summary="Inspect local component health and manual update boundaries.",
            usage="1337 update [--json]",
            capabilities=("core.component-health", "core.update-inspection"),
        ),
        CommandDescriptor(
            identifier="workspace",
            summary="Create or reopen a durable workspace and verify retained evidence.",
            usage="1337 workspace <create|open>",
            capabilities=("workbench.workspace",),
        ),
        CommandDescriptor(
            identifier="scope",
            summary="Record explicit target rules and operator consent.",
            usage="1337 scope create <workspace>",
            capabilities=("workbench.scope",),
        ),
        CommandDescriptor(
            identifier="image",
            summary="Plan or export an explicitly governed local Docker image reference.",
            usage="1337 image export-local <workspace>",
            capabilities=("image.local-reference-export",),
        ),
        CommandDescriptor(
            identifier="scan",
            summary=("Run governed discovery, owned content crawl, 1337Scope web checks, "
                     "synthetic/native images or configurations."),
            usage="1337 scan <quick|crawl|ports|web|nuclei|image|config> <workspace>",
            capabilities=("http.endpoint-discovery", "web.git-head-check",
                          "web.directory-index-check", "web.html-reflection-check",
                          "web.sql-boolean-sample",
                          "http.owned-loopback-crawl",
                          "network.tcp-connect",
                          "image.archive-vulnerabilities",
                          "config.dockerfile-misconfigurations",
                          "config.kubernetes-misconfigurations"),
        ),
        CommandDescriptor(
            identifier="raw",
            summary="Plan, confirm or replay exact governed native Nmap profiles.",
            usage="1337 raw <plan|run|replay> <workspace>",
            capabilities=("network.tcp-connect", "network.service-discovery"),
        ),
        CommandDescriptor(
            identifier="report",
            summary=("Export a verified saved model or summarize pinned saved JMeter samples. "
                     "Review a saved JMeter plan or run it against the owned QA fixture."),
            usage=(
                "1337 report export <workspace> --format <json|sarif|html|junit> "
                "--output <new-file>"
            ),
            capabilities=("workbench.report-export",),
        ),
        CommandDescriptor(
            identifier="business",
            summary="Inspect a retained owner-declared outcome and its critical Assets offline.",
            usage="1337 business inspect <workspace> --definition <original-manifest>",
        ),
        CommandDescriptor(
            identifier="extension",
            summary="Validate local extension metadata offline without activating it.",
            usage="1337 extension validate <manifest>",
        ),
        CommandDescriptor(
            identifier="intel",
            summary="Import local intelligence and inspect, preview or apply selected snapshots.",
            usage="1337 intel <import|inspect|preview|apply> <workspace>",
            capabilities=("intelligence.local-snapshot", "intelligence.finding-enrichment"),
        ),
        CommandDescriptor(
            identifier="demo",
            summary=("Run owned SAFE discovery or STANDARD 1337Scope assessment "
                     "with separate approval."),
            usage=("1337 demo local <new-output-root> [--approve-safe-http] | "
                   "1337 demo assessment <new-output-root> [--approve-standard-http] | "
                   "1337 demo saved-web <new-output-root>"),
            capabilities=("workbench.local-demo",),
        ),
        CommandDescriptor(
            identifier="ci",
            summary="Gate current-run findings, including explicit 1337Scope web checks.",
            usage=(
                "1337 ci scan <workspace> --profile "
                "<synthetic-dockerfile|synthetic-kubernetes|synthetic-image|native-trivy|native-web>"
            ),
            capabilities=("workbench.selected-finding-gate",),
        ),
        CommandDescriptor(
            identifier="paths",
            summary="Analyze selected saved-model paths and original reachability proof.",
            usage="1337 paths analyze <workspace>",
            capabilities=("model.reachability-path-analysis",),
        ),
        CommandDescriptor(
            identifier="sbom",
            summary=("Inspect verified saved image inventory or import an owned SPDX graph "
                     "or CycloneDX inventory. Exact version profiles include cyclonedx-1.5 "
                     "and cyclonedx-1.7."),
            usage="1337 sbom <image|import spdx-graph|import cyclonedx> <workspace>",
            capabilities=("image.owned-spdx-graph-import",),
        ),
        CommandDescriptor(
            identifier="api",
            summary=("Import an owned offline GraphQL introspection or OpenAPI JSON source. "
                     "Review retained gRPC, WebSocket or GraphQL SDL declarations. "
                     "Use review-openapi or review-graphql-sdl to compare saved declarations."),
            usage=("1337 api <import graphql-introspection|import openapi-json|review-grpc|"
                   "review-websocket|review-graphql-sdl|review-openapi> <workspace>"),
            capabilities=("api.owned-offline-import",),
        ),
        CommandDescriptor(
            identifier="response",
            summary="Capture and replay original responses, or review saved responses.",
            usage=("1337 response "
                   "<capture|replay|check-headers|replay-headers|"
                   "review-fallback|review-posture|compare-posture|scan-saved>"),
            capabilities=("http.synthetic-response-capture", "http.owned-response-header-check"),
        ),
        CommandDescriptor(
            identifier="runtime",
            summary=("Import explicit owned offline Docker inspect or Kubernetes List evidence. "
                     "Review retained Docker lifecycle, isolation, and Kubernetes rollout data. "
                     "Collect one registered local Docker container with collect-docker."),
            usage="1337 runtime import <docker-inspect|kubernetes-list> <workspace>",
            capabilities=("runtime.owned-offline-import", "runtime.docker-inspect"),
        ),
        CommandDescriptor(
            identifier="bridge",
            summary="Import or inspect SARIF. Review offline declarations with 1337 bridge mcp.",
            usage="1337 bridge sarif <import|inspect> <workspace>",
        ),
        CommandDescriptor(
            identifier="trace",
            summary=(
                "Import local IOC candidates or saved syslog and inspect pinned originals."
            ),
            usage="1337 trace <ioc|syslog> ...",
            capabilities=("trace.local-ioc-candidates",),
        ),
    )
)
