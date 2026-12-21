# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed console renders the same verified selected graph without durable owner changes."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from fuzzy1337.path_rendering import Anchor
from tests.contract.reachability_fixture import Fixture
from tests.integration.test_path_command_workflow import Selected
from tests.path_command_helpers import Files


def Console(arguments):
    """Invoke the real installed entry point with caller-selected presentation arguments."""

    executable = Path(sys.executable).with_name("1337.exe" if os.name == "nt" else "1337")
    result = subprocess.run([str(executable), "paths", *arguments], capture_output=True,
                            text=True, check=False, timeout=15)
    assert not result.stderr, "Installed renderer exposed a traceback or source diagnostic"

    return result


def test_InstalledHtmlRetainsActualOriginalBarrierAndExactMachineOutput(tmp_path):
    """The installed command consumes original proof and preserves the independent JSON contract."""

    fixture = Fixture.Create(tmp_path / "workspace")
    records = fixture.Phase("remediation")
    arguments = Selected(fixture, records)
    before = Files(fixture.root)
    ordinary = Console([*arguments, "--json"])
    rendered = Console([*arguments, "--html"])
    selected = re.search(r'<script id="analysis-json" type="application/json">(.*?)</script>',
                         rendered.stdout, re.DOTALL)
    assert ordinary.returncode == rendered.returncode == 0 and selected is not None, (
        "Installed selected-graph renderer failed original source admission"
    )
    assert json.loads(selected.group(1)) == json.loads(ordinary.stdout), (
        "Installed HTML changed original machine-readable states/provenance/completeness"
    )
    assert "BLOCKED" in rendered.stdout and (
        "synthetic-private-source-value" not in rendered.stdout
    ), (
        "Installed rendered graph lost its original barrier or exposed raw witnesses"
    )
    relation = fixture.relations["portal-identity"]
    anchor = Anchor(relation.Reference())
    detail = re.search(f'<details open><summary id="{anchor}-label">(.*?)</details>',
                       rendered.stdout, re.DOTALL)
    assert detail is not None, "The exact selected barrier lacks an inspectable proof panel"
    panel = detail.group(1)
    assert panel.startswith("BLOCKED · related-to</summary>") and (
        f'href="#{Anchor(relation.source_reference)}"' in panel
        and f'href="#{Anchor(relation.target_reference)}"' in panel
    ), "The original relation type, state or endpoint links were lost"
    for label, identity in (
        ("Assessment manifest", records[0].evidence_id),
        ("Retained observation", fixture.observations["portal-identity"].Reference()),
        ("Support manifest", fixture.records["portal-identity"].evidence_id),
        ("Blocking control", fixture.objects["identity-control"].Reference()),
        ("Retained observation", fixture.observations["identity-control"].Reference()),
        ("Support manifest", fixture.records["identity-control"].evidence_id),
    ):
        assert f"{label} <code>{identity}</code>" in panel, (
            "The barrier panel detached an original claim or control proof reference"
        )

    assert fixture.records["key-control"].evidence_id not in panel, (
        "Proof from another selected barrier was incorrectly associated with this relation"
    )
    grouped = re.search(r'<nav id="selected-objects"[^>]*>(.*?)</nav>', rendered.stdout,
                        re.DOTALL)
    assert grouped is not None, "The installed artifact omitted native navigation by object kind"
    nodeReferences = {fixture.objects[name].Reference() for name in (
        "source", "portal", "identity", "billing", "event", "key", "detour",
    )}
    assert "<details><summary>asset (7)</summary>" in grouped.group(1) and set(re.findall(
        r'<a href="#(detail-[0-9a-f]{64})">', grouped.group(1)
    )) == {Anchor(reference) for reference in nodeReferences}, (
        "Collapsible navigation changed the exact selected node set"
    )
    analysis = json.loads(ordinary.stdout)["analysis"]
    search = analysis["search"]
    separate = {search["source_reference"], search["target_reference"]}
    separate.update(item["reference"] for item in analysis["cuts"]["verified"])
    groupedDetails = re.search(r'<details class="node-explanations" open>'
                              r'<summary>asset explanations \(\d+\)</summary>'
                              r'(.*?)</details></details>', rendered.stdout, re.DOTALL)
    assert groupedDetails is not None and set(re.findall(
        r'<div id="(detail-[0-9a-f]{64})"', groupedDetails.group(1)
    )) == {Anchor(reference) for reference in nodeReferences - separate}, (
        "The installed report did not group exactly the remaining asset explanations"
    )
    refused = Console([*arguments, "--html", "--json"])
    assert refused.returncode == 2 and "<!doctype" not in refused.stdout, (
        "Conflicting presentation modes produced partial successful HTML"
    )
    assert Files(fixture.root) == before, "Installed renderer mutated authoritative owner bytes"
