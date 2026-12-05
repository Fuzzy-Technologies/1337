# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Actual installed SBOM console acquisition, preserved custody, relocation and safe refusal."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess

import pytest

from fuzzy1337.cyclonedx_license_policy import (
    OWNED_CYCLONEDX_17_LICENSE_POLICY_PROFILE,
    OWNED_CYCLONEDX_LICENSE_POLICY_PROFILE,
    EvaluateVerifiedCycloneDxLicenses,
)
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.findings import Findings
from fuzzy1337.images import ImageIdentity
from fuzzy1337.license_policy import LicensePolicy
from fuzzy1337.model import LocalModelStore, RelationKind
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.e2e.test_intelligence_cli import Files
from tests.sbom_helpers import (
    FIXTURES,
    IMAGE_DIGEST,
    Arguments,
    Context,
    CycloneDxArguments,
    CycloneDxContext,
    OwnedSbom,
    Value,
    ViewArguments,
)


@pytest.mark.parametrize("kind", ["config", "manifest"])
def test_InstalledCycloneDxAcquiresOwnedFileAndReplaysOriginalAfterRelocation(tmp_path, kind):
    """The actual console creates profile custody and later consumes only that retained original."""

    owned = CycloneDxContext(tmp_path)
    raw = owned.source.read_bytes()
    status, acquired = Console(CycloneDxArguments(owned, kind=kind), tmp_path)
    assert status == 0 and acquired["command"] == "sbom.import.cyclonedx", (
        "Installed original file import must enter the existing CycloneDX inventory profile"
    )
    assert acquired["model_revision"] == acquired["workspace_revision"] == 1 and acquired[
        "source_selection"
    ] == "file", "Actual original operation must acknowledge its file read and one saved transition"
    evidence = LocalEvidenceStore(owned.root / "evidence")
    record = evidence.Get(acquired["evidence_id"])
    assert evidence.Read(record.reference) == raw, "The console must retain complete original bytes"
    moved = tmp_path / "relocated"
    owned.root.rename(moved)
    owned.source.unlink()
    relocated = OwnedSbom(moved, owned.source)
    before = Files(moved)
    status, replay = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
                                               kind=kind), tmp_path)
    assert status == 0 and replay["created"] == replay["updated"] == 0, (
        "Installed original replay after relocation must not create duplicate inventory or custody"
    )
    status, view = Console(ViewArguments(relocated, kind=kind), tmp_path)
    assert status == 0 and view["inventory_status"] == "observed" and len(
        view["package_references"],
    ) == 2, "Existing verified image view must consume the imported two-package inventory"
    assert Files(moved) == before, "Installed replay and view must preserve every saved owner byte"
    (moved / "evidence" / record.reference.locator).write_bytes(b"x" * record.reference.size_bytes)
    corrupted = Files(moved)
    status, refused = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
                                                kind=kind), tmp_path)
    assert status == 4 and refused["model_commit"] == "not-attempted", (
        "Installed replay must refuse corrupt originals before model persistence"
    )
    assert Files(moved) == corrupted, "Integrity refusal must preserve all actual saved state"


@pytest.mark.parametrize("kind", ["config", "manifest"])
def test_InstalledCycloneDx17RetainsExactOriginalAndProjectsSeparateLicenseRoles(tmp_path, kind):
    """Use the selected installed profile, a handwritten oracle and actual saved owner replay."""

    owned = CycloneDxContext(tmp_path, version="1.7")
    raw = owned.source.read_bytes()
    profile = "cyclonedx-1.7"
    status, acquired = Console(CycloneDxArguments(owned, kind=kind, profile=profile), tmp_path)
    assert status == 0 and acquired["command"] == "sbom.import.cyclonedx-1.7", (
        "The installed command must use the exact new version selection"
    )
    evidence = LocalEvidenceStore(owned.root / "evidence")
    record = evidence.Get(acquired["evidence_id"])
    assert evidence.Read(record.reference) == raw, "Import must retain the exact original bytes"
    assert acquired["source_sha256"] == record.reference.sha256, (
        "The byte receipt must identify the original independently of the manifest"
    )
    saved = LocalModelStore(owned.root).Open()
    inventory = next(item for item in saved.observations if item.kind == "image-sbom-inventory")
    custody = next(item for item in saved.observations if item.kind == "sbom-import-source")
    assert inventory.attributes["spec_version"] == "1.7" and custody.attributes["profile"] == (
        profile
    ), "The normalized inventory and original custody must identify the selected source profile"
    assert custody.attributes["image_digest_kind"] == kind and (
        custody.attributes["evidence_id"] == record.evidence_id
    ), "A source acquisition must pin the selected image digest domain"
    assert sorted(item.attributes["expression"] for item in saved.objects
                  if item.attributes.get("asset_type") == "license") == ["MIT"] and not Findings(
        saved
    ), "Only explicitly declared 1.7 licenses enter the declaration graph"
    moved = tmp_path / "moved-1.7"
    owned.root.rename(moved)
    owned.source.unlink()
    relocated = OwnedSbom(moved, owned.source)
    before = Files(moved)
    status, replay = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
                                               kind=kind, profile=profile), tmp_path)
    assert status == 0 and replay["created"] == replay["updated"] == 0, (
        "Original replay must succeed without collecting or duplicating facts"
    )
    status, view = Console(ViewArguments(relocated, kind=kind), tmp_path)
    assert status == 0 and len(view["package_references"]) == 3, (
        "The installed image view must consume the supported 1.7 package inventory"
    )
    image = ImageIdentity(IMAGE_DIGEST, kind)
    policy = LicensePolicy("owned-review", ("MIT",), ("Apache-2.0", "MPL-2.0"))
    result = EvaluateVerifiedCycloneDxLicenses(saved, record, custody.provenance, image, moved,
        policy, profile=OWNED_CYCLONEDX_17_LICENSE_POLICY_PROFILE)
    assert result["policy"] == policy.Description() and result["evidence_id"] == (
        record.evidence_id
    ), "Projection must disclose the exact caller policy and original evidence identity"
    assert [(item["component_index"], item["source_bom_ref"])
            for item in result["components"]] == [
        (0, "utility-source-a"), (1, "framework-source-empty"), (2, "application-source-omitted"),
    ], "Source coordinates must match the independent handwritten order"
    assert [(item["license_index"], item["source_field"], item["source_text"], item["source_role"],
             item["evaluation"]["status"]) for item in result["components"][0]["assertions"]] == [
        (0, "license.id", "MIT", "declared", "allow"),
        (1, "expression", "Apache-2.0 OR MPL-2.0", "concluded", "deny"),
        (2, "license.id", "Zlib", "not-classified", "unknown"),
    ], "Mixed 1.7 array entries must remain independent source and policy observations"
    assert [item["assertions"][0]["information_state"] for item in result["components"][1:]] == [
        "empty", "omitted",
    ], "Absent and empty license declarations must not imply a policy outcome"
    status, refused = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
                                                 kind=kind), tmp_path)
    assert status == 4 and refused["failure"] == "source-context", (
        "The 1.6 command must never borrow 1.7 product custody"
    )

    with pytest.raises(ValueError, match="source-context"):
        EvaluateVerifiedCycloneDxLicenses(saved, record, custody.provenance, image, moved,
            policy, profile=OWNED_CYCLONEDX_LICENSE_POLICY_PROFILE)

    alternateKind = "manifest" if kind == "config" else "config"
    status, refused = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
        kind=alternateKind, profile=profile), tmp_path)
    assert status == 4 and refused["failure"] == "source-context", (
        "Equal digest bytes cannot transfer custody into the other digest domain"
    )
    assert Files(moved) == before, "Replay, projection and cross-profile refusal must be read-only"
    (moved / "evidence" / record.reference.locator).write_bytes(b"!" * len(raw))
    corrupted = Files(moved)
    status, refused = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
        kind=kind, profile=profile), tmp_path)
    assert status == 4 and refused["model_commit"] == refused["workspace_commit"] == (
        "not-attempted"
    ), "Changing even a same-length original must prevent saved-owner updates"
    assert Files(moved) == corrupted, "Integrity refusal must preserve all actual saved state"


@pytest.mark.parametrize("kind", ["config", "manifest"])
def test_InstalledCycloneDx15ReplaysExactImageInventory(tmp_path, kind):
    """Retain an older owned bill and match independent canonical package and source coordinates."""

    owned = CycloneDxContext(tmp_path, version="1.5")
    raw = owned.source.read_bytes()
    profile = "cyclonedx-1.5"
    status, acquisition = Console(CycloneDxArguments(owned, kind=kind, profile=profile), tmp_path)
    assert status == 0 and acquisition["command"] == "sbom.import.cyclonedx-1.5", (
        "The installed console must explicitly select the 1.5 inventory contract"
    )
    evidence = LocalEvidenceStore(owned.root / "evidence")
    record = evidence.Get(acquisition["evidence_id"])
    assert evidence.Read(record.reference) == raw and acquisition["source_sha256"] == (
        hashlib.sha256(raw).hexdigest()
    ), "Exact independently hashed original bytes must survive acquisition"
    state = LocalModelStore(owned.root).Open()
    workspace = LocalWorkspaceStore(owned.root).Open()
    reference = ImageIdentity(IMAGE_DIGEST, kind).Object(state.workspace_id).Reference()
    inventory = next(item for item in state.observations if item.kind == "image-sbom-inventory")
    source = next(item for item in state.observations if item.kind == "sbom-import-source")
    assert dict(inventory.attributes) == {"format": "CycloneDX", "spec_version": "1.5"}, (
        "The inventory observation must name the exact original format"
    )
    assert source.subject_reference == inventory.subject_reference == reference and (
        source.provenance == inventory.provenance
    ), "The normalized inventory must use the exact original scoped image attribution"
    assert source.attributes["profile"] == profile and source.attributes["image_digest_kind"] == (
        kind
    ) and source.attributes["evidence_id"] == record.evidence_id, (
        "The saved custody observation must pin its acquisition manifest, version and image kind"
    )
    assert record.evidence_id in workspace.evidence_record_references, (
        "The saved workspace must acknowledge the original acquisition"
    )
    packages = {item.Reference(): item for item in state.objects
                if item.attributes.get("asset_type") == "package"}
    assert {tuple(item.attributes[key] for key in ("ecosystem", "namespace", "name", "version"))
            for item in packages.values()} == {
        ("pypi", "", "catalog-query", "2.5.0"),
        ("maven", "org.example.catalog", "manifest-codec", "4.1.0"),
        ("npm", "@inventory", "catalog-ui", "0.7.1"),
    }, "Canonical package identities must match the independent handwritten inventory oracle"
    assert {item.target_reference for item in state.relations if item.kind is RelationKind.CONTAINS
            and item.source_reference == reference and source.provenance in item.provenance} == (
        set(packages)
    ), "Direct image membership must retain exact original attribution"
    assert not Findings(state) and all(item.attributes.get("asset_type") != "license"
                                      for item in state.objects), (
        "Historical inventory and unclassified source text must not produce findings or roles"
    )

    moved = tmp_path / "relocated legacy inventory"
    owned.root.rename(moved)
    owned.source.unlink()
    relocated = OwnedSbom(moved, owned.source)
    before = Files(moved)
    arguments = CycloneDxArguments(relocated, evidenceId=record.evidence_id, kind=kind,
                                  profile=profile)
    status, replay = Console(arguments, tmp_path)
    assert status == 0 and replay["created"] == replay["updated"] == 0, (
        "The supported original must replay without mutating relocated owner state"
    )
    status, view = Console(ViewArguments(relocated, kind=kind) + [
        "--license-policy", "legacy-review", "--allow-license", "MIT"], tmp_path)
    assert status == 0 and view["image_reference"] == reference and set(
        view["package_references"]
    ) == set(packages), "The installed image reader must expose the same verified legacy packages"
    policy = view["license_policy"]
    assert "cyclonedx_sources" not in policy and all(
        row["status"] == "unknown" for row in policy["packages"]
    ), "An explicit policy must not interpret an unsupported older license source"

    alternateKind = "manifest" if kind == "config" else "config"

    for rejectedProfile, rejectedKind in (
        ("cyclonedx", kind), ("cyclonedx-1.7", kind), (profile, alternateKind),
    ):
        status, refused = Console(CycloneDxArguments(relocated, evidenceId=record.evidence_id,
            kind=rejectedKind, profile=rejectedProfile), tmp_path)
        assert status == 4 and refused["failure"] == "source-context", (
            "Replay must reject another version or an equal-byte image in another digest domain"
        )

    assert Files(moved) == before, "Verified reads, no-op replay and refusal must preserve bytes"
    (moved / "evidence" / record.reference.locator).write_bytes(b"!" * len(raw))
    corrupted = Files(moved)
    status, refused = Console(arguments, tmp_path)
    assert status == 4 and refused["model_commit"] == refused["workspace_commit"] == (
        "not-attempted"
    ), "Same-size corruption of the retained source must prevent replay persistence"
    status, withheld = Console(ViewArguments(relocated, kind=kind), tmp_path)
    assert status == 4 and "package_references" not in withheld and Files(moved) == corrupted, (
        "A corrupt acquisition must withhold the complete installed image view"
    )


def test_InstalledCycloneDx15RefusesOutOfProfileOriginal(tmp_path):
    """A separately authored dependency-bearing original stays outside the flat profile."""

    owned = CycloneDxContext(tmp_path, version="1.5")
    raw = (FIXTURES / "cyclonedx.inventory-dependencies.v1.5.json").read_bytes()
    owned.source.write_bytes(raw)
    model = LocalModelStore(owned.root).Open()
    workspace = LocalWorkspaceStore(owned.root).Open()
    status, outcome = Console(CycloneDxArguments(owned, profile="cyclonedx-1.5"), tmp_path)
    assert status == 4 and outcome["failure"] == "normalization", (
        "An owned original with dependency claims cannot enter the closed 1.5 profile"
    )
    assert outcome["acquisition_commit"] == "confirmed" and (
        outcome["model_commit"] == outcome["workspace_commit"] == "not-attempted"
    ), "The outcome must disclose the independently retained original and unchanged model basis"
    evidence = LocalEvidenceStore(owned.root / "evidence")
    assert evidence.Read(evidence.Get(outcome["evidence_id"]).reference) == raw, (
        "Refusal must preserve the exact bytes that were read under source consent"
    )
    assert LocalModelStore(owned.root).Open() == model and (
        LocalWorkspaceStore(owned.root).Open() == workspace
    ), "Refusal cannot create partial inventory or interpreted custody"
    arguments = CycloneDxArguments(owned, evidenceId=outcome["evidence_id"],
                                  profile="cyclonedx-1.5")
    status, replay = Console(arguments, tmp_path)
    assert status == 4 and replay["failure"] == "source-context", (
        "A raw receipt without a successful interpretation cannot become a product replay"
    )


def Console(arguments, parent):
    """Run the installed actual entry point with one explicit owning source selection."""

    executable = shutil.which("1337")
    assert executable is not None, "The locked installation must expose the actual product console"
    result = subprocess.run([executable, "sbom", *arguments, "--json"], cwd=parent,
                            capture_output=True, check=False, text=True, timeout=30)
    assert result.stderr == "", "The actual console must preserve safe terminal diagnostics"

    return result.returncode, json.loads(result.stdout)


@pytest.mark.parametrize("digest_kind", ["config", "manifest"])
def test_InstalledConsoleSavesOriginalOwnedGraphAndReplaysAfterRelocation(tmp_path, digest_kind):
    """Operators can import through the real console and replay their original moved custody."""

    owned = Context(tmp_path)
    originalRaw = owned.source.read_bytes()
    status, outcome = Console(Arguments(owned, digest_kind=digest_kind), tmp_path)
    assert status == 0 and outcome["model_revision"] == outcome["workspace_revision"] == 1, (
        "Actual product acquisition must acknowledge one model transition and workspace CAS save"
    )
    record = LocalEvidenceStore(owned.root / "evidence").Get(outcome["evidence_id"])
    assert LocalEvidenceStore(owned.root / "evidence").Read(record.reference) == originalRaw, (
        "The installed console must preserve complete original bytes and actual immutable custody"
    )
    model = LocalModelStore(owned.root).Open()
    workspace = LocalWorkspaceStore(owned.root).Open()
    moved = tmp_path / "moved console workspace"
    owned.root.rename(moved)
    relocated = OwnedSbom(moved, owned.source)
    status, replay = Console(Arguments(relocated, evidence_id=record.evidence_id,
                                      digest_kind=digest_kind), tmp_path)
    assert status == 0 and replay["created"] == replay["updated"] == 0 and (
        LocalModelStore(moved).Open() == model and LocalWorkspaceStore(moved).Open() == workspace
    ), "Actual installed replay must keep original context and both saved owners unchanged"


@pytest.mark.parametrize("mode,expected", [("missing-kind", 2), ("checksum", 4),
                                         ("changed-kind", 4)])
def test_InstalledConsoleRefusesImplicitOrChangedImageSemantics(tmp_path, mode, expected):
    """No console selection derives digest kind or replaces an original known image context."""

    owned = Context(tmp_path)

    if mode == "changed-kind":
        status, original = Console(Arguments(owned), tmp_path)
        assert status == 0, "Original console custody must precede changed-context replay"
        arguments = Arguments(owned, evidence_id=original["evidence_id"], digest_kind="manifest")

    else:
        arguments = Arguments(owned)

        if mode == "missing-kind":
            position = arguments.index("--image-digest-kind")
            del arguments[position:position + 2]

        else:
            arguments = Value(arguments, "--image-digest", "sha256:" + "b" * 64)

    status, outcome = Console(arguments, tmp_path)
    assert status == expected and outcome["status"] == "failed", (
        "Actual console must preserve fixed invalid/setup or source-context refusal categories"
    )
    assert outcome["model_commit"] == outcome["workspace_commit"] == "not-attempted", (
        "Refused source/image semantics cannot fabricate owning model or workspace acknowledgement"
    )
