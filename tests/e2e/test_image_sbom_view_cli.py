# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed image/SBOM query joins actual owned imports without inferring runtime exposure."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import replace

import pytest

from fuzzy1337.cyclonedx_license_policy import EvaluateVerifiedCycloneDxLicenses
from fuzzy1337.evidence import EvidenceError, LocalEvidenceStore
from fuzzy1337.images import ImageIdentity
from fuzzy1337.license_policy import LicensePolicy
from fuzzy1337.model import (
    LocalModelStore,
    ModelProvenance,
    ObjectIdentity,
    ObjectKind,
    Relation,
    RelationKind,
    SecurityObject,
)
from tests.docker_helpers import Payload
from tests.e2e.test_intelligence_cli import Files
from tests.runtime_helpers import Arguments as RuntimeArguments
from tests.sbom_helpers import (
    FIXTURES,
    IMAGE_DIGEST,
    Arguments,
    Context,
    CycloneDxArguments,
    CycloneDxContext,
    OwnedSbom,
    ViewArguments,
)

ROLE_POLICY_PROFILE = "cyclonedx-1.6-owned-license-policy-v2"


def Console(parent, namespace, arguments, *, jsonOutput=True):
    """Invoke the installed product entry point from outside the source tree."""

    executable = shutil.which("1337")
    assert executable is not None, "The package installation must expose its actual console"
    command = [executable, namespace, *arguments]

    if jsonOutput:
        command.append("--json")

    result = subprocess.run(command, cwd=parent, capture_output=True, check=False, text=True,
                            timeout=30)
    assert not result.stderr, "The installed product must preserve safe terminal diagnostics"

    return result.returncode, json.loads(result.stdout) if jsonOutput else result.stdout


def test_InstalledImageViewJoinsOriginalGraphAndDockerImportsWithExplicitKinds(tmp_path):
    """Operators can inspect nested source packages and their explicit configured containers."""

    owned = Context(tmp_path)

    for kind in ("config", "manifest"):
        status, outcome = Console(tmp_path, "sbom", Arguments(owned, digest_kind=kind))
        assert status == 0 and outcome["status"] == "succeeded", (
            "Both explicit digest kinds must acquire their own original image-bound source custody"
        )

    store = LocalModelStore(owned.root)
    basis = store.Open()
    provenance = ModelProvenance("synthetic.host", "run:host", "2026-10-14T09:00:00Z",
                                "scope:owned", "host:owned")
    host = SecurityObject(ObjectIdentity(basis.workspace_id, ObjectKind.HOST, "192.0.2.1"),
                          {"fixture_kind": "owned-explicit-host"}, (provenance,))
    proposed, _ = basis.Apply(objects=(host,))
    store.Save(proposed, expected_revision=basis.revision)
    payload = Payload()

    for container in payload:
        container["Image"] = IMAGE_DIGEST

    source = tmp_path / "owned inspect.json"
    source.write_text(json.dumps(payload), encoding="utf-8")
    runtime = (owned.root, proposed, host, LocalEvidenceStore(owned.root / "evidence"), source)
    status, imported = Console(tmp_path, "runtime", RuntimeArguments(runtime))
    assert status == 0, "Actual runtime console must save its exact owned inspect image use"
    record = runtime[3].Get(imported["evidence_id"])
    saved = store.Open()
    oracle = json.loads((FIXTURES / "spdx.graph.oracle.json").read_bytes())
    expectedPackages = {key for key in oracle["package_keys"].values()
                         if key.startswith("package-version:")}
    objects = {item.Reference(): item for item in saved.objects}
    relations = {item.Reference(): item for item in saved.relations}
    before = {path.relative_to(owned.root): path.read_bytes()
              for path in owned.root.rglob("*") if path.is_file()}
    results = {}

    for kind in ("config", "manifest"):
        status, view = Console(tmp_path, "sbom", ViewArguments(owned, kind=kind))
        assert status == 0 and view["model_revision"] == saved.revision, (
            "The installed image view must pin the actual verified saved model revision"
        )
        digest = hashlib.sha256(json.dumps(saved.ToDict(), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False).encode()).hexdigest()
        assert view["snapshot_sha256"] == digest and view["inventory_status"] == "observed", (
            "The query must identify its complete canonical source snapshot without a clean verdict"
        )
        textStatus, textView = Console(tmp_path, "sbom", ViewArguments(owned, kind=kind),
                                       jsonOutput=False)
        assert textStatus == 0 and f"snapshot_sha256: {digest}" in textView.splitlines(), (
            "The text view must expose the same verified model digest as the JSON view"
        )
        assert {objects[item].identity.key for item in view["package_references"]} == (
            expectedPackages
        ), "Nested package inventory must match the independent handwritten source identity oracle"
        assert len(view["containment_relation_references"]) == oracle["canonical_contains_count"], (
            "Inventory traversal must retain original containment and exclude dependency claims"
        )
        results[kind] = view

    assert results["config"]["image_reference"] != results["manifest"]["image_reference"] and (
        not results["manifest"]["docker_uses"] and len(results["config"]["docker_uses"]) == 2
    ), "Equal checksum bytes with manifest semantics cannot borrow Docker's config image use"

    for use in results["config"]["docker_uses"]:
        relation = relations[use["relation_reference"]]
        container = objects[use["container_reference"]]
        assert relation.source_reference == results["config"]["image_reference"] and (
            relation.target_reference == container.Reference()
            and relation.provenance[0].evidence_references == (record.reference,)
            and container.attributes["image_reference"] == relation.source_reference
        ), "Every returned Docker link must resolve its exact original attributed association"
        assert use["runtime_reachability"] == "unknown" and use["runtime_reason"] == (
            "not-evaluated"
        ), "Configured image use must not become confirmed vulnerability exposure or reachability"

    after = {path.relative_to(owned.root): path.read_bytes()
             for path in owned.root.rglob("*") if path.is_file()}
    assert before == after, "Installed queries must preserve all evidence and saved owner bytes"
    assert runtime[3].Read(record.reference) == source.read_bytes(), (
        "Installed cross-source query must retain complete original inspect bytes"
    )
    blob = runtime[3].StoragePath(("blobs", "sha256", record.reference.sha256))
    blob.write_bytes(b"corrupt owned original")
    status, refusal = Console(tmp_path, "sbom", ViewArguments(owned))
    assert status == 4 and refusal["status"] == "failed" and (
        "package_references" not in refusal
    ), "A changed retained original must refuse the whole view without partial inventory output"
    textStatus, textRefusal = Console(tmp_path, "sbom", ViewArguments(owned), jsonOutput=False)
    assert textStatus == 4 and textRefusal.splitlines() == [
        "sbom.image: failed", f"failure: {refusal['failure']}",
    ], "The text refusal must withhold the digest and any partial inventory"


@pytest.mark.parametrize("mode", ["foreign-unclaimed", "selected-unclaimed", "mixed-spdx"])
def test_InstalledRelocatedViewKeepsContainmentInItsOriginalImageContext(tmp_path, mode):
    """Read canonical compatibility edges through verified original custody after relocation."""

    owned = Context(tmp_path)
    document = json.loads(owned.source.read_bytes())
    packages, relationships = document["packages"], document["relationships"]
    document["packages"] = [packages[index] for index in (0, 3)]
    document["relationships"] = [relationships[index] for index in (0, 3)]
    owned.source.write_text(json.dumps(document), encoding="utf-8")
    status, config = Console(tmp_path, "sbom", Arguments(owned))
    assert status == 0, "The real config import must retain only its direct library membership"
    owned.source.write_bytes((FIXTURES / "spdx.graph.v2.3.json").read_bytes())
    status, manifest = Console(tmp_path, "sbom", Arguments(owned, digest_kind="manifest"))
    assert status == 0 and config["evidence_id"] != manifest["evidence_id"], (
        "Each digest kind must retain its own original acquisition"
    )
    store = LocalModelStore(owned.root)
    basis = store.Open()
    images = {item.attributes["digest_kind"]: item for item in basis.objects
              if item.attributes.get("asset_type") == "image"}
    aliases = {item.attributes["spdx_id"]: item.subject_reference for item in basis.observations
               if item.kind == "spdx-source-alias"}
    target = aliases["SPDXRef-Helper" if mode == "mixed-spdx" else "SPDXRef-App"]
    provenance = images["manifest" if mode == "foreign-unclaimed" else "config"].provenance
    edge = Relation(RelationKind.CONTAINS, aliases["SPDXRef-Lib-Alias"], target,
                    provenance=provenance)
    proposed, _ = basis.Apply(relations=(edge,))
    store.Save(proposed, expected_revision=basis.revision)
    owned.source.unlink()
    relocated = tmp_path / "relocated image inventory"
    owned.root.rename(relocated)
    moved = OwnedSbom(relocated, owned.source)
    before = {path.relative_to(relocated): path.read_bytes()
              for path in relocated.rglob("*") if path.is_file()}
    status, view = Console(tmp_path, "sbom", ViewArguments(moved))
    expected = {aliases["SPDXRef-Lib-Alias"]}

    if mode != "foreign-unclaimed":
        expected.add(target)

    assert status == 0 and set(view["package_references"]) == expected and (
        edge.Reference() in view["containment_relation_references"]
    ) == (mode != "foreign-unclaimed"), (
        "The installed moved query must preserve exact independent attribution and exclude "
        "foreign-only canonical containment"
    )
    assert view["model_revision"] == proposed.revision and view["snapshot_sha256"] == (
        hashlib.sha256(json.dumps(proposed.ToDict(), sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False, allow_nan=False).encode()).hexdigest()
    ), "The canonical edge selection must still identify its complete verified saved snapshot"
    after = {path.relative_to(relocated): path.read_bytes()
             for path in relocated.rglob("*") if path.is_file()}
    assert before == after, "Relocated views cannot update model, workspace or retained evidence"
    evidence = LocalEvidenceStore(relocated / "evidence")
    record = evidence.Get(manifest["evidence_id"])
    evidence.StoragePath(("blobs", "sha256", record.reference.sha256)).write_bytes(b"corrupt")
    status, refusal = Console(tmp_path, "sbom", ViewArguments(moved))
    assert status == 4 and refusal["status"] == "failed" and (
        "package_references" not in refusal and "snapshot_sha256" not in refusal
    ), "Even excluded foreign inventory requires intact retained custody before any view succeeds"


def test_InstalledImageLicensePolicyKeepsExactSourcesRolesAndDigestKindsAfterRelocation(tmp_path):
    """Match explicit caller policy to original assertions without a package/global verdict."""

    owned = Context(tmp_path)
    status, config = Console(tmp_path, "sbom", Arguments(owned))
    assert status == 0, "The actual product must first acquire the unchanged config source"
    payload = json.loads(owned.source.read_bytes())
    library = next(package for package in payload["packages"]
                   if package["SPDXID"] == "SPDXRef-Lib")
    library["licenseDeclared"] = "GPL-2.0-only"
    library["licenseConcluded"] = "MIT"
    owned.source.write_text(json.dumps(payload), encoding="utf-8")
    status, manifest = Console(tmp_path, "sbom", Arguments(owned, digest_kind="manifest"))
    assert status == 0 and manifest["evidence_id"] != config["evidence_id"], (
        "The independent manifest image source must retain its different original declaration"
    )
    owned.source.unlink()
    relocated = tmp_path / "relocated workspace"
    shutil.copytree(owned.root, relocated)
    saved = LocalModelStore(relocated).Open()
    observations = {item.Reference(): item for item in saved.observations}
    before = {path.relative_to(relocated): path.read_bytes()
              for path in relocated.rglob("*") if path.is_file()}
    selected = {}

    for kind, source in (("config", config), ("manifest", manifest)):
        arguments = ViewArguments(owned, kind=kind)
        arguments[1] = str(relocated)
        status, default = Console(tmp_path, "sbom", arguments)
        assert status == 0 and "license_policy" not in default, (
            "The existing default output remains unchanged without explicit caller policy"
        )
        arguments.extend(["--license-policy", "owned-review-v1", "--allow-license", "MIT",
                          "--deny-license", "Apache-2.0"])
        status, result = Console(tmp_path, "sbom", arguments)
        assert status == 0 and result["snapshot_sha256"] == default["snapshot_sha256"], (
            "The new read-only policy route must retain the exact same verified source snapshot"
        )
        policy = result["license_policy"]
        assert policy["source_profile"] == "owned-spdx-graph-v1" and policy["policy"] == {
            "profile": "spdx-expression-policy-v1", "policy_id": "owned-review-v1",
            "allowed": ["mit"], "denied": ["apache-2.0"],
            "sha256": hashlib.sha256(json.dumps({"profile": "spdx-expression-policy-v1",
                "policy_id": "owned-review-v1", "allowed": ["mit"], "denied": ["apache-2.0"]},
                sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        }, "The installed result must identify every explicit caller decision and its profile"
        assertions = [item for package in policy["packages"] for item in package["assertions"]]
        assert len(assertions) == 4 and {item["evidence_id"] for item in assertions} == {
            source["evidence_id"]
        }, "Shared packages must not borrow license facts from the equal-byte other digest kind"

        for assertion in assertions:
            observation = observations[assertion["observation_reference"]]
            assert observation.attributes["image_reference"] == result["image_reference"] and (
                observation.attributes["document_sha256"] == assertion["source_sha256"]
                and observation.attributes["spdx_id"] == assertion["source_spdx_id"]
                and observation.provenance.source_id == assertion["source_id"]
                and observation.attributes["evidence_id"] == assertion["evidence_id"]
            ), "Every policy result must resolve the exact original source/image/alias assertion"

        selected[kind] = {item["source_spdx_id"]: item for item in assertions}

    original = selected["config"]["SPDXRef-Lib"]
    changed = selected["manifest"]["SPDXRef-Lib"]
    assert original["declared"]["evaluation"]["status"] == "allow" and (
        original["concluded"]["evaluation"]["status"] == "deny"
    ), "Publisher-declared and publisher-concluded assertions must retain their conflicting roles"
    assert changed["declared"]["source"]["expression"] == "GPL-2.0-only" and (
        changed["declared"]["evaluation"]["status"] == "unknown"
        and changed["concluded"]["evaluation"]["status"] == "allow"
    ), "A changed unconfigured declaration remains unknown despite another allowed conclusion"
    assert selected["config"]["SPDXRef-App"]["declared"]["evaluation"] == {
        "status": "unknown", "reason": "source-none", "atoms": []
    } and selected["config"]["SPDXRef-Lib-Alias"]["declared"]["evaluation"] == {
        "status": "unknown", "reason": "source-absent", "atoms": []
    }, "NONE and omitted license information must not become implicit policy permissions"
    assert all(item["concluded"]["evaluation"]["status"] == "unknown" for item in (
        selected["config"]["SPDXRef-App"], selected["config"]["SPDXRef-Lib-Alias"]
    )), "NOASSERTION remains an explicit unknown source state"
    after = {path.relative_to(relocated): path.read_bytes()
             for path in relocated.rglob("*") if path.is_file()}
    assert before == after and LocalModelStore(relocated).Open() == saved, (
        "The relocated installed policy query cannot write evidence, model, triage or workspace"
    )
    evidence = LocalEvidenceStore(relocated / "evidence")
    record = evidence.Get(config["evidence_id"])
    evidence.StoragePath(("blobs", "sha256", record.reference.sha256)).write_bytes(b"changed")
    status, refused = Console(tmp_path, "sbom", arguments)
    assert status == 4 and refused["status"] == "failed" and "license_policy" not in refused, (
        "Changed original bytes must withhold every policy decision and fail the whole view"
    )


def test_InstalledCycloneDxRolePolicyUsesItsExactOriginalAcquisitionAfterRelocation(tmp_path):
    """Reopen two explicit digest domains and bind source-role decisions to original bytes."""

    owned = CycloneDxContext(tmp_path)
    original = (FIXTURES / "cyclonedx.license-acknowledgements.v1.6.json").read_bytes()
    owned.source.write_bytes(original)
    status, config = Console(tmp_path, "sbom", CycloneDxArguments(owned, kind="config"))
    assert status == 0, "Original role-bearing CycloneDX source did not reach saved custody"
    otherOriginal = (FIXTURES / "cyclonedx.inventory.v1.6.json").read_bytes()
    owned.source.write_bytes(otherOriginal)
    status, manifest = Console(tmp_path, "sbom", CycloneDxArguments(owned, kind="manifest"))
    assert status == 0 and manifest["evidence_id"] != config["evidence_id"], (
        "The equal-hash manifest image must have its own original acquisition"
    )
    owned.source.unlink()
    moved = tmp_path / "relocated role policy"
    owned.root.rename(moved)
    model = LocalModelStore(moved).Open()
    store = LocalEvidenceStore(moved / "evidence")
    saved = Files(moved)
    records = {kind: store.Get(result["evidence_id"])
               for kind, result in (("config", config), ("manifest", manifest))}
    facts = {item.attributes["image_digest_kind"]: item for item in model.observations
             if item.kind == "sbom-import-source"}
    policy = LicensePolicy("owned-role-review", ("MIT",), ("Apache-2.0",))
    configImage = ImageIdentity(IMAGE_DIGEST, "config")
    manifestImage = ImageIdentity(IMAGE_DIGEST, "manifest")
    configSource = facts["config"].provenance
    result = EvaluateVerifiedCycloneDxLicenses(model, records["config"], configSource,
        configImage, moved, policy, profile=ROLE_POLICY_PROFILE)
    other = EvaluateVerifiedCycloneDxLicenses(model, records["manifest"],
        facts["manifest"].provenance, manifestImage, moved, policy, profile=ROLE_POLICY_PROFILE)
    old = EvaluateVerifiedCycloneDxLicenses(model, records["config"], configSource,
                                           configImage, moved, policy)
    assert result["profile"] == ROLE_POLICY_PROFILE and result["policy"] == policy.Description(), (
        "The original-role projection must expose the exact selected profile and caller policy"
    )

    for kind, source, payload in (("config", result, original), ("manifest", other, otherOriginal)):
        record = records[kind]
        assert store.Read(record.reference) == payload and source["evidence_id"] == (
            record.evidence_id
        ) and source["source_sha256"] == hashlib.sha256(payload).hexdigest(), (
            "Source policy changed exact acquisition, image domain or original content bytes"
        )
        assert source["image_digest_kind"] == kind and source["image_reference"] == (
            facts[kind].subject_reference
        ), "Equal root checksum bytes collapsed explicit digest domains"

    components = result["components"]
    expected = [
        ("owned-declaration", [("declared", "allow", "explicit-policy")]),
        ("owned-conclusion", [("concluded", "deny", "explicit-policy"),
                              ("declared", "allow", "explicit-policy")]),
        ("owned-unspecified", [("not-classified", "allow", "explicit-policy")]),
        ("owned-omitted", [("not-classified", "unknown", "source-omitted")]),
        ("owned-extra-field", [("not-classified", "unknown", "unsupported-license-choice")]),
        ("owned-mixed-array", [("not-classified", "unknown", "unsupported-license-array")] * 2),
    ]
    assert [(row["source_bom_ref"], [
        (item["source_role"], item["evaluation"]["status"], item["evaluation"]["reason"])
        for item in row["assertions"]
    ]) for row in components] == expected, "Source acknowledgements or policy decisions changed"
    assert [row["component_index"] for row in components] == list(range(6)) and len({
        row["package_reference"] for row in components
    }) == 1, "Original aliases must stay distinct while sharing one canonical package"
    assert [item["license_index"] for item in components[1]["assertions"]] == [0, 1], (
        "Independent ID roles must preserve license occurrence indexes"
    )
    assert old["profile"] == "cyclonedx-1.6-original-license-policy-v1" and (
        old["components"][0]["assertions"][0]["evaluation"]["reason"] == (
            "unsupported-license-choice"
        ) and old["components"][0]["assertions"][0]["source_role"] == "not-classified"
    ), "V1 must retain its prior source-role and choice semantics"

    for state, record, provenance, image in (
        (model, records["config"], configSource, manifestImage),
        (model, records["manifest"], configSource, configImage),
        (replace(model, revision=model.revision + 1), records["config"], configSource, configImage),
    ):
        with pytest.raises(ValueError, match="cyclonedx-license-policy-source-context"):
            EvaluateVerifiedCycloneDxLicenses(state, record, provenance, image,
                                              moved, policy, profile=ROLE_POLICY_PROFILE)

    assert Files(moved) == saved, "Read-only evaluation and refusal must preserve saved owner bytes"
    record = records["config"]
    (moved / "evidence" / record.reference.locator).write_bytes(b"x" * len(original))

    with pytest.raises(EvidenceError):
        EvaluateVerifiedCycloneDxLicenses(model, record, configSource, configImage,
                                          moved, policy, profile=ROLE_POLICY_PROFILE)


def test_InstalledImagePolicyReadsOwnedCycloneDxOccurrencesInBothProfiles(tmp_path):
    """Expose verified original license decisions without borrowing an equal-byte image domain."""

    owned = CycloneDxContext(tmp_path)
    declared = (FIXTURES / "cyclonedx.license-acknowledgements.v1.6.json").read_bytes()
    current = (FIXTURES / "cyclonedx.inventory.v1.7.json").read_bytes()
    acquisitions = {}

    for kind, profile, raw in (
        ("config", "cyclonedx", declared),
        ("config", "cyclonedx-1.7", current),
        ("manifest", "cyclonedx-1.7", current),
    ):
        owned.source.write_bytes(raw)
        status, outcome = Console(tmp_path, "sbom", CycloneDxArguments(
            owned, kind=kind, profile=profile))
        assert status == 0, "Original CycloneDX bytes must reach the exact owned image"
        acquisitions[kind, profile] = outcome["evidence_id"]

    owned.source.unlink()
    moved = tmp_path / "relocated CycloneDX console policy"
    owned.root.rename(moved)
    owned = OwnedSbom(moved, owned.source)
    saved = Files(moved)
    rules = ["--license-policy", "owned-role-review", "--allow-license", "MIT",
             "--deny-license", "Apache-2.0", "--deny-license", "MPL-2.0"]
    model = LocalModelStore(moved).Open()
    observations = {item.Reference(): item for item in model.observations}
    expectedSources = {
        "cyclonedx-1.6-owned-license-policy-v2": ("cyclonedx", declared),
        "cyclonedx-1.7-owned-license-policy-v1": ("cyclonedx-1.7", current),
    }

    for kind, expectedCount in (("config", 2), ("manifest", 1)):
        arguments = ViewArguments(owned, kind=kind)
        status, default = Console(tmp_path, "sbom", arguments)
        assert status == 0 and "license_policy" not in default, (
            "The default image inventory must remain independent of license policy"
        )
        status, result = Console(tmp_path, "sbom", arguments + rules)
        assert status == 0 and result["image_digest_kind"] == kind, (
            "Review must stay on the selected original digest domain"
        )
        sources = result["license_policy"]["cyclonedx_sources"]
        assert len(sources) == expectedCount, "Unrelated image originals must stay out of the view"
        byProfile = {source["profile"]: source for source in sources}

        for source in sources:
            profile, raw = expectedSources[source["profile"]]
            fact = observations[source["source_observation_reference"]]
            assert source["image_reference"] == result["image_reference"] == (
                fact.subject_reference
            ) and source["evidence_id"] == acquisitions[kind, profile], (
                "Output must retain exact original image, acquisition and observation references"
            )
            assert source["source_sha256"] == hashlib.sha256(raw).hexdigest(), (
                "The policy result must identify the verified original bytes"
            )
            assert {row["package_reference"] for row in source["components"]} <= set(
                result["package_references"]
            ), "Projected components must have exact saved image membership"

        if kind == "config":
            components = byProfile["cyclonedx-1.6-owned-license-policy-v2"]["components"]
            assert components[0]["source_bom_ref"] == "owned-declaration" and (
                components[0]["assertions"][0]["source_role"],
                components[0]["assertions"][0]["evaluation"]["status"],
            ) == ("declared", "allow"), "The 1.6 original declared license must be evaluated"

        currentComponents = byProfile["cyclonedx-1.7-owned-license-policy-v1"]["components"]
        assert [
            (row["license_index"], row["source_role"], row["evaluation"]["status"])
            for row in currentComponents[0]["assertions"]
        ] == [(0, "declared", "allow"), (1, "concluded", "deny"),
              (2, "not-classified", "unknown")], "Exact 1.7 roles must stay independent"
        assert [row["assertions"][0]["information_state"] for row in currentComponents[1:]] == (
            ["empty", "omitted"]
        ), "Missing and empty original license arrays must stay distinct"

    assert Files(moved) == saved, "Reading policy decisions must preserve all saved owner bytes"

    record = LocalEvidenceStore(moved / "evidence").Get(acquisitions["config", "cyclonedx"])
    (moved / "evidence" / record.reference.locator).write_bytes(b"x" * len(declared))
    status, refusal = Console(tmp_path, "sbom", ViewArguments(owned) + rules)
    assert status == 4 and "license_policy" not in refusal, (
        "Any corrupted retained source must withhold the complete policy result"
    )
