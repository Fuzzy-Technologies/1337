# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal read-only policy matching for independent original CycloneDX license occurrences."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzy1337.adapters.trivy import ParseJson
from fuzzy1337.evidence import EvidenceRecord
from fuzzy1337.images import (
    IMAGE_IMPORT_MAX_BYTES,
    ApplyVerifiedCycloneDx,
    ImageIdentity,
    Items,
    PackageIdentity,
    Record,
    VerifyRecords,
)
from fuzzy1337.license_policy import (
    EvaluateLicenseExpression,
    LicenseIdentifier,
    LicensePolicy,
    UnsupportedLicenseExpression,
)
from fuzzy1337.model import CanonicalModelJson, LocalModelStore, ModelProvenance, ModelState
from fuzzy1337.sbom_commands import SbomEvidenceStore, SbomFailure, SourceFact
from fuzzy1337.workspace import LocalWorkspaceStore

__all__: tuple[str, ...] = ()
CYCLONEDX_LICENSE_POLICY_PROFILE = "cyclonedx-1.6-original-license-policy-v1"
OWNED_CYCLONEDX_LICENSE_POLICY_PROFILE = "cyclonedx-1.6-owned-license-policy-v2"
OWNED_CYCLONEDX_17_LICENSE_POLICY_PROFILE = "cyclonedx-1.7-owned-license-policy-v1"
MAX_CYCLONEDX_LICENSE_ROWS = 4096
MAX_CYCLONEDX_LICENSE_POLICY_BYTES = 1024 * 1024


def LicenseChoice(choice: dict[str, object], policy: LicensePolicy, *,
                  classifyAcknowledgement: bool = False,
                  supportedArray: bool = True) -> dict[str, object]:
    """Evaluate one original accepted occurrence without combining sibling license choices.

    Args:
        choice: Original choice already admitted by the unchanged CycloneDX inventory owner.
        policy: Exact caller-authored policy; unconfigured atoms remain unknown.
        classifyAcknowledgement: Interpret exact CycloneDX source roles when explicitly selected.
        supportedArray: Whether the occurrence belongs to a supported license array shape.

    Returns:
        Exact source text, field and explicit role with a separate syntax-policy result.
        Extra fields, compound IDs and invalid source roles remain unknown.
    """

    if "expression" in choice:
        field = "expression"
        key = "expression"
        fields = choice
        supportedWrapper = True

    else:
        field = "license.id"
        key = "id"
        fields = Record(choice["license"])
        supportedWrapper = set(choice) == {"license"}

    text = fields[key]
    extraFields = set(fields) - {key}
    supported = supportedWrapper and (
        not extraFields or (classifyAcknowledgement and extraFields == {"acknowledgement"})
    )
    acknowledgement = fields.get("acknowledgement")
    validRole = acknowledgement in ("declared", "concluded")
    evaluation: dict[str, object]

    if not supportedArray:
        evaluation = {"status": "unknown", "reason": "unsupported-license-array", "atoms": []}

    elif not supported:
        evaluation = {"status": "unknown", "reason": "unsupported-license-choice", "atoms": []}

    elif extraFields and not validRole:
        evaluation = {"status": "unknown", "reason": "unsupported-license-acknowledgement",
                      "atoms": []}

    elif field == "license.id":
        try:
            LicenseIdentifier(str(text))

        except UnsupportedLicenseExpression:
            evaluation = {"status": "unknown", "reason": "unsupported-license-identifier",
                          "atoms": []}

        else:
            evaluation = EvaluateLicenseExpression(text, policy)

    else:
        evaluation = EvaluateLicenseExpression(text, policy)

    role = acknowledgement if supportedArray and supported and validRole else "not-classified"

    return {"source_field": field, "source_text": text, "source_role": role,
            "evaluation": evaluation}


def VerifyOwnedSource(state: ModelState, record: EvidenceRecord, provenance: ModelProvenance,
                      image: ImageIdentity, root: Path, sourceProfile: str) -> None:
    """Require the saved source mapping before an owned policy reads original bytes.

    Args:
        state: Exact current saved model snapshot containing original product custody.
        record: Selected original acquisition manifest retained by the workspace.
        provenance: Exact saved attribution for that original acquisition and image.
        image: Selected explicit image digest and digest kind.
        root: Physical owning workspace root containing model, workspace and evidence.
        sourceProfile: Exact product source profile that originally retained the bytes.

    Raises:
        ValueError: Saved state, source custody or selected image mapping differs.
        EvidenceError: Original manifest integrity verification fails.
    """

    workspace = LocalWorkspaceStore(root).Open()

    if (
        provenance.target_reference != image.Object(state.workspace_id).Reference()
        or record.evidence_id not in workspace.evidence_record_references
        or LocalModelStore(root).Open() != state
    ):
        raise ValueError("cyclonedx-license-policy-source-context")

    try:
        retained = SbomEvidenceStore(root / "evidence").Manifest(record.evidence_id)

        if retained != record:
            raise ValueError("cyclonedx-license-policy-source-context")

        SourceFact(state, retained, provenance, image, None, profile=sourceProfile)

    except SbomFailure as error:
        raise ValueError("cyclonedx-license-policy-source-context") from error


def EvaluateVerifiedCycloneDxLicenses(
    state: ModelState, record: EvidenceRecord, provenance: ModelProvenance,
    image_identity: ImageIdentity, workspace_root: Path, policy: LicensePolicy, *,
    profile: str = CYCLONEDX_LICENSE_POLICY_PROFILE,
) -> dict[str, object]:
    """Verify one original CycloneDX inventory and project its independent license assertions.

    Args:
        state: Existing owning immutable model snapshot; no returned candidate is persisted.
        record: Exact original sbom acquisition manifest retained in the owning evidence store.
        provenance: Existing source/scope/time/version attribution matching the original manifest.
        image_identity: Explicit config or manifest identity bound to the source container root.
        workspace_root: Existing owning workspace, including a relocated evidence/model store.
        policy: Explicit exact LicensePolicy; its normalized rules and digest accompany the result.
        profile: Default 1.6 SDK projection, or an exact owned 1.6 or 1.7 projection.

    Returns:
        Bounded detached source/component/occurrence coordinates and separate policy results.
        Missing/empty license lists and unsupported accepted choices remain explicit unknowns.
        Sibling entries are never combined and no package/image compliance result is produced.

    Raises:
        ValueError: Typed inputs, selected source custody, inventory or result bounds fail.
        EvidenceError: Original manifest, bytes or physical owning evidence integrity fails.

    This function reads local evidence, reuses the original inventory owner's full validation,
    and discards its in-memory candidate. It performs no network, collection or storage writes.
    The owned profiles report source-supplied acknowledgements using the existing expression
    matcher. The 1.7 profile evaluates identifier and expression occurrences independently
    when they coexist in one array.
    """

    if type(state) is not ModelState or type(record) is not EvidenceRecord or (
        type(provenance) is not ModelProvenance or type(image_identity) is not ImageIdentity
        or type(policy) is not LicensePolicy or type(profile) is not str
        or profile not in (CYCLONEDX_LICENSE_POLICY_PROFILE, OWNED_CYCLONEDX_LICENSE_POLICY_PROFILE,
                           OWNED_CYCLONEDX_17_LICENSE_POLICY_PROFILE)
    ):
        raise ValueError("invalid-cyclonedx-license-policy-input")

    ownedProfile = profile != CYCLONEDX_LICENSE_POLICY_PROFILE
    version17 = profile == OWNED_CYCLONEDX_17_LICENSE_POLICY_PROFILE

    if ownedProfile:
        sourceProfile = "cyclonedx-1.7" if version17 else "cyclonedx"
        VerifyOwnedSource(state, record, provenance, image_identity, workspace_root, sourceProfile)

    raw = VerifyRecords(state, provenance, (record,), workspace_root)["sbom"]
    # Reuse complete original admission; normalized license assets are not assertion truth.
    ApplyVerifiedCycloneDx(state, record, provenance, image_identity, workspace_root,
                           specVersion="1.7" if version17 else "1.6")
    payload = ParseJson(raw, IMAGE_IMPORT_MAX_BYTES)
    components = Items(payload.get("components", []))
    rows = 0

    for value in components:
        rows += max(1, len(Items(Record(value).get("licenses", []))))

        if rows > MAX_CYCLONEDX_LICENSE_ROWS:
            raise ValueError("cyclonedx-license-policy-limit")

    projected = []

    for componentIndex, value in enumerate(components):
        component = Record(value)
        identity = PackageIdentity.FromPurl(component["purl"])
        choices = Items(component.get("licenses", []))
        supportedArray = profile != OWNED_CYCLONEDX_LICENSE_POLICY_PROFILE or (
            len(choices) <= 1 or all("expression" not in Record(choice) for choice in choices)
        )
        assertions = []

        for licenseIndex, choice in enumerate(choices):
            assertions.append({
                "license_index": licenseIndex,
                **LicenseChoice(Record(choice), policy, classifyAcknowledgement=ownedProfile,
                                supportedArray=supportedArray),
            })

        if not choices:
            informationState = "empty" if "licenses" in component else "omitted"
            assertions.append({"license_index": None, "source_field": None, "source_text": None,
                "source_role": "not-classified", "information_state": informationState,
                "evaluation": {"status": "unknown", "reason": "source-" + informationState,
                               "atoms": []}})

        projected.append({"component_index": componentIndex,
                          "source_bom_ref": component["bom-ref"],
                          "package_reference": identity.Object(state.workspace_id).Reference(),
                          "assertions": assertions})

    result: dict[str, object] = {
        "profile": profile, "policy": policy.Description(),
        "image_reference": image_identity.Object(state.workspace_id).Reference(),
        "image_digest": image_identity.digest, "image_digest_kind": image_identity.digest_kind,
        "evidence_id": record.evidence_id, "source_sha256": record.reference.sha256,
        "provenance": json.loads(CanonicalModelJson(provenance)), "components": projected,
    }

    if len(CanonicalModelJson(result)) > MAX_CYCLONEDX_LICENSE_POLICY_BYTES:
        raise ValueError("cyclonedx-license-policy-limit")

    return result
