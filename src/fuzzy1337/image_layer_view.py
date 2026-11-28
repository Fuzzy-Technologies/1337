# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read-only file attribution from an explicitly selected completed image export."""

from __future__ import annotations

from pathlib import Path

from fuzzy1337.image_layer_archive import ImageFilePath, VerifyImageLayers
from fuzzy1337.local_image_workflow import VerifyLocalImageExportCompletion
from fuzzy1337.model import CanonicalModelJson
from fuzzy1337.workspace import LocalWorkspaceStore

MAX_IMAGE_FILE_SELECTIONS = 4096
MAX_IMAGE_LAYER_VIEW_BYTES = 1024 * 1024

__all__ = ["ViewRetainedImageFiles"]


def ViewRetainedImageFiles(workspaceRoot: Path, completionRecordReference: str,
                           filePaths: tuple[str, ...] | list[str]) -> dict[str, object]:
    """Resolve visible ordinary files to verified suppliers in one retained export.

    Args:
        workspaceRoot: Existing or relocated workspace owning the selected original export.
        completionRecordReference: Completion evidence ID returned by the original export.
        filePaths: Ordered explicit image-relative POSIX paths, bounded to 4096 selections.

    Returns:
        The original archive and config identities, ordered DiffIDs, and the supplier or
        explicit unknown outcome for each input position.

    Raises:
        ValueError: Selection bounds, original custody, layer structure, or saved basis differ.
        OSError: The owning workspace cannot be opened.
    """

    if type(filePaths) not in (list, tuple) or not 1 <= len(filePaths) <= MAX_IMAGE_FILE_SELECTIONS:
        raise ValueError("image file view requires 1..4096 indexed path selections")

    selectedPaths = tuple(filePaths)
    owner = LocalWorkspaceStore(workspaceRoot)
    workspace = owner.Open()
    export = VerifyLocalImageExportCompletion(owner.root, completionRecordReference)
    layers = VerifyImageLayers(export.archive_stdout, export.pin)
    matches: list[dict[str, object]] = []

    for index, selectedPath in enumerate(selectedPaths):
        reason = "file-not-visible"
        supplier = None

        try:
            supplier = layers.files.get(ImageFilePath(selectedPath))

        except ValueError:
            reason = "unsupported-path"

        if supplier is None:
            matches.append({"selection_index": index, "status": "unknown", "reason": reason,
                            "supplier": None})

        else:
            matches.append({"selection_index": index, "status": "verified", "reason": None,
                            "supplier": {"layer_ordinal": supplier.layerOrdinal,
                                         "diff_id": supplier.diffId,
                                         "member_index": supplier.memberIndex}})

    result: dict[str, object] = {
        "schema_version": 1,
        "workspace_id": workspace.workspace_id,
        "workspace_revision": workspace.revision,
        "export_workspace_revision": export.workspace_revision,
        "completion_record_reference": completionRecordReference,
        "job_reference": export.job_reference,
        "scope_reference": export.scope_reference,
        "image_config_id": export.pin.image_config_id,
        "archive_sha256": export.pin.archive_sha256,
        "archive_size_bytes": export.pin.size_bytes,
        "layers": [{"ordinal": index, "diff_id": diffId}
                   for index, diffId in enumerate(layers.diffIds)],
        "files": matches,
    }

    if len(CanonicalModelJson(result)) > MAX_IMAGE_LAYER_VIEW_BYTES:
        raise ValueError("image file view exceeds its bounded result size")

    if owner.Open() != workspace:
        raise ValueError("image file view workspace changed during verification")

    return result
