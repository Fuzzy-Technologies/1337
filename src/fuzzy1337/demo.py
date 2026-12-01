# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Local destination validation and artifact publication for the bundled demo."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from fuzzy1337.report_commands import PublishReport, ReportFailure
from fuzzy1337.workspace import StoragePathInfo


class DemoFailure(RuntimeError):
    """Retain only a fixed phase and actual exit status for safe failure presentation."""

    def __init__(self, phase: str, status: int = 4) -> None:
        """Bind a trusted local phase without retaining raw exception or argument values."""

        super().__init__(phase)
        self.phase = phase
        self.status = status


def RequireNewDemoRoot(path: Path) -> Path:
    """Reject existing or unsafe output paths before acquiring any demo resource.

    Args:
        path: New root beneath an existing physical parent, without traversal or controls.

    Returns:
        Validated absolute path; no entry is created.

    Raises:
        DemoFailure: The root exists, the path is ambiguous, or a parent is not physical.
    """

    text = str(path)

    if ".." in path.parts or len(text.encode("utf-8")) > 4096 or any(
        ord(character) < 32 or ord(character) == 127 for character in text
    ):
        raise DemoFailure("configuration", 2)

    root = path.absolute()

    for parent in (*reversed(root.parent.parents), root.parent):
        metadata = StoragePathInfo(parent)

        if metadata is None or not stat.S_ISDIR(metadata.st_mode):
            raise DemoFailure("configuration", 2)

    if StoragePathInfo(root) is not None:
        raise DemoFailure("configuration", 2)

    return root


def SaveDemoArtifact(root: Path, name: str, document: object, artifacts: list[str]) -> None:
    """Publish one fixed derived artifact using the report owner's no-clobber boundary.

    Args:
        root: Newly owned physical output directory.
        name: Fixed first-party relative filename, not operator-supplied content.
        document: Detached strict JSON metadata from actual commands or owning stores.
        artifacts: Invocation-local list of confirmed published material paths.

    Raises:
        ReportFailure: Publication fails, retaining its actual confirmed publication status.
    """

    payload = (json.dumps(document, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")

    try:
        PublishReport(root / name, payload)

    except ReportFailure as error:
        if error.published:
            artifacts.append(name)

        raise

    artifacts.append(name)
