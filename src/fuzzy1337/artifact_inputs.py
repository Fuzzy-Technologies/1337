# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Read and verify a single operator-selected local file."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from fuzzy1337.workspace import StoragePathInfo

MAX_ARTIFACT_FILE_BYTES = 512 * 1024 * 1024
_CHUNK_BYTES = 64 * 1024
_WINDOWS_STAT_VIEWS = os.name == "nt"
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", re.IGNORECASE)


def ArtifactName(value: str) -> str:
    """Validate a finite portable relative name without filesystem inference.

    Args:
        value: ASCII portable relative name, at most 240 characters and 16 segments.

    Returns:
        The unchanged validated name; unsafe input raises ValueError.
    """

    if not isinstance(value, str) or len(value) > 240:
        raise ValueError("artifact name must be bounded portable relative text")

    parts = value.split("/")

    if not 1 <= len(parts) <= 16 or any(
        not _SEGMENT.fullmatch(part) or part.endswith(".") or _DEVICE.fullmatch(part)
        for part in parts
    ):
        raise ValueError("artifact name contains an unsafe or reserved path segment")

    return value


def PhysicalIdentity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    """Bind observed physical identity and mutation timestamps, without hostile-writer proof.

    Args:
        info: Non-following or opened-file metadata from an explicitly selected path.

    Returns:
        Device, inode, length and nanosecond modification/change timestamps.
    """

    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def ArtifactPathInfo(path: Path, *, directory: bool = False) -> os.stat_result:
    """Reject observed linked ancestors and require the selected owned physical type.

    Args:
        path: Explicit absolute physical selection, without traversal or linked ancestors.
        directory: Require an owned directory rather than a singly linked regular file.

    Returns:
        Non-following selected metadata; observed unsafe or missing paths raise ValueError.
    """

    if not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts:
        raise ValueError("artifact physical paths must be absolute without traversal")

    for ancestor in reversed(path.parents):
        info = StoragePathInfo(ancestor)

        if info is None or not stat.S_ISDIR(info.st_mode):
            raise ValueError("artifact ancestors must be existing physical directories")

    info = StoragePathInfo(path)

    if info is None:
        raise ValueError("selected artifact path does not exist")

    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("artifact partition must be a physical directory")

    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("selected artifact must be a singly linked regular file")

    return info


@dataclass(frozen=True, slots=True)
class ArtifactFile:
    """Exact selected-byte identity; an archive SHA is not an OCI digest."""

    name: str
    size_bytes: int
    sha256: str

    def __post_init__(self) -> None:
        """Validate finite canonical manifest file metadata."""

        ArtifactName(self.name)

        if (
            isinstance(self.size_bytes, bool)
            or not isinstance(self.size_bytes, int)
            or not 0 <= self.size_bytes <= MAX_ARTIFACT_FILE_BYTES
        ):
            raise ValueError("artifact file size exceeds the selected-file bound")

        if not isinstance(self.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise ValueError("artifact file digest must be canonical SHA-256")


def ReadArtifactFile(
    path: Path,
    name: str,
    destination: BinaryIO | None = None,
    *,
    max_bytes: int = MAX_ARTIFACT_FILE_BYTES,
) -> ArtifactFile:
    """Bound selected bytes with original-path binding and independent path/handle stability.

    Args:
        path: Explicit read-authorized singly linked physical file.
        name: Portable manifest name for exactly those selected bytes.
        destination: Optional owned snapshot stream receiving only bounded bytes.
        max_bytes: Remaining aggregate budget, additionally limited to 512 MiB per file.

    Returns:
        Exact name/length/SHA record; changed or oversized input raises ValueError.
    """

    before = ArtifactPathInfo(path)

    limit = min(MAX_ARTIFACT_FILE_BYTES, max_bytes)

    if before.st_ino == 0:
        raise ValueError("selected artifact requires an observable physical file identity")

    if before.st_size > limit:
        raise ValueError("selected artifact file is oversized")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    size = 0

    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = ArtifactHandleInfo(stream.fileno())

        if opened.st_size > limit:
            raise ValueError("opened artifact file is oversized")

        if not MatchesArtifactReadIdentity(before, opened):
            raise ValueError("selected artifact identity changed before reading")

        if PhysicalIdentity(ArtifactPathInfo(path)) != PhysicalIdentity(before):
            raise ValueError("selected artifact path changed before reading")

        with os.fdopen(os.open(path, flags), "rb") as witness:
            if (
                PhysicalIdentity(ArtifactHandleInfo(witness.fileno())) != PhysicalIdentity(opened)
                or PhysicalIdentity(ArtifactPathInfo(path)) != PhysicalIdentity(before)
            ):
                raise ValueError("selected artifact handle does not bind the guarded path")

            while chunk := stream.read(_CHUNK_BYTES):
                size += len(chunk)

                if size > limit:
                    raise ValueError("selected artifact grew beyond its bound")

                digest.update(chunk)

                if destination is not None:
                    destination.write(chunk)

            if PhysicalIdentity(ArtifactHandleInfo(stream.fileno())) != PhysicalIdentity(opened):
                raise ValueError("selected artifact changed while reading")

    if (
        PhysicalIdentity(ArtifactPathInfo(path)) != PhysicalIdentity(before)
        or size != before.st_size
    ):
        raise ValueError("selected artifact changed after reading")

    return ArtifactFile(name, size, digest.hexdigest())


def ArtifactHandleInfo(descriptor: int) -> os.stat_result:
    """Validate opened file metadata before accepting bytes or another handle's identity.

    Args:
        descriptor: Owned read-only descriptor returned by opening the guarded selected path.

    Returns:
        Full native handle metadata; unsupported identity/type/link/reparse raises ValueError.
    """

    info = os.fstat(descriptor)

    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_ino == 0
        or getattr(info, "st_file_attributes", 0) & 0x400
        or getattr(info, "st_reparse_tag", 0)
    ):
        raise ValueError("opened artifact requires a physical singly linked regular file identity")

    return info


def MatchesArtifactReadIdentity(path_info: os.stat_result, handle_info: os.stat_result) -> bool:
    """Bind an opened file to the original guarded path without lossy platform ID conversion.

    Args:
        path_info: Original non-following path observation with nonzero file identity.
        handle_info: Original regular singly linked owned-handle observation.

    Returns:
        Equal device, inode, size and mtime; non-Windows also requires equal ctime.
        Windows ctime differs across APIs, so each API's full five fields is checked separately.
    """

    pathIdentity = PhysicalIdentity(path_info)
    handleIdentity = PhysicalIdentity(handle_info)

    return pathIdentity[:4] == handleIdentity[:4] and (
        _WINDOWS_STAT_VIEWS or pathIdentity[4] == handleIdentity[4]
    )
