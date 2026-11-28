# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal offline verification of Docker-save layers and visible ordinary file suppliers."""

from __future__ import annotations

import hashlib
import re
import tarfile
from bisect import bisect_left
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from fuzzy1337.artifact_inputs import ArtifactName
from fuzzy1337.local_image_archive import JsonDocument, LocalImageArchivePin
from fuzzy1337.local_image_reference import LOCAL_IMAGE_ARCHIVE_BYTES, ImageConfigId

__all__ = (
    "IMAGE_LAYER_ENTRY_LIMIT",
    "IMAGE_LAYER_LIMIT",
    "ImageFilePath",
    "ImageFileSupplier",
    "VerifiedImageLayers",
    "VerifyImageLayers",
)

IMAGE_LAYER_LIMIT = 256
IMAGE_LAYER_ENTRY_LIMIT = 65_536
_ARCHIVE_MEMBER_LIMIT = 1024
_MANIFEST_BYTES = 64 * 1024
_CONFIG_BYTES = 1024 * 1024
_PATH_BYTES = 4095
_PATH_SEGMENT_BYTES = 255
_UNSUPPORTED_PATH_CHAR = re.compile(r"[\\\x00-\x1f\x7f-\x9f]")
_WHITEOUT_PREFIX = ".wh."
_OPAQUE_MARKER = ".wh..wh..opq"
_TAR_BLOCK_BYTES = 512
_TAR_END_BLOCK = bytes(_TAR_BLOCK_BYTES)


@dataclass(frozen=True, slots=True)
class ImageFileSupplier:
    """Original zero-based layer and tar member coordinates for a visible ordinary file."""

    layerOrdinal: int
    diffId: str
    memberIndex: int


@dataclass(frozen=True, slots=True)
class VerifiedImageLayers:
    """Base-to-top verified DiffIDs and ordinary file suppliers keyed by canonical path."""

    diffIds: tuple[str, ...]
    files: Mapping[str, ImageFileSupplier]


@dataclass(frozen=True, slots=True)
class TarMember:
    """One original ordinary tar member with an already verified byte range."""

    name: str
    isDirectory: bool
    dataOffset: int
    size: int


@dataclass(frozen=True, slots=True)
class LayerChanges:
    """One validated layer's original paths, file coordinates and lower-namespace removals."""

    paths: set[str]
    writes: dict[str, int]
    removedPaths: set[str]
    opaqueDirectories: set[str]


def CanonicalPath(value: object) -> str:
    """Check an exact bounded relative POSIX path without rewriting it.

    Args:
        value: Candidate image-relative path in the archive or retained source.

    Returns:
        The unchanged UTF-8 path with safe, nonempty components.

    Raises:
        ValueError: The path is unsafe, noncanonical or unsupported.
    """

    if type(value) is not str or not 0 < len(value) <= _PATH_BYTES or (
        _UNSUPPORTED_PATH_CHAR.search(value) is not None
    ):
        raise ValueError("image path requires bounded relative POSIX text")

    try:
        if len(value.encode("utf-8")) > _PATH_BYTES or any(
            not part or part in (".", "..") or len(part.encode("utf-8")) > _PATH_SEGMENT_BYTES
            for part in value.split("/")
        ):
            raise ValueError("image path contains an unsupported relative component")

    except UnicodeEncodeError as error:
        raise ValueError("image path requires valid UTF-8 text") from error

    return value


def ImageFilePath(value: object) -> str:
    """Accept exact source paths eligible for an ordinary archive file lookup.

    Args:
        value: Original source or query path, without inferred normalization.

    Returns:
        The unchanged, case-sensitive image-relative path.

    Raises:
        ValueError: The path is noncanonical, unsafe or reserved for whiteout control.
    """

    path = CanonicalPath(value)

    if path.startswith(_WHITEOUT_PREFIX) or "/.wh." in path:
        raise ValueError("image file path contains a reserved whiteout component")

    return path


def TarMemberName(header: bytes, isDirectory: bool) -> str:
    """Preserve original path spelling until the profile checks canonical aliases.

    Args:
        header: One checksum-validated block with ordinary tar fields.
        isDirectory: Whether one conventional directory trailing slash is permitted.

    Returns:
        The UTF-8 name, including any USTAR prefix, with a single directory slash removed.

    Raises:
        ValueError: The header format or its name fields are unsupported.
    """

    formatSignature = header[257:265]

    if formatSignature not in (tarfile.POSIX_MAGIC, tarfile.GNU_MAGIC, b"\0" * 8):
        raise ValueError("image tar has an unsupported original header format")

    name, _, namePadding = header[:100].partition(b"\0")
    prefix, _, prefixPadding = header[345:500].partition(b"\0")

    if not name or any(namePadding) or any(prefixPadding) or (
        prefix and formatSignature != tarfile.POSIX_MAGIC
    ):
        raise ValueError("image tar has a noncanonical name field")

    rawName = (prefix + b"/" + name if prefix else name).decode("utf-8")

    return rawName.removesuffix("/") if isDirectory else rawName


def TarMembers(raw: memoryview, maximumEntries: int) -> Iterator[TarMember]:
    """Walk physical ordinary headers without extraction or resolving tar extensions.

    Args:
        raw: Complete uncompressed, read-only tar bytes.
        maximumEntries: Inclusive ceiling for physical ordinary member records.

    Yields:
        One original ordinary member in physical order.

    Raises:
        ValueError: The tar is incomplete, corrupt, uses unsupported records or exceeds its budget.
    """

    if len(raw) % _TAR_BLOCK_BYTES or len(raw) < 2 * _TAR_BLOCK_BYTES:
        raise ValueError("image tar requires complete uncompressed records")

    offset = 0
    entryCount = 0

    while offset < len(raw):
        dataOffset = offset + _TAR_BLOCK_BYTES
        header = bytes(raw[offset:dataOffset])

        if header == _TAR_END_BLOCK:
            if len(raw) - offset < 2 * _TAR_BLOCK_BYTES or any(raw[dataOffset:]):
                raise ValueError("image tar requires a complete zero-terminated original")

            return

        if entryCount >= maximumEntries:
            raise ValueError("image tar exceeds its entry quota")

        try:
            member = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
            isDirectory = member.type == tarfile.DIRTYPE
            name = TarMemberName(header, isDirectory)

        except (tarfile.TarError, UnicodeError, OverflowError) as error:
            raise ValueError("image tar has an invalid original header") from error

        if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE) or (
            member.size < 0 or (isDirectory and member.size != 0) or any(header[157:257])
        ):
            raise ValueError("image tar requires ordinary file and directory records")

        endOffset = dataOffset + member.size
        offset = endOffset + (-member.size % _TAR_BLOCK_BYTES)

        if offset > len(raw) or any(raw[endOffset:offset]):
            raise ValueError("image tar contains incomplete or invalid member data")

        entryCount += 1

        yield TarMember(name, isDirectory, dataOffset, member.size)

    raise ValueError("image tar requires a complete zero-terminated original")


def RejectFileDescendants(paths: Iterable[str], files: Iterable[str]) -> None:
    """Reject any ordinary file used as a parent within a single tar.

    Args:
        paths: All canonical paths in the tar, including control records.
        files: Canonical ordinary file paths in the same tar.

    Raises:
        ValueError: A file has a descendant record in the same tar.
    """

    sortedPaths = sorted(paths)

    for path in files:
        prefix = path + "/"
        nextIndex = bisect_left(sortedPaths, prefix)

        if nextIndex < len(sortedPaths) and sortedPaths[nextIndex].startswith(prefix):
            raise ValueError("image tar contains an ordinary file with a descendant member")


def SelectedBytes(raw: memoryview, members: Mapping[str, TarMember],
                   name: object, maximum: int) -> memoryview:
    """Select one explicit regular member and return its exact original content.

    Args:
        raw: Complete unchanged Docker-save bytes.
        members: Validated canonical outer member inventory.
        name: Explicit Docker-save member path for the selected role.
        maximum: Inclusive byte limit for that role.

    Returns:
        A view of the complete, nonempty selected member.

    Raises:
        ValueError: The selected member is missing, malformed, unsupported or oversized.
    """

    if type(name) is not str:
        raise ValueError("image tar manifest requires an explicit selected member")

    member = members.get(ArtifactName(name))

    if member is None or member.isDirectory or not 0 < member.size <= maximum:
        raise ValueError("image tar selected member is absent or unsupported")

    return raw[member.dataOffset:member.dataOffset + member.size]


def LayerBinding(raw: memoryview, members: Mapping[str, TarMember],
                  pin: LocalImageArchivePin) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Read manifest order and match the pinned original config's ordered DiffIDs.

    Args:
        raw: Complete bytes of the pinned Docker-save archive.
        members: Its validated outer member inventory.
        pin: The original archive and inspected config identity.

    Returns:
        Ordered selected tar member names and matching SHA-256 DiffIDs.

    Raises:
        ValueError: Manifest, exact config bytes or ordered layer facts cannot be bound.
    """

    manifestBytes = SelectedBytes(raw, members, "manifest.json", _MANIFEST_BYTES)
    manifest = JsonDocument(bytes(manifestBytes), _MANIFEST_BYTES)

    if type(manifest) is not list or len(manifest) != 1 or type(manifest[0]) is not dict:
        raise ValueError("image tar requires one Docker-save image manifest")

    layerNames = manifest[0].get("Layers")

    if type(layerNames) is not list or len(layerNames) > IMAGE_LAYER_LIMIT or any(
        type(layerName) is not str for layerName in layerNames
    ):
        raise ValueError("image tar manifest requires bounded explicit layer order")

    configBytes = SelectedBytes(raw, members, manifest[0].get("Config"), _CONFIG_BYTES)

    if "sha256:" + hashlib.sha256(configBytes).hexdigest() != pin.image_config_id:
        raise ValueError("image tar config differs from the original pin")

    config = JsonDocument(bytes(configBytes), _CONFIG_BYTES)
    rootfs = config.get("rootfs") if type(config) is dict else None

    if type(rootfs) is not dict or rootfs.get("type") != "layers":
        raise ValueError("image tar config requires an explicit layers rootfs")

    diffIds = rootfs.get("diff_ids")

    if type(diffIds) is not list or len(diffIds) != len(layerNames):
        raise ValueError("image tar manifest and config layer counts differ")

    try:
        orderedDiffIds = tuple(ImageConfigId(diffId) for diffId in diffIds)

    except ValueError as error:
        raise ValueError("image tar config requires exact SHA-256 layer DiffIDs") from error

    return tuple(layerNames), orderedDiffIds


def ReadLayer(raw: memoryview, maximumEntries: int) -> LayerChanges:
    """Validate a layer's plain members and canonical whiteout operations before replay.

    Args:
        raw: Complete uncompressed layer tar bytes.
        maximumEntries: Remaining original-entry budget across all selected ordinals.

    Returns:
        Checked paths and their original zero-based file member coordinates.

    Raises:
        ValueError: The tar, paths or marker instructions conflict or exceed the profile.
    """

    paths: set[str] = set()
    writes: dict[str, int] = {}
    removedPaths: set[str] = set()
    opaqueDirectories: set[str] = set()

    for memberIndex, member in enumerate(TarMembers(raw, maximumEntries)):
        path = "" if member.isDirectory and member.name == "." else (
            CanonicalPath(member.name.removeprefix("./"))
        )

        if path in paths:
            raise ValueError("image layer contains duplicate canonical paths")

        paths.add(path)
        parent, _, leaf = path.rpartition("/")

        if leaf.startswith(_WHITEOUT_PREFIX):
            if member.isDirectory or member.size != 0:
                raise ValueError("image layer whiteouts require empty ordinary files")

            if parent:
                ImageFilePath(parent)

            if leaf == _OPAQUE_MARKER:
                opaqueDirectories.add(parent)

            else:
                targetLeaf = leaf.removeprefix(_WHITEOUT_PREFIX)
                targetPath = parent + "/" + targetLeaf if parent else targetLeaf
                removedPaths.add(ImageFilePath(targetPath))

        elif path:
            ImageFilePath(path)

            if not member.isDirectory:
                writes[path] = memberIndex

    RejectFileDescendants(paths, writes)

    return LayerChanges(paths, writes, removedPaths, opaqueDirectories)


def RemoveDescendants(files: dict[str, ImageFileSupplier], prefixes: set[str]) -> None:
    """Remove disjoint sorted prefix ranges from the lower file namespace.

    Args:
        files: The accumulated lower file namespace, updated in place.
        prefixes: Canonical directory prefixes including the final slash.
    """

    if not files or not prefixes:
        return

    lowerPaths = sorted(files)
    previous = ""

    for prefix in sorted(prefixes):
        if previous and prefix.startswith(previous):
            continue

        first = bisect_left(lowerPaths, prefix)
        # "0" follows "/" and excludes all descendants regardless of their next character.
        end = bisect_left(lowerPaths, prefix[:-1] + "0", lo=first)

        for path in lowerPaths[first:end]:
            del files[path]

        previous = prefix


def ApplyLayer(files: dict[str, ImageFileSupplier], changes: LayerChanges,
                layerOrdinal: int, diffId: str) -> None:
    """Apply all lower-namespace removals before adding the current layer's writes.

    Args:
        files: The accumulated lower file namespace, updated in place.
        changes: Validated original changes independent of tar member order.
        layerOrdinal: Zero-based manifest layer ordinal.
        diffId: Verified DiffID of this exact original layer stream.
    """

    if "" in changes.opaqueDirectories:
        files.clear()

    else:
        clearedSubtrees = changes.writes.keys() | changes.removedPaths | changes.opaqueDirectories
        RemoveDescendants(files, {path + "/" for path in clearedSubtrees})

        for path in changes.removedPaths:
            files.pop(path, None)

        # Explicit and implied directories replace any lower file at their own paths.
        for path in changes.paths:
            files.pop(path, None)
            parent = path.rpartition("/")[0]

            while parent:
                files.pop(parent, None)
                parent = parent.rpartition("/")[0]

    for path, memberIndex in changes.writes.items():
        files[path] = ImageFileSupplier(layerOrdinal, diffId, memberIndex)


def VerifyImageLayers(archiveBytes: bytes, pin: LocalImageArchivePin) -> VerifiedImageLayers:
    """Bind exact original Docker-save bytes and replay visible file suppliers in memory.

    Args:
        archiveBytes: Complete retained, uncompressed Docker-save stdout.
        pin: Original descriptive archive/config identity from the completed export owner.

    Returns:
        Verified DiffIDs in base-to-top order and an immutable mapping of visible files.

    Raises:
        ValueError: Required original identities, layers, paths or bounded tar structure refuse.
    """

    if type(pin) is not LocalImageArchivePin or type(archiveBytes) is not bytes or (
        not 0 < len(archiveBytes) <= LOCAL_IMAGE_ARCHIVE_BYTES
    ):
        raise ValueError("image archive requires complete bounded bytes and an original pin")

    if len(archiveBytes) != pin.size_bytes or hashlib.sha256(archiveBytes).hexdigest() != (
        pin.archive_sha256
    ):
        raise ValueError("image archive differs from the exact original pin")

    raw = memoryview(archiveBytes)
    members: dict[str, TarMember] = {}

    for member in TarMembers(raw, _ARCHIVE_MEMBER_LIMIT):
        name = ArtifactName(member.name)

        if name in members:
            raise ValueError("image archive contains duplicate original members")

        members[name] = member

    RejectFileDescendants(
        members, (name for name, member in members.items() if not member.isDirectory),
    )
    layerNames, diffIds = LayerBinding(raw, members, pin)
    files: dict[str, ImageFileSupplier] = {}
    verifiedMembers: dict[str, tuple[str, LayerChanges]] = {}
    remainingEntries = IMAGE_LAYER_ENTRY_LIMIT

    for layerOrdinal, (name, diffId) in enumerate(zip(layerNames, diffIds, strict=True)):
        verified = verifiedMembers.get(name)

        if verified is None:
            layer = SelectedBytes(raw, members, name, LOCAL_IMAGE_ARCHIVE_BYTES)
            observedDiffId = "sha256:" + hashlib.sha256(layer).hexdigest()

            if observedDiffId != diffId:
                raise ValueError("image layer bytes differ from the ordered config DiffID")

            changes = ReadLayer(layer, remainingEntries)
            verifiedMembers[name] = (observedDiffId, changes)

        else:
            observedDiffId, changes = verified

            if observedDiffId != diffId:
                raise ValueError("image layer bytes differ from the ordered config DiffID")

        remainingEntries -= len(changes.paths)

        if remainingEntries < 0:
            raise ValueError("image tar exceeds its entry quota")

        ApplyLayer(files, changes, layerOrdinal, diffId)

    return VerifiedImageLayers(diffIds, MappingProxyType(dict(sorted(files.items()))))
