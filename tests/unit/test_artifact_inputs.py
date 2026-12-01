# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Owned selected-file capture, physical-path denial and observed snapshot invariants."""

from __future__ import annotations

import hashlib
import io
import os
import stat
from types import SimpleNamespace

import pytest

from fuzzy1337 import artifact_inputs as inputs
from fuzzy1337.artifact_inputs import (
    ArtifactFile,
)


@pytest.fixture
def selected(tmp_path):
    """Create one finite file beneath an owned physical directory."""

    root = tmp_path.resolve()
    source = root / "selected.tar"
    source.write_bytes(b"owned-selected-archive")

    return root, source


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "..",
        "../outside",
        "/absolute",
        "a\\b",
        "a:b",
        "a//b",
        "a/../b",
        "a.",
        "a ",
        "CON",
        "prn.txt",
        "a/LPT9.yaml",
        "ümlaut",
        "x" * 241,
        "/".join(["x"] * 17),
        "a\nsecret",
        "a\x00b",
    ],
    ids=[
        "empty",
        "dot",
        "parent",
        "traversal",
        "absolute",
        "backslash",
        "colon",
        "empty-component",
        "parent-component",
        "trailing-dot",
        "trailing-space",
        "device",
        "device-extension",
        "nested-device",
        "non-ascii",
        "long-name",
        "deep-path",
        "newline",
        "nul",
    ],
)
def test_PortableNamesFailClosedWithoutReads(name):
    """Unsafe names cannot become paths even when their source is selected."""

    with pytest.raises(ValueError):
        inputs.ArtifactName(name)


@pytest.mark.parametrize(
    "field,value",
    [("size_bytes", True), ("size_bytes", -1), ("sha256", "A" * 64), ("sha256", None)],
)
def test_ExactFileMetadataRejectsMalformedTypes(field, value):
    """Invalid length/hash fields cannot enter a manifest."""

    values = {"name": "image.tar", "size_bytes": 0, "sha256": "0" * 64, field: value}

    with pytest.raises(ValueError):
        ArtifactFile(**values)


def test_ChangingSourceDuringStreamingCannotProduceSnapshot(selected):
    """An owned concurrent file mutation is detected after the exact selected read."""

    _, source = selected

    class MutatingDestination:
        """Replace only this fixture's source while its read is active."""

        def Write(self, chunk):
            """Mutate the owned source at the bounded-copy callback boundary."""

            source.write_bytes(b"owned-mutation")

        write = Write

    with pytest.raises(ValueError):
        inputs.ReadArtifactFile(source, "image.tar", MutatingDestination())


def ObservedInfo(info, **changes):
    """Copy only actual observed metadata fields into a finite owned test observation."""

    fields = {
        name: getattr(info, name)
        for name in (
            "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode", "st_nlink"
        )
    }
    fields.update(changes)

    return SimpleNamespace(**fields)


@pytest.mark.parametrize("windows", [False, True], ids=["posix", "windows"])
def test_CtimeViewDifferenceIsLimitedToWindowsAndStillHashesExactBytes(
    selected, monkeypatch, windows
):
    """Creation versus change-time semantics do not remove original-path or same-method checks."""

    _, source = selected
    actualHandle = inputs.ArtifactHandleInfo

    def Handle(descriptor):
        """Expose only the documented creation/change-time API discrepancy."""

        info = actualHandle(descriptor)

        return ObservedInfo(info, st_ctime_ns=info.st_ctime_ns + 1)

    monkeypatch.setattr(inputs, "_WINDOWS_STAT_VIEWS", windows)
    monkeypatch.setattr(inputs, "ArtifactHandleInfo", Handle)

    if windows:
        record = inputs.ReadArtifactFile(source, "image.tar")

        assert record.sha256 == hashlib.sha256(source.read_bytes()).hexdigest(), (
            "Wrong bytes accepted"
        )

    else:
        with pytest.raises(ValueError):
            inputs.ReadArtifactFile(source, "image.tar")


@pytest.mark.parametrize("field", ["st_dev", "st_ino", "st_size", "st_mtime_ns"])
def test_CommonOriginalPathIdentityCannotBeNormalizedAway(selected, monkeypatch, field):
    """Different device/inode/content observations refuse even in the Windows ctime branch."""

    _, source = selected
    actualHandle = inputs.ArtifactHandleInfo

    def Handle(descriptor):
        """Alter exactly one otherwise valid opened-file observation."""

        info = actualHandle(descriptor)

        return ObservedInfo(info, **{field: getattr(info, field) + 1})

    monkeypatch.setattr(inputs, "_WINDOWS_STAT_VIEWS", True)
    monkeypatch.setattr(inputs, "ArtifactHandleInfo", Handle)
    destination = io.BytesIO()

    with pytest.raises(ValueError):
        inputs.ReadArtifactFile(source, "image.tar", destination)

    assert not destination.getvalue(), "Unbound original file bytes were copied"


@pytest.mark.parametrize("which", ["both", "witness"])
def test_WrongHandlesCannotRelabelOriginalPathAndAllDescriptorsClose(selected, monkeypatch, which):
    """A path observing A cannot accept handles for B, even when both handles agree on B."""

    root, source = selected
    other = root / "other"
    other.write_bytes(b"b" * len(source.read_bytes()))
    sourceInfo = source.stat()
    os.utime(other, ns=(sourceInfo.st_atime_ns, sourceInfo.st_mtime_ns))
    actualOpen = os.open
    opened = []

    def Open(path, *args, **options):
        """Expose owned B during selected opens while all guarded path observations remain A."""

        selectedPath = path

        if path == source:
            if which == "both" or opened:
                selectedPath = other

            descriptor = actualOpen(selectedPath, *args, **options)
            opened.append(descriptor)

            return descriptor

        return actualOpen(path, *args, **options)

    monkeypatch.setattr(inputs.os, "open", Open)
    monkeypatch.setattr(inputs, "_WINDOWS_STAT_VIEWS", True)
    destination = io.BytesIO()

    with pytest.raises(ValueError):
        inputs.ReadArtifactFile(source, "image.tar", destination)

    assert not destination.getvalue(), "Agreeing wrong handles replaced the original selected file"
    assert source.read_bytes() == b"owned-selected-archive", "The original owned path changed"

    for descriptor in opened:
        with pytest.raises(OSError):
            os.fstat(descriptor)


@pytest.mark.parametrize("field", ["st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"])
def test_FullHandleMutationChecksRemainActiveAcrossWindowsViews(selected, monkeypatch, field):
    """Every handle identity field remains checked after actual bounded bytes are read."""

    _, source = selected
    actualHandle = inputs.ArtifactHandleInfo
    changed = False

    def Handle(descriptor):
        """Expose a handle-only change after the owned copy callback."""

        info = actualHandle(descriptor)

        return ObservedInfo(info, **({field: getattr(info, field) + 1} if changed else {}))

    class Destination:
        """Advance only owned simulated metadata after one bounded copied chunk."""

        def Write(self, chunk):
            """Retain read progress without mutating any unrelated path."""

            nonlocal changed
            changed = True

        write = Write

    monkeypatch.setattr(inputs, "_WINDOWS_STAT_VIEWS", True)
    monkeypatch.setattr(inputs, "ArtifactHandleInfo", Handle)

    with pytest.raises(ValueError):
        inputs.ReadArtifactFile(source, "image.tar", Destination())

    assert changed, "The handle after-read boundary was not exercised"


@pytest.mark.parametrize("phase", [2, 3, 4], ids=["first-open", "witness-open", "after-read"])
def test_FullPathMetadataRemainsCheckedAtEveryReadBoundary(selected, monkeypatch, phase):
    """Original path change-time stays checked within its own API at all three boundaries."""

    _, source = selected
    actualPath = inputs.ArtifactPathInfo
    calls = 0

    def Info(path, **options):
        """Change only this selected path's own metadata at one deterministic boundary."""

        nonlocal calls
        info = actualPath(path, **options)

        if path == source:
            calls += 1

            if calls == phase:
                return ObservedInfo(info, st_ctime_ns=info.st_ctime_ns + 1)

        return info

    monkeypatch.setattr(inputs, "_WINDOWS_STAT_VIEWS", True)
    monkeypatch.setattr(inputs, "ArtifactPathInfo", Info)

    with pytest.raises(ValueError):
        inputs.ReadArtifactFile(source, "image.tar")

    assert calls == phase, "The selected path's requested boundary was not reached"


@pytest.mark.parametrize("mutation", ["type", "links", "zero-id", "reparse", "reparse-tag"])
def test_OpenedHandleMustRetainRegularUniqueNonReparseIdentity(selected, monkeypatch, mutation):
    """A path's earlier validation cannot validate unsafe or unavailable opened-handle metadata."""

    _, source = selected
    actualFstat = os.fstat

    with source.open("rb") as stream:
        descriptor = stream.fileno()
        info = actualFstat(descriptor)
        changes = {
            "type": {"st_mode": stat.S_IFIFO},
            "links": {"st_nlink": 2},
            "zero-id": {"st_ino": 0},
            "reparse": {"st_file_attributes": 0x400},
            "reparse-tag": {"st_reparse_tag": 1},
        }[mutation]

        def Fstat(selected_descriptor):
            """Expose an unsafe observation for only this explicit owned handle."""

            if selected_descriptor == descriptor:
                return ObservedInfo(info, **changes)

            return actualFstat(selected_descriptor)

        monkeypatch.setattr(inputs.os, "fstat", Fstat)

        with pytest.raises(ValueError):
            inputs.ArtifactHandleInfo(descriptor)


def test_ActualOpenedFileBoundIsCheckedBeforeAnyCopy(selected, monkeypatch):
    """A stale smaller path observation cannot defer an excessive actual-handle bound to reading."""

    _, source = selected
    actualHandle = inputs.ArtifactHandleInfo

    def Handle(descriptor):
        """Expose only a larger actual opened-file length."""

        return ObservedInfo(actualHandle(descriptor), st_size=inputs.MAX_ARTIFACT_FILE_BYTES + 1)

    monkeypatch.setattr(inputs, "ArtifactHandleInfo", Handle)
    destination = io.BytesIO()

    with pytest.raises(ValueError):
        inputs.ReadArtifactFile(source, "image.tar", destination)

    assert not destination.getvalue(), "An oversized opened file reached the snapshot stream"
