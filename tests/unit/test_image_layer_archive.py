# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise offline image layer verification with independent inert original tar bytes."""

from __future__ import annotations

import builtins
import gzip
import hashlib
import io
import json
import tarfile
from collections.abc import Iterable

import pytest

from fuzzy1337 import image_layer_archive
from fuzzy1337.image_layer_archive import (
    IMAGE_LAYER_ENTRY_LIMIT,
    IMAGE_LAYER_LIMIT,
    ImageFilePath,
    ImageFileSupplier,
    VerifyImageLayers,
)
from fuzzy1337.local_image_archive import LocalImageArchivePin, VerifyDockerSave

Entry = tuple[str, bytes, bytes]


def TarBytes(entries: Iterable[Entry], formatType: int = tarfile.USTAR_FORMAT) -> bytes:
    """Construct an ordinary original tar with synthetic, explicitly ordered entries.

    Args:
        entries: Physical member names, original data and tar type flags.
        formatType: Standard-library format used by the fixture writer.

    Returns:
        Independent complete tar bytes.
    """

    output = io.BytesIO()

    with tarfile.open(fileobj=output, mode="w", format=formatType) as archive:
        for path, data, kind in entries:
            member = tarfile.TarInfo(path)
            member.type = kind
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

    return output.getvalue()


def DiffId(content: bytes) -> str:
    """Calculate the fixture stream's SHA-256 identity independently of production.

    Args:
        content: Exact original tar or config bytes.

    Returns:
        Algorithm-prefixed lowercase SHA-256 digest.
    """

    return "sha256:" + hashlib.sha256(content).hexdigest()


def Archive(layers: tuple[tuple[str, bytes], ...], *,
            layerNames: tuple[str, ...] | None = None,
            configDiffIds: tuple[str, ...] | None = None,
            config: bytes | None = None, manifest: bytes | None = None,
            extra: tuple[Entry, ...] = ()) -> tuple[bytes, LocalImageArchivePin]:
    """Hand-author Docker-save metadata around separately supplied layer tar bytes.

    Args:
        layers: Named ordinary outer members in independent physical order.
        layerNames: Explicit manifest order, defaulting to the physical order.
        configDiffIds: Independent claimed order, defaulting to hashes of the supplied streams.
        config: Optional exact config bytes for contradictory or malformed fixtures.
        manifest: Optional exact manifest bytes for malformed or alternate shapes.
        extra: Additional physical members preceding the configuration.

    Returns:
        Exact outer archive and its independent archive/config pin.
    """

    if layerNames is None:
        layerNames = tuple(name for name, _ in layers)

    if configDiffIds is None:
        originalLayers = dict(layers)
        configDiffIds = tuple(DiffId(originalLayers[name]) for name in layerNames)

    if config is None:
        config = json.dumps({
            "os": "linux", "rootfs": {"type": "layers", "diff_ids": configDiffIds},
            "history": [{"created_by": "irrelevant"}],
        }).encode()

    if manifest is None:
        manifest = json.dumps([{
            "Config": "config.json", "Layers": layerNames, "RepoTags": ["example:owned"],
        }]).encode()

    tar = TarBytes((
        *((name, data, tarfile.REGTYPE) for name, data in layers),
        ("manifest.json", manifest, tarfile.REGTYPE),
        *extra,
        ("config.json", config, tarfile.REGTYPE),
    ))

    return tar, LocalImageArchivePin(DiffId(config), hashlib.sha256(tar).hexdigest(), len(tar))


def test_ManifestOrderAndOriginalFileCoordinatesSurviveIndependentArchiveOrder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Combine two inert layers through the actual export owner without filesystem I/O.

    Args:
        monkeypatch: Scoped guard against filesystem path reading or tar extraction.
    """

    def Forbidden(*arguments: object, **options: object) -> None:
        """Fail any filesystem or extract operation in the archive projection.

        Args:
            arguments: Attempted positional I/O arguments.
            options: Attempted keyword I/O arguments.

        Raises:
            AssertionError: Any guarded operation is attempted.
        """

        raise AssertionError("layer verification must stay in the retained bytes")

    base = TarBytes((
        (".", b"", tarfile.DIRTYPE),
        ("app/base", b"base only", tarfile.REGTYPE),
        ("app/shared", b"base value", tarfile.REGTYPE),
    ))
    top = TarBytes((
        ("./app/", b"", tarfile.DIRTYPE),
        ("./app/shared", b"top value", tarfile.REGTYPE),
    ))
    raw, originalPin = Archive((("top.tar", top), ("base.tar", base)),
                               layerNames=("base.tar", "top.tar"))
    ownerPin = VerifyDockerSave(raw, originalPin.image_config_id)

    with monkeypatch.context() as guarded:
        guarded.setattr(builtins, "open", Forbidden)
        guarded.setattr(tarfile.TarFile, "extract", Forbidden)
        guarded.setattr(tarfile.TarFile, "extractall", Forbidden)
        guarded.setattr(tarfile.TarFile, "extractfile", Forbidden)
        verified = VerifyImageLayers(raw, ownerPin)

    assert verified.diffIds == (DiffId(base), DiffId(top)), "Manifest order must win"
    assert list(verified.files.items()) == [
        ("app/base", ImageFileSupplier(0, DiffId(base), 1)),
        ("app/shared", ImageFileSupplier(1, DiffId(top), 1)),
    ], "Suppliers must retain the original member coordinates"
    assert ownerPin == originalPin, "Projection fixtures must bind the actual export owner pin"
    assert VerifyImageLayers(raw, ownerPin) == verified, "Identical originals must replay equally"

    with pytest.raises(TypeError):
        verified.files["new"] = ImageFileSupplier(0, DiffId(base), 0)


def test_WhiteoutsAndOpacityClearOnlyTheLowerNamespace() -> None:
    """Late control members hide matching lower entries without removing same-layer writes."""

    base = TarBytes((
        ("app/old", b"a", tarfile.REGTYPE),
        ("app/old2", b"similar prefix", tarfile.REGTYPE),
        ("app/data/hidden", b"b", tarfile.REGTYPE),
        ("app/data/nested/hidden", b"c", tarfile.REGTYPE),
        ("app/data0/sibling", b"d", tarfile.REGTYPE),
        ("deleted/child", b"e", tarfile.REGTYPE),
        ("replaced", b"f", tarfile.REGTYPE),
    ))
    top = TarBytes((
        ("app/data/current", b"visible", tarfile.REGTYPE),
        ("replaced/child", b"visible", tarfile.REGTYPE),
        ("app/.wh.old", b"", tarfile.REGTYPE),
        ("app/data/.wh..wh..opq", b"", tarfile.REGTYPE),
        (".wh.deleted", b"", tarfile.REGTYPE),
        ("app/data/.wh.nested", b"", tarfile.REGTYPE),
        ("app/old", b"same-layer rewrite", tarfile.REGTYPE),
    ))
    raw, pin = Archive((("base", base), ("top", top)))

    assert VerifyImageLayers(raw, pin).files == {
        "app/data/current": ImageFileSupplier(1, DiffId(top), 0),
        "app/data0/sibling": ImageFileSupplier(0, DiffId(base), 4),
        "app/old": ImageFileSupplier(1, DiffId(top), 6),
        "app/old2": ImageFileSupplier(0, DiffId(base), 1),
        "replaced/child": ImageFileSupplier(1, DiffId(top), 1),
    }, "Nested controls must hide lower data and retain literal siblings and same-layer writes"


def test_RootOpacityRetainsOnlyCurrentWrites() -> None:
    """An opaque root deletes every prior path even if its physical marker is last."""

    base = TarBytes((("prior", b"prior", tarfile.REGTYPE),))
    top = TarBytes((
        ("path/current", b"current", tarfile.REGTYPE),
        (".wh..wh..opq", b"", tarfile.REGTYPE),
    ))
    raw, pin = Archive((("base", base), ("top", top)))

    assert VerifyImageLayers(raw, pin).files == {
        "path/current": ImageFileSupplier(1, DiffId(top), 0),
    }, "An opaque root must clear only prior layers"


def test_DirectoryReplacementCannotRevealThePreviousSubtree() -> None:
    """A file hides lower descendants permanently, including after a later directory write."""

    base = TarBytes((
        ("app/a.txt", b"a", tarfile.REGTYPE),
        ("app/sub/b.txt", b"b", tarfile.REGTYPE),
        ("app.hidden", b"sibling", tarfile.REGTYPE),
    ))
    middle = TarBytes((("app", b"file", tarfile.REGTYPE),))
    top = TarBytes((
        ("app/", b"", tarfile.DIRTYPE),
        ("app/a.txt", b"explicit replacement", tarfile.REGTYPE),
    ))
    raw, pin = Archive((("base", base), ("middle", middle)))

    assert VerifyImageLayers(raw, pin).files == {
        "app": ImageFileSupplier(1, DiffId(middle), 0),
        "app.hidden": ImageFileSupplier(0, DiffId(base), 2),
    }, "An ordinary file replacement must erase the earlier directory subtree"

    raw, pin = Archive((("base", base), ("middle", middle), ("top", top)))

    assert VerifyImageLayers(raw, pin).files == {
        "app/a.txt": ImageFileSupplier(2, DiffId(top), 1),
        "app.hidden": ImageFileSupplier(0, DiffId(base), 2),
    }, "A later directory must expose only explicitly written descendants"


def test_RepeatedDiffIdsKeepEachOrdinalAndTheLastFileSupplier() -> None:
    """A repeated original stream supplies independent ordinals even with the same member name."""

    layer = TarBytes((("retained", b"same bytes", tarfile.REGTYPE),))
    raw, pin = Archive((("repeated", layer),), layerNames=("repeated", "repeated", "repeated"))
    verified = VerifyImageLayers(raw, pin)

    assert verified.diffIds == (DiffId(layer), DiffId(layer), DiffId(layer)), (
        "Repeated original DiffIDs must retain all their manifest ordinals"
    )
    assert verified.files == {"retained": ImageFileSupplier(2, DiffId(layer), 0)}, (
        "The final repeated layer must supply its own ordinal"
    )


def test_EmptyLayerOrderAndOrdinaryEmptyLayerRemainDistinct() -> None:
    """Accept a zero-layer selected image and a separate image with one empty original tar."""

    bareRaw, barePin = Archive(())
    empty = TarBytes(())
    layeredRaw, layeredPin = Archive((("empty", empty),))
    bare = VerifyImageLayers(bareRaw, barePin)
    layered = VerifyImageLayers(layeredRaw, layeredPin)

    assert bare.diffIds == () and bare.files == {}, "A bare image must have no layer coordinates"
    assert layered.diffIds == (DiffId(empty),) and layered.files == {}, (
        "A layer without files still has its own complete tar DiffID"
    )


@pytest.mark.parametrize("entries", [
    (("app", b"", tarfile.REGTYPE), ("app/a", b"", tarfile.REGTYPE)),
    (("app/a", b"", tarfile.REGTYPE), ("app", b"", tarfile.REGTYPE)),
    (("app", b"", tarfile.REGTYPE), ("app/.wh.a", b"", tarfile.REGTYPE)),
    (("app", b"", tarfile.REGTYPE), ("./app", b"", tarfile.REGTYPE)),
    (("app", b"", tarfile.DIRTYPE), ("app/", b"", tarfile.DIRTYPE)),
    ((".", b"", tarfile.DIRTYPE), ("./", b"", tarfile.DIRTYPE)),
    (("app", b"", tarfile.DIRTYPE), ("app", b"", tarfile.REGTYPE)),
    (("app//entry", b"", tarfile.REGTYPE),),
    (("app//", b"", tarfile.DIRTYPE),),
    (("././app", b"", tarfile.REGTYPE),),
    (("/app", b"", tarfile.REGTYPE),),
    (("app/../next", b"", tarfile.REGTYPE),),
    (("app\\alt", b"", tarfile.REGTYPE),),
    (("app\nname", b"", tarfile.REGTYPE),),
    (("app\x00suffix", b"", tarfile.REGTYPE),),
    (("", b"", tarfile.REGTYPE),),
    (("app/.wh.name", b"content", tarfile.REGTYPE),),
    (("app/.wh.name", b"", tarfile.DIRTYPE),),
    (("app/.wh..", b"", tarfile.REGTYPE),),
    (("app/.wh.", b"", tarfile.REGTYPE),),
    (("app/.wh..wh..plnk", b"", tarfile.REGTYPE),),
    (("app/.wh.reserved/file", b"", tarfile.REGTYPE),),
    (("app/.wh.reserved/.wh..wh..opq", b"", tarfile.REGTYPE),),
    (("link", b"", tarfile.SYMTYPE),),
    (("device", b"", tarfile.CHRTYPE),),
    (("fifo", b"", tarfile.FIFOTYPE),),
    (("sparse", b"", tarfile.GNUTYPE_SPARSE),),
])
def test_UnsafeOrConflictingLayerMembersRefuseAtomically(entries: tuple[Entry, ...]) -> None:
    """Refuse invalid synthetic paths, control members and tar record kinds.

    Args:
        entries: Inert original records carrying one unsupported layer structure.
    """

    raw, pin = Archive((("invalid", TarBytes(entries)),))

    with pytest.raises(ValueError):
        VerifyImageLayers(raw, pin)


@pytest.mark.parametrize("fault", [
    "compressed", "truncated", "single-end-block", "missing-end", "bad-checksum",
    "nonzero-padding", "after-eof", "pax", "gnu-extended",
])
def test_LayerRequiresCompleteOrdinaryTarRecords(fault: str) -> None:
    """Fail the profile even when the config correctly hashes an unsupported stream.

    Args:
        fault: One malformed, compressed or extended original layer stream.
    """

    base = TarBytes((("file", b"x", tarfile.REGTYPE),))
    variants = {
        "compressed": gzip.compress(base, mtime=0),
        "truncated": base[:-1],
        "single-end-block": base[:1536],
        "missing-end": base[:1024],
        "bad-checksum": b"F" + base[1:],
        "nonzero-padding": base[:513] + b"x" + base[514:],
        "after-eof": base + b"x" * 512,
        "pax": TarBytes((("a" * 101, b"", tarfile.REGTYPE),), tarfile.PAX_FORMAT),
        "gnu-extended": TarBytes((("a" * 101, b"", tarfile.REGTYPE),), tarfile.GNU_FORMAT),
    }
    raw, pin = Archive((("invalid", variants[fault]),))

    with pytest.raises(ValueError):
        VerifyImageLayers(raw, pin)


def test_UstarPrefixAndUnchangedLiteralFilePathAreSupported() -> None:
    """Interpret ordinary USTAR prefix and UTF-8 fields without changing literal spaces or case."""

    path = "directory-" * 11 + "/ MiXeD-é "
    layer = TarBytes(((path, b"content", tarfile.REGTYPE),))
    raw, pin = Archive((("layer", layer),))

    assert ImageFilePath(path) == path, "Literal case and spaces must survive source path checks"
    assert VerifyImageLayers(raw, pin).files == {path: ImageFileSupplier(0, DiffId(layer), 0)}, (
        "USTAR prefix fields must reconstruct the exact original file path"
    )

    unsupported = bytearray(layer)
    unsupported[263:265] = b"01"
    checksum = sum(unsupported[:148]) + 8 * ord(" ") + sum(unsupported[156:512])
    unsupported[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    raw, pin = Archive((("layer", bytes(unsupported)),))

    with pytest.raises(ValueError, match="unsupported original header format"):
        VerifyImageLayers(raw, pin)


@pytest.mark.parametrize("path", [
    None, 12, "", ".", "..", "/file", "./file", "app/", "app//file", "app/../file",
    "app/./file", "app\\file", "app\x7fname", "app\x85name", "app/\ud800",
    "app/.wh.control", "a" * 256, "é" * 128, ("a" * 255 + "/") * 17 + "x",
])
def test_SelectedFilePathsRequireAnExactEligibleNamespace(path: object) -> None:
    """Give callers a bounded canonical path predicate without raw text in diagnostics.

    Args:
        path: Unsupported original requested or source path.
    """

    with pytest.raises(ValueError):
        ImageFilePath(path)


def test_PathByteLimitsAreInclusive() -> None:
    """Accept a 4,095-byte canonical query with each component at most 255 bytes."""

    path = "/".join(("a" * 255,) * 16)

    assert len(path.encode()) == 4095 and ImageFilePath(path) == path, (
        "A canonical path at its inclusive byte ceiling must be accepted"
    )
    assert ImageFilePath(" ") == " ", "A literal space is a valid file name"


def test_ArchiveHashLengthAndConfigRemainIndependent(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject changed original pin facts and bind the complete export including its padding.

    Args:
        monkeypatch: Scope an equivalent small archive byte limit for the boundary check.
    """

    raw, pin = Archive(())
    changedConfig = LocalImageArchivePin(DiffId(b"other"), pin.archive_sha256, pin.size_bytes)
    wrongLength = LocalImageArchivePin(pin.image_config_id, pin.archive_sha256, len(raw) + 1)
    wrongHash = LocalImageArchivePin(pin.image_config_id, "a" * 64, pin.size_bytes)

    with pytest.raises(ValueError, match="original pin"):
        VerifyImageLayers(raw, wrongLength)

    with pytest.raises(ValueError, match="original pin"):
        VerifyImageLayers(raw, wrongHash)

    with pytest.raises(ValueError, match="config differs"):
        VerifyImageLayers(raw, changedConfig)

    with pytest.raises(ValueError, match="original pin"):
        VerifyImageLayers(raw + bytes(512), pin)

    monkeypatch.setattr(image_layer_archive, "LOCAL_IMAGE_ARCHIVE_BYTES", len(raw))
    assert VerifyImageLayers(raw, pin).diffIds == (), "An archive exactly at its byte cap is valid"
    monkeypatch.setattr(image_layer_archive, "LOCAL_IMAGE_ARCHIVE_BYTES", len(raw) - 1)

    with pytest.raises(ValueError, match="bounded bytes"):
        VerifyImageLayers(raw, pin)


@pytest.mark.parametrize(("manifest", "config", "match"), [
    (b"[]", b"{}", "one Docker-save image manifest"),
    (b"[{},{}]", b"{}", "one Docker-save image manifest"),
    (b'[{"Config":"config.json","Config":"config.json"}]', b"{}", "original JSON"),
    (b'[{"Config":"config.json"}]', b"{}", "explicit layer order"),
    (b'[{"Config":"config.json","Layers":[5]}]', b"{}", "explicit layer order"),
    (b'[{"Config":"config.json","Layers":[]}]', b"{}", "explicit layers rootfs"),
    (b'[{"Config":"missing","Layers":[]}]', b"{}", "selected member"),
    (b'[{"Config":42,"Layers":[]}]', b"{}", "explicit selected member"),
    (None, b'{"rootfs":{"type":"layers","diff_ids":["short"]}}', "layer counts differ"),
    (b'[{"Config":"config.json","Layers":["x"]}]',
     b'{"rootfs":{"type":"layers","diff_ids":["short"]}}', "exact SHA-256"),
    (None, b'{"rootfs":{"type":"layers","type":"layers","diff_ids":[]}}', "original JSON"),
])
def test_DockerSaveManifestAndConfigRefuseContradictoryBindings(
    manifest: bytes | None, config: bytes, match: str,
) -> None:
    """Use exact original Docker-save manifest and config fields for required binding.

    Args:
        manifest: Optional exact original manifest data for the contradiction.
        config: Exact original configuration carrying the independent rootfs claim.
        match: Bounded expected failure diagnostic.
    """

    raw, pin = Archive((), manifest=manifest, config=config)

    with pytest.raises(ValueError, match=match):
        VerifyImageLayers(raw, pin)


@pytest.mark.parametrize("fault", ["swapped", "tampered", "repeated-order", "absent", "directory"])
def test_LayerBindingUsesCompleteTarDiffIdsInManifestOrder(fault: str) -> None:
    """A structurally valid outer archive cannot substitute its claimed layer stream.

    Args:
        fault: The contradiction between exact members and original ordered DiffID claims.
    """

    base = TarBytes((("base", b"a", tarfile.REGTYPE),))
    top = TarBytes((("top", b"b", tarfile.REGTYPE),))
    members: tuple[tuple[str, bytes], ...] = (("base", base), ("top", top))
    selected = ("base", "top")
    extra: tuple[Entry, ...] = ()
    expected = "ordered config DiffID"

    if fault == "swapped":
        selected = ("top", "base")

    elif fault == "tampered":
        members = (("base", base + bytes(512)), ("top", top))

    elif fault == "repeated-order":
        selected = ("base", "base")

    else:
        selected = ("base", "missing")
        expected = "selected member"

        if fault == "directory":
            extra = (("missing", b"", tarfile.DIRTYPE),)

    raw, pin = Archive(members, layerNames=selected, configDiffIds=(DiffId(base), DiffId(top)),
                       extra=extra)

    with pytest.raises(ValueError, match=expected):
        VerifyImageLayers(raw, pin)


@pytest.mark.parametrize("extra", [
    (("manifest.json", b"{}", tarfile.REGTYPE),),
    (("config.json/nested", b"", tarfile.REGTYPE),),
    (("outer//alias", b"", tarfile.REGTYPE),),
])
def test_OriginalDockerSaveRejectsConflictingOuterMembers(extra: tuple[Entry, ...]) -> None:
    """Refuse outer path conflicts even when the original pin matches the archive bytes.

    Args:
        extra: Conflicting ordinary outer records.
    """

    raw, pin = Archive((), extra=extra)

    with pytest.raises(ValueError):
        VerifyImageLayers(raw, pin)


def test_LayerAndEntryQuotasAccountForEveryRepeatedManifestOccurrence() -> None:
    """Exercise the exact inclusive 256-layer and 65,536-entry boundaries with compact bytes."""

    perLayer = IMAGE_LAYER_ENTRY_LIMIT // IMAGE_LAYER_LIMIT
    layer = TarBytes((f"file{index}", b"", tarfile.REGTYPE) for index in range(perLayer))
    raw, pin = Archive((("same", layer),), layerNames=("same",) * IMAGE_LAYER_LIMIT)
    verified = VerifyImageLayers(raw, pin)

    assert len(verified.diffIds) == 256 and len(verified.files) == 256, (
        "The exact maximum total entries across repeated ordinals must succeed"
    )
    assert verified.files["file255"] == ImageFileSupplier(255, DiffId(layer), 255), (
        "The final layer and file coordinates must survive at the inclusive limits"
    )

    raw, pin = Archive((("same", layer),), layerNames=("same",) * (IMAGE_LAYER_LIMIT + 1))

    with pytest.raises(ValueError, match="explicit layer order"):
        VerifyImageLayers(raw, pin)

    extraEntry = TarBytes(
        (f"file{index}", b"", tarfile.REGTYPE) for index in range(perLayer + 1)
    )
    raw, pin = Archive((("same", extraEntry),), layerNames=("same",) * IMAGE_LAYER_LIMIT)

    with pytest.raises(ValueError, match="entry quota"):
        VerifyImageLayers(raw, pin)


def test_DistinctLayerEntryQuotaFailsWhileReadingTheFirstExcessRecord(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Count ordinary directories and whiteout markers against the same entry budget.

    Args:
        monkeypatch: Scope a lowered entry bound to observe the uncached refusal path.
    """

    base = TarBytes((("prior", b"", tarfile.REGTYPE),))
    top = TarBytes((("dir", b"", tarfile.DIRTYPE), (".wh.prior", b"", tarfile.REGTYPE)))
    raw, pin = Archive((("base", base), ("top", top)))
    monkeypatch.setattr(image_layer_archive, "IMAGE_LAYER_ENTRY_LIMIT", 3)
    assert VerifyImageLayers(raw, pin).files == {}, (
        "The file, directory and whiteout must consume exactly three entries"
    )
    monkeypatch.setattr(image_layer_archive, "IMAGE_LAYER_ENTRY_LIMIT", 2)

    with pytest.raises(ValueError, match="entry quota"):
        VerifyImageLayers(raw, pin)
