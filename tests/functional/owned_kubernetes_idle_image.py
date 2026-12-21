# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Build the inert OCI fixture for local runtime acceptance from a static C program."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

_PREFIX = "application/vnd.oci.image."
_IMAGE = "registry.invalid/owned/pause:v1"


def Json(document):
    """Serialize a fixture object as reproducible OCI JSON bytes."""

    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def Descriptor(data, suffix):
    """Bind the byte digest, media type and length of one fixture object."""

    return {"mediaType": _PREFIX + suffix,
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data)}


def Member(archive, name, data, mode=0o644):
    """Write a reproducible uncompressed tar member without host timestamps or ownership."""

    header = tarfile.TarInfo(name)
    header.size = len(data)
    header.mode = mode
    archive.addfile(header, io.BytesIO(data))


def Build(destination):
    """Write an explicitly named OCI archive containing only the fixture's idle binary."""

    with tempfile.TemporaryDirectory() as directory:
        binary = Path(directory) / "idle"
        subprocess.run(["cc", "-static", "-s", "-x", "c", "-", "-o", str(binary)], check=True,
                       input=b"#include <unistd.h>\nint main(void){for(;;)pause();}\n", timeout=30)
        stream = io.BytesIO()

        with tarfile.open(fileobj=stream, mode="w") as archive:
            Member(archive, "idle", binary.read_bytes(), 0o555)

    layer = stream.getvalue()
    record = Descriptor(layer, "layer.v1.tar")
    config = Json({"architecture": "amd64", "os": "linux",
                   "config": {"Entrypoint": ["/idle"], "User": "65532"},
                   "rootfs": {"type": "layers", "diff_ids": [record["digest"]]}})
    manifest = Json({"schemaVersion": 2, "mediaType": _PREFIX + "manifest.v1+json",
                     "config": Descriptor(config, "config.v1+json"), "layers": [record]})
    original = Descriptor(manifest, "manifest.v1+json")
    original["annotations"] = {"io.containerd.image.name": _IMAGE,
                               "org.opencontainers.image.ref.name": _IMAGE}
    index = Json({"schemaVersion": 2, "manifests": [original]})

    with tarfile.open(destination, mode="x") as archive:
        Member(archive, "oci-layout", Json({"imageLayoutVersion": "1.0.0"}))
        Member(archive, "index.json", index)

        for data in (config, layer, manifest):
            Member(archive, "blobs/sha256/" + hashlib.sha256(data).hexdigest(), data)

    return {key: original[key] for key in ("mediaType", "digest", "size")}


if __name__ == "__main__":
    print(json.dumps(Build(Path(sys.argv[1])), sort_keys=True))
