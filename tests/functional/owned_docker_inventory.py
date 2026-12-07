# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify installed inventory against one disposable local Docker workload in two actual states."""

from __future__ import annotations

import argparse
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.model import LocalModelStore
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.docker_live_helpers import Authorize, Fields
from tests.runtime_helpers import Context


def Verify(receipt: Path) -> None:
    """Compare running and exited inventory, privacy, custody and exact fixture cleanup."""

    executable = shutil.which("docker")
    installed = shutil.which("1337")

    if not executable or not installed:
        raise RuntimeError("Docker and the installed product are required for hosted acceptance")

    docker = Path(executable).resolve(strict=True)
    endpoint = Path("/run/docker.sock")
    owner = "owned-inventory-" + uuid4().hex
    tag = owner + ":local"
    checks = []

    with tempfile.TemporaryDirectory(prefix=owner) as directory:
        parent = Path(directory)
        context = Context(parent)
        root = context[0]
        config = parent / "docker-config"
        config.mkdir()
        (config / "config.json").write_text("{}\n", encoding="utf-8")
        prefix = [str(docker), "--host", "unix://" + str(endpoint), "--config", str(config)]

        def Command(*arguments: str, data: bytes | None = None) -> str:
            """Run one bounded fixture command against its exact selected local daemon."""

            return subprocess.run([*prefix, *arguments], input=data, capture_output=True,
                                  check=True, timeout=60).stdout.decode().strip()

        binary = parent / "idle"
        subprocess.run(["cc", "-static", "-x", "c", "-", "-o", str(binary)], check=True,
                       input=(b"#include <unistd.h>\n#include <stdio.h>\n"
                              b"int main(int argc,char **argv){if(argc>1){"
                              b'puts("inventory-do-not-retain");return 0;}for(;;)pause();}\n'),
                       timeout=30)
        archive = io.BytesIO()

        with tarfile.open(fileobj=archive, mode="w") as stream:
            stream.add(binary, arcname="idle", recursive=False)

        with ExitStack() as cleanup:
            image = Command("image", "import", "--change",
                'HEALTHCHECK --interval=1s --timeout=2s CMD ["/idle", "check"]', "-", tag,
                data=archive.getvalue())
            cleanup.callback(Command, "image", "rm", tag)

            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
                raise RuntimeError("Docker import did not produce an exact configuration ID")

            network = Command("network", "create", "--internal", owner)
            cleanup.callback(Command, "network", "rm", network)
            volume = Command("volume", "create", owner)
            cleanup.callback(Command, "volume", "rm", volume)
            cid = Command("container", "create", "--name", owner, "--network", network,
                "--user", "65532:65532", "--read-only", "--cap-drop", "ALL",
                "--mount", f"type=volume,source={volume},destination=/data,readonly",
                "--env", "PRIVATE_MARKER=inventory-do-not-retain", "--expose", "1234/tcp",
                "--label", "private=inventory-do-not-retain", tag, "/idle")
            cleanup.callback(Command, "container", "rm", "--force", cid)

            if not re.fullmatch(r"[0-9a-f]{64}", cid):
                raise RuntimeError("Docker create did not produce an exact container ID")

            Command("container", "start", cid)
            deadline = time.monotonic() + 30

            while Command("container", "inspect", "--format", "{{.State.Health.Status}}",
                          cid) != "healthy":
                if time.monotonic() >= deadline:
                    raise RuntimeError("The private fixture did not become healthy")

                time.sleep(0.5)

            fields = Fields(context, docker, endpoint, cid)

            for running in (True, False):
                if not running:
                    Command("container", "stop", "--time", "1", cid)

                observed = Command("container", "inspect", "--format",
                                   "{{.State.Running}} {{.Image}}", cid)
                assert observed == f"{str(running).lower()} {image}", "Fixture state drifted"
                arguments = Authorize(context, fields, parent)
                process = subprocess.run([installed, "runtime", *arguments, "--json"],
                    capture_output=True, timeout=35)
                summary = json.loads(process.stdout)
                assert process.returncode == 0 and summary["status"] == "succeeded", summary
                evidence = LocalEvidenceStore(root / "evidence")
                capture = evidence.Get(summary["receipt"])
                metadata = json.loads(evidence.Read(capture.reference))
                inventory = evidence.Get(metadata["inventory_manifest"])
                raw = evidence.Read(inventory.reference)
                assert b"inventory-do-not-retain" not in raw, "Omitted secrets entered the source"
                saved = LocalWorkspaceStore(root).Open()
                assert {capture.evidence_id, inventory.evidence_id} <= set(
                    saved.evidence_record_references), "Both acquisitions must be acknowledged"
                record, = json.loads(raw)
                measured = record["Id"], record["Image"], record["State"]["Running"]
                assert measured == (cid, image, running), "Original stdout differs from the fixture"
                model = LocalModelStore(root).Open()
                objects = model.objects
                container, = [item for item in objects
                              if item.attributes.get("container_id") == cid]
                imageObject, = [item for item in objects if item.attributes.get("digest") == image
                               and item.attributes.get("digest_kind") == "config"]
                assert container.attributes["image_reference"] == imageObject.Reference(), (
                    "The selected container must reference its exact image configuration"
                )
                assert any(relation.source_reference == imageObject.Reference()
                           and relation.target_reference == container.Reference()
                           for relation in model.relations), "Missing canonical image-use relation"
                assert record["Config"]["ExposedPorts"] == {"1234/tcp": {}}, (
                    "The projected source must retain the fixture's single declared port"
                )
                port, = [item for item in objects if item.attributes.get("container_port") == 1234]
                suppliedBindings = (record["NetworkSettings"]["Ports"] or {}).get("1234/tcp")
                assert suppliedBindings in (None, []), "Fixture unexpectedly published a host port"
                expected = () if suppliedBindings == [] else None
                assert port.attributes["host_bindings"] == expected, (
                    "Unpublished declarations must preserve absent versus empty host bindings"
                )
                assert any(relation.source_reference == container.Reference()
                           and relation.target_reference == port.Reference()
                           for relation in model.relations), "Missing configured port declaration"
                assert container.attributes["reported_running"] is running, (
                    "The model must record the independently observed running state"
                )
                assert container.attributes["user_category"] == "numeric-nonroot", (
                    "The fixture's numeric non-root account must remain identifiable"
                )
                assert container.attributes["readonly_rootfs"] is True, (
                    "The fixture's read-only root filesystem must survive normalization"
                )
                assert container.attributes["cap_drop"] == ("ALL",), (
                    "The fixture's dropped capability set must survive normalization"
                )
                assert container.attributes["privileged"] is False, (
                    "The fixture expressly disables privileged mode"
                )
                assert metadata["socket_mode"] == endpoint.stat().st_mode & 0o7777, (
                    "The receipt must record the selected Unix socket's observed mode"
                )
                selectedVolume, = [item for item in objects
                                  if item.attributes.get("volume_name") == volume]
                assert any(relation.source_reference == container.Reference()
                           and relation.target_reference == selectedVolume.Reference()
                           for relation in model.relations), "Missing configured volume association"

                if running:
                    assert record["State"]["Health"]["Status"] == "healthy", (
                        "The original Docker response must report the fixture as healthy"
                    )
                    assert container.attributes["reported_health"] == "healthy", (
                        "The model must retain the health status observed in the original response"
                    )
                    selectedNetwork, = [item for item in objects
                                       if item.attributes.get("network_id") == network]
                    assert any(relation.source_reference == container.Reference()
                               and relation.target_reference == selectedNetwork.Reference()
                               for relation in model.relations), "Missing network membership"

                checks.append({"running": running, "receipt": capture.evidence_id,
                               "inventory_manifest": inventory.evidence_id,
                               "source_sha256": inventory.reference.sha256})

        assert not Command("container", "ls", "--all", "--quiet", "--filter", f"name=^/{owner}$"), (
            "The owned fixture container must be removed after acceptance"
        )
        assert not Command("image", "ls", "--quiet", tag), (
            "The owned fixture image tag must be removed after acceptance"
        )
        assert not Command("volume", "ls", "--quiet", "--filter", f"name=^{owner}$"), (
            "The owned fixture volume must be removed after acceptance"
        )
        assert not Command("network", "ls", "--quiet", "--filter", f"name=^{owner}$"), (
            "The owned fixture network must be removed after acceptance"
        )

    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text(json.dumps({"status": "passed", "fixture_cleaned": True,
                                  "checks": checks}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    Verify(parser.parse_args().receipt)
