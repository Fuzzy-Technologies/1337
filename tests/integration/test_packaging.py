# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Tests for packaging behavior."""

import base64
import hashlib
import json
import subprocess
import sys
import tarfile
import tomllib
import venv
import zipfile
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from tests.fixtures.trivy.native_configuration_material_acceptance import WheelProvenance
from tools.release_delivery import ProvisionLocalWheelRuntime

ROOT = Path(__file__).resolve().parents[2]
EXTENSION_RESOURCES = (
    "extension-manifest.schema.json", "examples/extension-manifest.example.json",
)


def Invoke(arguments, cwd):
    """Provide deterministic test support for invoke."""

    result = subprocess.run(
        arguments,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    return result.stdout


@pytest.mark.integration
def test_BuiltWheelProvenanceMatchesDeclaredSources(tmp_path):
    """Verify all original wheel package members, including the root extension contracts."""

    Invoke(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(tmp_path)],
        ROOT,
    )
    wheel, = tmp_path.glob("*.whl")
    _, provenance = WheelProvenance(ROOT, wheel)
    contracts = {
        "fuzzy1337/contracts/" + name: ROOT / "contracts" / name for name in EXTENSION_RESOURCES
    }

    with zipfile.ZipFile(wheel) as archive:
        members = [name for name in archive.namelist() if name.startswith("fuzzy1337/")]

    assert contracts.keys() <= set(members), "Both canonical contracts must be in the built wheel."
    assert provenance == {
        name: hashlib.sha256(contracts.get(name, ROOT / "src" / name).read_bytes()).hexdigest()
        for name in members
    }, "Installed CI provenance must bind every package member to its exact source."


@pytest.mark.integration
def test_SdistWheelAndCleanInstallation(tmp_path):
    """Verify sdist wheel and clean installation."""

    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    output = tmp_path / "dist"
    Invoke(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(output)],
        ROOT,
    )
    sdists = list(output.glob("*.tar.gz"))
    assert len(sdists) == 1, (
        "sdist wheel and clean installation invariant failed."
    )
    with tarfile.open(sdists[0], "r:gz") as archive:
        for name in EXTENSION_RESOURCES:
            members = [member for member in archive.getmembers()
                       if member.name.endswith("/contracts/" + name)]
            assert len(members) == 1 and members[0].isfile(), (
                "The source distribution must retain exactly one canonical contract source."
            )
            stream = archive.extractfile(members[0])
            assert stream is not None, "The canonical contract source must be a regular file."

            with stream:
                assert stream.read() == (ROOT / "contracts" / name).read_bytes(), (
                    "The source distribution rewrote a canonical extension contract."
                )

    wheels = list(output.glob("*.whl"))
    assert len(wheels) == 1, "sdist wheel and clean installation invariant failed."

    with zipfile.ZipFile(wheels[0]) as archive:
        members = archive.namelist()
        for name in EXTENSION_RESOURCES:
            assert archive.read("fuzzy1337/contracts/" + name) == (
                ROOT / "contracts" / name
            ).read_bytes(), "The wheel lost or rewrote a canonical Stable extension contract."

        from fuzzy1337 import artifact_fixture_worker, artifact_policy

        workerBytes = archive.read("fuzzy1337/artifact_fixture_worker.py")
        assert workerBytes == Path(artifact_fixture_worker.__file__).read_bytes(), (
            "Built wheel changed reviewed closed producer source bytes"
        )
        assert b"\r\n" not in workerBytes, "Reviewed producer did not preserve LF bytes"
        assert hashlib.sha256(workerBytes).hexdigest() in artifact_policy._REVIEWED_PRODUCERS, (
            "Built wheel producer does not match the closed reviewed allowlist"
        )
        assert "fuzzy1337/cli.py" in members, "sdist wheel and clean installation invariant failed."
        assert "fuzzy1337/adapters/contracts.py" in members, (
            "sdist wheel and clean installation invariant failed."
        )
        assert "fuzzy1337/executors/contracts.py" in members, (
            "sdist wheel and clean installation invariant failed."
        )
        assert "fuzzy1337/executors/local.py" in members, (
            "sdist wheel and clean installation invariant failed."
        )
        assert all(name.startswith(("fuzzy1337/", "1337-")) for name in members), (
            "sdist wheel and clean installation invariant failed."
        )
        assert not any(name.endswith(".pyc") for name in members), (
            "sdist wheel and clean installation invariant failed."
        )

    environment = tmp_path / "installed"
    venv.EnvBuilder(with_pip=True).create(environment)
    scripts = environment / ("Scripts" if sys.platform == "win32" else "bin")
    executable = scripts / ("python.exe" if sys.platform == "win32" else "python")
    Invoke(
        [
            str(executable),
            "-m",
            "pip",
            "--isolated",
            "install",
            "--no-index",
            "--no-deps",
            str(wheels[0]),
        ],
        tmp_path,
    )
    ProvisionLocalWheelRuntime(wheels[0], executable, tmp_path)
    Invoke([str(executable), "-m", "pip", "--isolated", "check"], tmp_path)
    runtime = json.loads(Invoke([str(executable), "-I", "-c",
        "import importlib.metadata,json,fuzzyroutines; "
        "print(json.dumps({'version':importlib.metadata.version('fuzzyroutines'), "
        "'path':fuzzyroutines.__file__}))"], tmp_path))
    assert runtime["version"] == "2.1.0" and Path(runtime["path"]).is_relative_to(environment), (
        "Clean installation must resolve the exact required library inside its isolated environment"
    )
    refused = subprocess.run([str(executable), "-m", "pip", "--isolated", "install",
        "--dry-run", "--ignore-installed", "--no-index", "--no-deps", "--python-version", "3.12",
        str(wheels[0])], cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False)
    assert refused.returncode != 0 and "requires a different Python" in refused.stderr, (
        "The actual built wheel must refuse installation on unsupported Python 3.12"
    )
    expected = f"1337 {metadata['version']}"
    assert (
        Invoke([str(executable), "-I", "-m", "fuzzy1337", "--version"], tmp_path).strip()
        == expected
    ), "sdist wheel and clean installation invariant failed."
    suffix = ".exe" if sys.platform == "win32" else ""
    assert Invoke([str(scripts / f"1337{suffix}"), "--version"], tmp_path).strip() == expected, (
        "sdist wheel and clean installation invariant failed."
    )
    update = json.loads(
        Invoke([str(scripts / f"1337{suffix}"), "update", "--json"], tmp_path)
    )
    assert update["components"][1]["installedVersion"] == metadata["version"], (
        "The installed wheel must report its actual distribution version through the update CLI."
    )
    assert (
        update["mutationsPerformed"] is False and update["updateAvailability"] == "not_checked"
    ), (
        "Clean-wheel inspection must preserve the read-only update boundary."
    )
    assert json.loads(
        Invoke([str(executable), "-I", "-m", "fuzzy1337", "update", "--json"], tmp_path)
    ) == update, "Installed console and module entry points must expose the same inspection report."
    assert "1337 repository quality gates" in Invoke(
        [str(scripts / f"1337-dev{suffix}"), "--help"],
        tmp_path,
    ), "sdist wheel and clean installation invariant failed."
    assert (
        Invoke(
            [
                str(executable),
                "-I",
                "-c",
                "from fuzzy1337.adapters import ADAPTER_CONTRACT_VERSION; "
                "print(ADAPTER_CONTRACT_VERSION)",
            ],
            tmp_path,
        ).strip()
        == "1"
    ), "sdist wheel and clean installation invariant failed."
    assert (
        Invoke(
            [
                str(executable),
                "-I",
                "-c",
                "from fuzzy1337.executors import EXECUTOR_CONTRACT_VERSION; "
                "print(EXECUTOR_CONTRACT_VERSION)",
            ],
            tmp_path,
        ).strip()
        == "1"
    ), "sdist wheel and clean installation invariant failed."
    location = Invoke(
        [
            str(executable),
            "-I",
            "-c",
            "import fuzzy1337,json; print(json.dumps(fuzzy1337.__file__))",
        ],
        tmp_path,
    )
    assert Path(json.loads(location)).is_relative_to(environment), (
        "sdist wheel and clean installation invariant failed."
    )

    webCheckFiles = (
        "manifest.v1.json", "git-head-exposure.yaml", "owned-sql-canary-disclosure.yaml",
        "unsafe-html-reflection.yaml",
    )
    expectedWebChecks = {
        name: hashlib.sha256((ROOT / "src/fuzzy1337/data/nuclei" / name).read_bytes()).hexdigest()
        for name in webCheckFiles
    }
    installedWebChecks = Invoke(
        [str(executable), "-I", "-c", '''
"""Read actual check resources from the clean installed wheel without checkout imports."""

import hashlib
import json
from importlib.resources import files

root = files("fuzzy1337").joinpath("data", "nuclei")
manifest = json.loads(root.joinpath("manifest.v1.json").read_text(encoding="utf-8"))
names = ["manifest.v1.json", *(item["filename"] for item in manifest["templates"])]
print(json.dumps({name: hashlib.sha256(root.joinpath(name).read_bytes()).hexdigest()
                  for name in names}, sort_keys=True))
'''],
        tmp_path,
    )
    assert json.loads(installedWebChecks) == expectedWebChecks, (
        "Clean installed wheel omitted or changed the exact reviewed web-check resources"
    )
    installedContracts = json.loads(Invoke(
        [str(executable), "-I", "-c", '''
"""Read canonical extension resources offline from the isolated wheel installation."""

import base64
import json
import sys
from importlib.resources import files


def RejectNetwork(event, arguments):
    """Refuse network contact while reading the packaged public data contract."""

    if event in {"socket.connect", "socket.connect_ex", "socket.getaddrinfo"}:
        raise AssertionError("Installed contract resource reads must remain offline.")


sys.addaudithook(RejectNetwork)
root = files("fuzzy1337").joinpath("contracts")
names = ("extension-manifest.schema.json", "examples/extension-manifest.example.json")
print(json.dumps({name: base64.b64encode(root.joinpath(*name.split("/")).read_bytes()).decode()
                  for name in names}, sort_keys=True))
'''],
        tmp_path,
    ))
    assert set(installedContracts) == set(EXTENSION_RESOURCES), (
        "Installed resource access lost one of the canonical Stable extension contract files."
    )
    contracts = {name: base64.b64decode(value, validate=True)
                 for name, value in installedContracts.items()}
    assert contracts == {name: (ROOT / "contracts" / name).read_bytes()
                         for name in EXTENSION_RESOURCES}, (
        "The clean installed wheel must expose exact source schema and example bytes offline."
    )
    schema = json.loads(contracts["extension-manifest.schema.json"])
    example = json.loads(contracts["examples/extension-manifest.example.json"])
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(example)
