# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Tests for packaging behavior."""

import io
import json
import shutil
import subprocess
import sys
import tarfile
import tomllib
import venv
import zipfile
from pathlib import Path

import pytest

from tools.release_delivery import ProvisionLocalWheelRuntime, VerifyDistributionContents

ROOT = Path(__file__).resolve().parents[2]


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
def test_SdistWheelAndCleanInstallation(tmp_path):
    """Verify sdist wheel and clean installation."""

    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    output = tmp_path / "dist"
    Invoke(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(output)],
        ROOT,
    )
    checked = VerifyDistributionContents(output, ROOT)
    assert checked["version"] == metadata["version"] and checked["product_files"] > 0, (
        "Building from the sdist must preserve the reviewed package version and product files.")
    wheels = list(output.glob("*.whl"))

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

    extra = tmp_path / "extra-material"
    extra.mkdir()
    wheel = extra / wheels[0].name
    shutil.copyfile(wheels[0], wheel)

    with zipfile.ZipFile(wheel, "a") as archive:
        archive.writestr("fuzzy1337/unreviewed.py", "raise RuntimeError")

    with pytest.raises(ValueError, match="Wheel file inventory"):
        VerifyDistributionContents(extra, ROOT)

    shutil.copyfile(wheels[0], wheel)
    source = next(output.glob("*.tar.gz"))

    with tarfile.open(source, "r:gz") as original, tarfile.open(extra / source.name, "w:gz") as new:
        for member in original:
            new.addfile(member, original.extractfile(member))

        unexpected = tarfile.TarInfo(f"1337-{metadata['version']}/tools/unreviewed.py")
        unexpected.size = 1
        new.addfile(unexpected, io.BytesIO(b"x"))

    with pytest.raises(ValueError, match="Source archive contains an unexpected"):
        VerifyDistributionContents(extra, ROOT)
