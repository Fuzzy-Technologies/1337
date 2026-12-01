# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""The protected M3 checks must run the full quality matrix and the installed offline example."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_ProtectedQualityContextsRunTheReleaseMatrixAndRepositoryTests():
    """Each protected platform runs the source gate against the selected commit."""

    workflow = yaml.safe_load((ROOT / ".github/workflows/python-quality.yml").read_text())
    jobs = workflow["jobs"]
    quality = jobs["quality"]
    matrix = quality["strategy"]["matrix"]["include"]
    assert {(item["os"], item["python"]) for item in matrix} == {
        ("ubuntu-24.04", "3.13"), ("ubuntu-24.04", "3.14"), ("macos-15", "3.13"),
        ("windows-2022", "3.13"),
    }, "The required release platforms and Python versions must all execute"
    for jobId, stepName in (("quality", "Run repository quality gate"),
                            ("containers", "Run container quality gate")):
        selected, = (step for step in jobs[jobId]["steps"] if step.get("name") == stepName)
        assert "1337-dev check" in selected["run"] and "if" not in selected, (
            "Each protected job must execute its full tests, build and branch coverage gate"
        )
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text())
    assert compose["services"]["quality"]["network_mode"] == "none", (
        "The containerized full suite must be offline"
    )


def test_IsolatedLifecycleRequiresActualInstalledWheelCasesAndTeardown():
    """Release protection requires saved-workspace execution and its original JUnit outcome."""

    jobs = yaml.safe_load((ROOT / ".github/workflows/python-quality.yml").read_text())["jobs"]
    lifecycle = jobs["synthetic-lab"]
    assert lifecycle["name"] == "Synthetic lab lifecycle", "Preserve the required status context"
    steps = lifecycle["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert all(value in commands for value in ("--network none", "--read-only",
               "-I -m pytest", "tests/functional/test_m3_saved_workspace.py",
               "--junitxml=", "docker start --attach", "ElementTree.parse")), (
        "The installed wheel must run the actual test with no network and retain its JUnit"
    )
    assert any(step.get("if") == "always()" and "docker rm" in step.get("run", "")
               for step in steps), "The temporary container must be removed after any outcome"


def test_WorkflowStepsCanReadTheirNamedRepositoryScripts():
    """Catch dangling local source paths before an optional job is triggered on a release."""

    source = re.compile(r"(?<![\w/.-])(?:tools|tests)/(?:[\w.-]+/)*[\w.-]+\.py(?![\w/.-])")
    missing = []
    for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job, spec in workflow["jobs"].items():
            for step in spec.get("steps", []):
                for name in source.findall(step.get("run", "")):
                    if not (ROOT / name).is_file():
                        missing.append((path.name, job, name))
    assert not missing, f"Jobs reference missing repository inputs: {missing}"
