# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Run the published guided training source example with an installed package."""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "guide/en/guided-assessment/index.md"
TRAINING = ROOT / "docs/examples/guided-assessment.cve.json"


def test_InstalledGuidedSourceExampleKeepsSeverityAndSourceScoreDistinct(tmp_path: Path):
    """Run the actual guide, verify the pinned fixture and refuse a subsequently damaged source."""

    guide = GUIDE.read_text(encoding="utf-8")
    pattern = r"^\x60\x60\x60python\n(.*?)^\x60\x60\x60$"
    importExample, calculation = re.findall(pattern, guide, re.MULTILINE | re.DOTALL)
    training = tmp_path / "training-cve.json"
    training.write_bytes(TRAINING.read_bytes())
    digest = hashlib.sha256(training.read_bytes()).hexdigest()
    script = tmp_path / "review_source.py"
    script.write_text(importExample + "\n" + calculation, encoding="utf-8")
    product = [sys.executable, "-I", "-m", "fuzzy1337"]
    demo = subprocess.run(
        [*product, "demo", "saved-web", "portal-review", "--json"], cwd=tmp_path, check=True,
        text=True, capture_output=True, timeout=30,
    )
    receipt = json.loads(demo.stdout)
    assert receipt["finding_count"] == 7, "The guide starts from the fixed seven saved findings"
    model = tmp_path / "portal-review" / "workspace" / "state" / "model" / "model.json"
    before = model.read_bytes()
    run = subprocess.run([sys.executable, "-I", str(script)], cwd=tmp_path, capture_output=True,
                         text=True, timeout=30, check=False)
    assert run.returncode == 0 and not run.stderr, (run.stdout, run.stderr)
    assert run.stdout.splitlines() == ["CVE-1900-9999 8.1 not-evaluated", digest, "8.1"], run.stdout
    assert model.read_bytes() == before, "Inspecting a source must preserve all seven findings"

    training.write_bytes(training.read_bytes() + b"\n")
    damaged = subprocess.run([sys.executable, "-I", str(script)], cwd=tmp_path, capture_output=True,
                             text=True, timeout=30, check=False)
    assert damaged.returncode != 0 and "8.1 not-evaluated" not in damaged.stdout, (
        "Changed source bytes must not produce a verified source score"
    )
    assert model.read_bytes() == before, "Refusing changed source bytes must preserve the model"
