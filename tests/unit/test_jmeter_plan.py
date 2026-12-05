# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify static JMX interpretation and the real offline report command."""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess
from pathlib import Path

import pytest

from fuzzy1337.cli import Main
from fuzzy1337.jmeter_plan import MAX_JMETER_PLAN_BYTES, ParseSavedJMeterPlan

FIXTURE = Path(__file__).resolve().parents[1] / "contract/fixtures/jmeter_plan.owned.jmx"
PLAN = FIXTURE.read_bytes()
ORACLE = {
    "declared_jmeter_version": "5.6.3", "threads": 10, "iterations": 2,
    "ramp_up_seconds": 10, "pacing_ms": 125, "sampler_count": 2,
    "configured_sample_count": 40, "declared_methods": ["GET", "HEAD"],
}


def PlanArguments(source: Path, destination: Path, digest: str) -> list[str]:
    """Select one exact original and a new report path through the product CLI."""

    return ["--json", "report", "jmeter-plan", str(source), "--sha256", digest,
            "--output", str(destination)]


def test_PlanReportKeepsExactOriginalAndDeterministicCounts(tmp_path, capsys, monkeypatch):
    """Verify a digest-pinned ten-thread input and prevent any execution or transport."""

    def RefuseSideEffect(*args, **kwargs):
        """Fail if static interpretation attempts a network or process operation."""

        pytest.fail("The saved plan review attempted an execution side effect")

    monkeypatch.setattr(socket, "getaddrinfo", RefuseSideEffect)
    monkeypatch.setattr(socket.socket, "connect", RefuseSideEffect)
    monkeypatch.setattr(socket.socket, "connect_ex", RefuseSideEffect)
    monkeypatch.setattr(subprocess.Popen, "__init__", RefuseSideEffect)
    source = tmp_path / "input.jmx"
    source.write_bytes(PLAN)
    digest = hashlib.sha256(PLAN).hexdigest()
    reports = []

    for output in (tmp_path / "one.json", tmp_path / "another.json"):
        assert Main(PlanArguments(source, output, digest)) == 0, "Static plan review must succeed"
        outcome = json.loads(capsys.readouterr().out)
        assert outcome["output_published"] is True and outcome["source_sha256"] == digest, (
            "Publication must identify the exact pinned original"
        )
        reports.append(output.read_bytes())
        assert outcome["report_sha256"] == hashlib.sha256(reports[-1]).hexdigest(), (
            "Published bytes must match the receipt"
        )

    assert reports[0] == reports[1], "Output filename must not affect the rendered facts"
    assert json.loads(reports[0]) == {
        "schema_version": 1, "kind": "jmeter-plan-review", "run_completeness": "not-assessed",
        "source": {"sha256": digest, "size_bytes": len(PLAN)}, "plan_facts": ORACLE,
    }, "Configuration counts and declaration provenance must match the independent oracle"
    assert all(value not in reports[0] for value in (
        b"127.0.0.1", b"/catalog", b"Source-only description", b"input.jmx",
    )), "Raw source text and request destinations must remain absent from the report"
    assert source.read_bytes() == PLAN, "The selected source must remain unchanged"


def test_PlanReportRefusesWrongPinAndKeepsExistingOutput(tmp_path, capsys):
    """Keep a wrong digest and a competing output owner distinct from success."""

    source = tmp_path / "input.jmx"
    output = tmp_path / "output.json"
    source.write_bytes(PLAN)
    assert Main(PlanArguments(source, output, "0" * 64)) == 4, "Wrong original pin must fail"
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "integrity" and not output.exists(), (
        "A failed original digest check must leave the output absent"
    )

    output.write_bytes(b"existing owner")
    hashValue = hashlib.sha256(PLAN).hexdigest()
    assert Main(PlanArguments(source, output, hashValue)) == 2, "Existing output must be refused"
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["failure"] == "configuration" and not outcome["output_published"], (
        "An occupied path must be refused at preflight"
    )
    assert output.read_bytes() == b"existing owner", "A report may never overwrite output"


@pytest.mark.parametrize(("before", "after"), [
    (b'jmeter="5.6.3"', b'jmeter="5.5"'),
    (b'<hashTree>', b'<hashTree unknown="true">'),
    (b'<TestPlan ', b'<TestPlan unexpected="true" '),
    (b'<ConstantTimer ', b'<ConstantTimer enabled="false" '),
    (b'testclass="ThreadGroup"', b'testclass="OtherGroup"'),
    (b'elementType="LoopController"', b'elementType="OtherController"'),
    (b'guiclass="LoopControlPanel"', b'guiclass="OtherControllerGui"'),
    (b'ThreadGroup.num_threads">10', b'ThreadGroup.num_threads">11'),
    (b'ThreadGroup.ramp_time">10', b'ThreadGroup.ramp_time">0'),
    (b'ThreadGroup.scheduler">false', b'ThreadGroup.scheduler">true'),
    (b'LoopController.loops">2', b'LoopController.loops">11'),
    (b'LoopController.loops">2', b'LoopController.loops">01'),
    (b'LoopController.continue_forever">false', b'LoopController.continue_forever">true'),
    (b'ThreadGroup.on_sample_error">continue', b'ThreadGroup.on_sample_error">stoptest'),
    (b'ConstantTimer.delay">125', b'ConstantTimer.delay">49'),
    (b'ConstantTimer.delay">125', b'ConstantTimer.delay">5001'),
    (b'ConstantTimer.delay', b'Unrecognized.timer_value'),
    (b'collectionProp name="Arguments.arguments"/>',
     b'collectionProp name="Arguments.arguments"><stringProp name="item"/></collectionProp>'),
    (b'HTTPSampler.port">18080', b'HTTPSampler.port">18081'),
    (b'HTTPSampler.port">18080', b'HTTPSampler.port">65536'),
    (b'HTTPSampler.domain">127.0.0.1', b'HTTPSampler.domain">fixture.invalid'),
    (b'HTTPSampler.method">GET', b'HTTPSampler.method">POST'),
    (b'HTTPSampler.path">/catalog', b'HTTPSampler.path">/catalog?view=full'),
    (b'HTTPSampler.protocol">http', b'HTTPSampler.protocol">https'),
    (b'HTTPSampler.follow_redirects">false', b'HTTPSampler.follow_redirects">true'),
    (b'HTTPSampler.image_parser">false', b'HTTPSampler.image_parser">true'),
    (b'HTTPSampler.connect_timeout">1000', b'HTTPSampler.connect_timeout">0'),
    (b'HTTPSampler.implementation">HttpClient4', b'HTTPSampler.implementation">Java'),
    (b'<hashTree/>', b'<hashTree>extra text</hashTree>'),
    (b'<hashTree/>', b'<hashTree><ConstantTimer/><hashTree/></hashTree>'),
    (b'<hashTree/>', b''),
])
def test_PlanProfileRejectsUnsupportedAndAmbiguousConfiguration(before, after):
    """Out-of-profile plan properties must never become plausible configuration facts."""

    changed = PLAN.replace(before, after, 1)
    assert changed != PLAN, "The independent negative case must alter its selected property"

    with pytest.raises(ValueError):
        ParseSavedJMeterPlan(changed)


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b"<jmeterTestPlan>", b"<!DOCTYPE jmeterTestPlan><jmeterTestPlan/>",
    b"<?example?><jmeterTestPlan/>", b" " * (MAX_JMETER_PLAN_BYTES + 1),
])
def test_PlanProfileRejectsInvalidSourceFormats(raw):
    """Refuse malformed XML, unsupported declarations and oversized originals."""

    with pytest.raises(ValueError):
        ParseSavedJMeterPlan(raw)


def test_PlanProfileAcceptsItsExactSampleBudget():
    """Distinguish the maximum 200 declared samples from the first excess plan."""

    exact = PLAN.replace(b'LoopController.loops">2', b'LoopController.loops">10')
    assert ParseSavedJMeterPlan(exact)["configured_sample_count"] == 200, (
        "The declared sample budget includes its upper bound"
    )
