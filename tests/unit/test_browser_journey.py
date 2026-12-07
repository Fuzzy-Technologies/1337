# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify closed browser journey preparation and evidence reconciliation offline."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from fuzzy1337.browser_journey import BrowserJourneyError, CrossCheck, Encode, Rebind, ReviewPlan

PLAN = Path(__file__).parents[1] / "contract" / "fixtures" / "browser-journey.owned.v1.json"


@pytest.mark.parametrize(("change", "failure"), [
    ("arbitrary-origin", "plan-profile"),
    ("append-query", "plan-profile"),
    ("state-outside-plan", "plan-scope"),
    ("unknown-selector", "plan-profile"),
    ("oversized-request-count", "plan-profile"),
    ("unknown-session-store", "plan-profile"),
    ("unsupported-schema", "plan-schema"),
])
def test_ReviewRejectsUnsupportedJourneyBeforeAnyFixtureCreation(change, failure):
    """Refuse target, action, workload and stored-credential profile widening."""

    plan = json.loads(PLAN.read_bytes())

    if change == "arbitrary-origin":
        plan["allowed_targets"].append({"kind": "url", "value": "http://127.0.0.1:2/"})

    elif change == "append-query":
        plan["allowed_targets"].append({"kind": "url", "value": "http://127.0.0.1:1/?x=1"})

    elif change == "state-outside-plan":
        plan["allowed_targets"].remove({"kind": "url", "value": "http://127.0.0.1:1/api/theme"})

    elif change == "unknown-selector":
        plan["steps"][2]["selector"] = "#other"

    elif change == "oversized-request-count":
        plan["workload"]["max_requests"] = 17

    elif change == "unknown-session-store":
        plan["session_reference"] = "session:other"

    else:
        plan["schema_version"] = 2

    with pytest.raises(BrowserJourneyError, match="^" + failure + "$"):
        ReviewPlan(Encode(plan))


def test_RebindUsesOneExactEphemeralOriginAndRetainsStepOrder():
    """Target rebinding cannot expand the reviewed fixture route set or rewrite assertions."""

    initial = ReviewPlan(PLAN.read_bytes())
    bound = Rebind(initial, "http://127.0.0.1:28919", "owned-probe")
    assert [value.value for value in bound.allowed_targets] == [
        item.value.replace(":1/", ":28919/") for item in initial.allowed_targets
    ], "Only the fixture-owned port may change"
    assert tuple(item.step_id for item in initial.steps) == tuple(
        item.step_id for item in bound.steps
    ), "The local browser must replay the owner's step order"
    assert tuple(item.assertions for item in bound.steps) == tuple(
        item.assertions for item in initial.steps
    ), "Original planned assertions must be preserved"


def test_CrossCheckRequiresIndependentMatchingMetadataWithoutExtensionFields():
    """Only records that agree with the separate fixture log pass custody admission."""

    fixture = {
        "path": "/", "method": "GET", "status": 200, "request_kind": "none",
        "session_before": False, "session_after": False, "response_media": "text/html",
    }
    shared = ("path", "method", "status", "request_kind", "response_media")
    matched = {key: fixture[key] for key in shared}
    scenario = ReviewPlan(PLAN.read_bytes())
    origin = "http://127.0.0.1:1"
    scenario = replace(scenario, steps=(scenario.steps[1],))
    observation = {
        "outcome": "completed", "completed_steps": 1, "policy_refusals": 0,
        "requests": [{**matched, "step_id": "visit", "resource": "document"}],
    }
    assert CrossCheck(Encode(observation), [fixture], scenario, origin) == observation, (
        "Valid server match refused"
    )
    assert CrossCheck(Encode(observation), [], scenario, origin) is None, (
        "A self-reported browser row is unverified"
    )
    changed = [{**fixture, "status": 204}]
    assert CrossCheck(Encode(observation), changed, scenario, origin) is None, (
        "Changed server status cannot establish completion"
    )
    observation["requests"][0]["headers"] = "ignored-by-no-profile"
    assert CrossCheck(Encode(observation), [fixture], scenario, origin) is None, (
        "Unexpected metadata was retained"
    )
