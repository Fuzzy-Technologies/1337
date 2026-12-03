# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Check retained Docker isolation declarations against owned source and model boundaries."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from fuzzy1337.docker_runtime_view import ViewRetainedDockerIsolation
from fuzzy1337.model import LocalModelStore
from tests.runtime_helpers import Arguments, Context, Run


def ImportOptions(parent, options, *, secondImage=None):
    """Put selected test options into an actual acknowledged Docker import."""

    context = Context(parent)
    original = json.loads(context[4].read_bytes())
    original[0]["HostConfig"]["SecurityOpt"] = options

    if secondImage is not None:
        original[1]["Image"] = secondImage

    context[4].write_bytes(json.dumps(original).encode("utf-8"))
    status, outcome = Run(Arguments(context))
    assert status == 0, "Owned Docker import must preserve optional original security fields"

    return context[0], outcome["evidence_id"]


@pytest.mark.parametrize(("options", "expected"), [
    (None, {"security_opt_recorded": False, "no_new_privileges": None}),
    ([], {"security_opt_recorded": True, "no_new_privileges": None}),
    (["no-new-privileges:false"], {"security_opt_recorded": True, "no_new_privileges": {
        "source_index": 0, "value": False,
    }}),
    (["future-option=ignored", "no-new-privileges=1", "seccomp=builtin"], {
        "security_opt_recorded": True,
        "no_new_privileges": {"source_index": 1, "value": True},
        "seccomp": {"source_index": 2, "value": "builtin"},
    }),
    (["apparmor:unconfined", "seccomp=unconfined"], {
        "apparmor": {"source_index": 0, "value": "unconfined"},
        "seccomp": {"source_index": 1, "value": "unconfined"},
    }),
])
def test_DockerIsolationPreservesDeclaredValuesAndUnknowns(tmp_path, options, expected):
    """Absent, empty and explicit declarations preserve exact distinct source facts."""

    root, record = ImportOptions(tmp_path, options)
    result = ViewRetainedDockerIsolation(root, record)
    assert result["effective_isolation"] == "not-assessed", (
        "A declared Docker option must not become an effective isolation assessment"
    )
    facts = result["containers"][0]["isolation"]
    assert facts == {
        "security_opt_recorded": True, "no_new_privileges": None, "apparmor": None,
        "seccomp": None, "reported_apparmor": None,
        **expected,
    }, "Review guessed an effective or missing isolation setting"


@pytest.mark.parametrize("options", [
    "SYNTHETIC_OPTION_MARKER",
    [1],
    ["apparmor"],
    ["seccomp="],
    ["no-new-privileges=SYNTHETIC_OPTION_MARKER"],
    ["no-new-privileges", "no-new-privileges=false"],
    ["future-option-" + str(index) for index in range(65)],
])
def test_DockerIsolationRefusesMalformedOrRepeatedDeclarations(tmp_path, options):
    """The read-only command denies ambiguous supported values without partial reports."""

    root, record = ImportOptions(tmp_path, options)
    before = LocalModelStore(root).Open()
    status, outcome = Run(["review-docker-isolation", str(root), "--evidence", record])
    assert status == 4 and outcome["inventory"] is None and outcome["failure"] == "integrity", (
        "Malformed declarations must not produce a partial or successful review"
    )
    assert "SYNTHETIC_OPTION_MARKER" not in json.dumps(outcome), (
        "A malformed original declaration must not appear in the refusal"
    )
    assert LocalModelStore(root).Open() == before, "Read-only refusal changed the saved model"


def test_DockerIsolationRejectsStaleMembershipRatherThanMixingOriginals(tmp_path):
    """An acknowledged historical original cannot supply a different current image membership."""

    root, record = ImportOptions(tmp_path, ["no-new-privileges"], secondImage="sha256:" + "e" * 64)
    store = LocalModelStore(root)
    current = store.Open()
    source = next(item for item in current.objects
                  if item.attributes.get("container_id") == "a" * 64)
    otherImage = next(item.Reference() for item in current.objects
                      if item.attributes.get("asset_type") == "image"
                      and item.Reference() != source.attributes["image_reference"])
    changed = replace(source, attributes={**source.attributes, "image_reference": otherImage})
    proposal, _ = current.Apply(objects=(changed,))
    store.Save(proposal, expected_revision=current.revision)

    with pytest.raises(ValueError, match="exact saved object membership"):
        ViewRetainedDockerIsolation(root, record)


def test_DockerIsolationRequiresExactAcknowledgedManifestAndKeepsSafeHumanSummary(tmp_path):
    """An original digest cannot replace successful workspace acquisition acknowledgement."""

    root, record = ImportOptions(tmp_path, ["no-new-privileges"])
    args = ["review-docker-isolation", str(root), "--evidence"]
    status, outcome = Run([*args, "sha256:" + "a" * 64])
    assert status == 4 and outcome["inventory"] is None and outcome["failure"] == "integrity", (
        "An unacknowledged original must fail the custody check"
    )
    status, outcome = Run([*args, "SYNTHETIC_INVALID_ID"])
    assert status == 2 and outcome["inventory"] is None and outcome["failure"] == "configuration", (
        "A malformed evidence identifier must refuse configuration before a read"
    )
    assert "SYNTHETIC_INVALID_ID" not in json.dumps(outcome), (
        "The rejected evidence selector must remain outside the outcome"
    )
    status, human = Run([*args, record], json_output=False)
    assert status == 0 and human == (
        "runtime.review-docker-isolation: succeeded\ncontainers: 2\n"
    ), "The human command must report a safe count without original declaration values"
