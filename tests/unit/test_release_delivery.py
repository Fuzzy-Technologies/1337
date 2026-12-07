# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Deterministic release source, evidence and same-byte publication contracts."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from tools import release_delivery as delivery

SHA = "a" * 40
HEAD = "1" * 40
BASE = "2" * 40
MERGE = "3" * 40
TREE = "b" * 40
VERSION = "0.3.0"
SOURCE = {"schema_version": 1, "repository": delivery.REPOSITORY, "project": "1337",
    "version": VERSION, "tag": "v0.3.0", "commit": SHA, "tree": TREE,
    "tag_type": "tag", "requires_python": ">=3.11", "source_date_epoch": 1790000000}
CARD = ("## Digest\n\nA bounded installed preview.\n\n## What's Changed\n\n"
        "## Validation\n\n" + delivery.VALIDATION_MARKER + "\n\n## Breaking Changes\n\n"
        "None.\n\n## Try it from source\n\nUse the exact tag.\n\n## Notes\n\nExperimental.\n")


def SourceInputs(root, monkeypatch):
    """Create marked metadata and replace only Git observations, not source validation."""

    (root / "docs/releases").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname="1337"\nversion="0.3.0"\nrequires-python=">=3.11"\n', encoding="utf-8")
    (root / "uv.lock").write_text('[[package]]\nname="1337"\nversion="0.3.0"\n', encoding="utf-8")
    (root / "CHANGELOG.md").write_text("### Patch 0 — v0.3.0\n", encoding="utf-8")
    (root / "docs/releases/v0.3.0.md").write_text(CARD, encoding="utf-8")
    facts = {("rev-parse", "HEAD"): SHA, ("cat-file", "-t", "refs/tags/v0.3.0"): "tag",
        ("rev-parse", "refs/tags/v0.3.0^{commit}"): SHA,
        ("rev-parse", SHA + "^{commit}"): SHA,
        ("rev-parse", "refs/remotes/origin/master"): SHA,
        ("status", "--porcelain"): "", ("rev-parse", "HEAD^{tree}"): TREE,
        ("show", "-s", "--format=%ct", "HEAD"): str(SOURCE["source_date_epoch"])}
    monkeypatch.setattr(delivery, "Git", lambda selected, *arguments: facts[arguments])

    return facts


@pytest.mark.parametrize("tag", ["0.3.0", "v0.3", "v0.3.0a1", "v00.3.0", "v0.3.0/x"])
def test_ReleaseTagGrammarRefusesAmbiguousVersions(tmp_path, tag):
    """Only the explicitly selected final numeric release scheme reaches Git or metadata I/O."""

    with pytest.raises(ValueError, match="exact vX.Y.Z"):
        delivery.SourceFacts(tmp_path, tag, SHA)


def test_AnnotatedMasterSourceKeepsExactMetadata(tmp_path, monkeypatch):
    """A clean existing annotated master tag binds package, lock, card and source identities."""

    SourceInputs(tmp_path, monkeypatch)
    assert delivery.SourceFacts(tmp_path, "v0.3.0", SHA) == SOURCE, (
        "Release source must bind exact source and version without claiming publication")


@pytest.mark.parametrize("key", ["lightweight", "tag-target", "event-target", "master", "dirty",
    "package-name", "package-version", "lock-version", "card-marker", "card-section", "changelog"])
def test_SourceIdentityAndPublicationMetadataDriftRefuse(tmp_path, monkeypatch, key):
    """Every independent source and release-document identity remains a failing gate."""

    facts = SourceInputs(tmp_path, monkeypatch)
    keys = {"lightweight": ("cat-file", "-t", "refs/tags/v0.3.0"),
        "tag-target": ("rev-parse", "refs/tags/v0.3.0^{commit}"),
        "event-target": ("rev-parse", SHA + "^{commit}"),
        "master": ("rev-parse", "refs/remotes/origin/master"),
        "dirty": ("status", "--porcelain")}

    if key in keys:
        facts[keys[key]] = "commit" if key == "lightweight" else "c" * 40

    else:
        path = tmp_path / {"package-name": "pyproject.toml", "package-version": "pyproject.toml",
            "lock-version": "uv.lock", "card-marker": "docs/releases/v0.3.0.md",
            "card-section": "docs/releases/v0.3.0.md", "changelog": "CHANGELOG.md"}[key]
        text = path.read_text(encoding="utf-8")
        text = (text.replace('name="1337"', 'name="foreign"') if key == "package-name" else
            text.replace("0.3.0", "0.3.1") if "version" in key or key == "changelog" else
            text.replace(delivery.VALIDATION_MARKER, "") if key == "card-marker" else
            text.replace("## Digest", "## Summary"))
        path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError):
        delivery.SourceFacts(tmp_path, "v0.3.0", SHA)


def GateInputs():
    """Freeze a landed squash, source PR merge checks and the separate Pages publication."""

    runs, jobs = {}, {}
    repo = {"full_name": delivery.REPOSITORY}
    pull = {"number": 17, "merged_at": "2026-01-01T00:00:00Z", "merge_commit_sha": SHA,
            "base": {"ref": "master", "repo": repo},
            "head": {"ref": "develop", "sha": HEAD, "repo": repo}}

    for index, (filename, required) in enumerate(delivery.MASTER_JOBS.items(), 1):
        run = {"id": index, "run_number": 5, "run_attempt": 2, "event": "pull_request",
               "head_branch": "develop", "head_sha": HEAD, "head_repository": dict(repo),
               "display_title": "pull_request 17 " + MERGE, "path": ".github/workflows/" + filename,
               "status": "completed", "conclusion": "success"}
        runs[filename] = {"total_count": 1, "workflow_runs": [run]}
        rows = [{"name": name, "status": "completed", "conclusion": "success", "steps": [
            {"name": step, "status": "completed", "conclusion": "success"}
            for step in expected or ("Actual deployment",)]} for name, expected in required.items()]
        jobs[index] = {"total_count": len(rows), "jobs": rows}

        if filename == "documentation.yml":
            runs["publication"] = {"total_count": 1, "workflow_runs": [
                dict(run, id=102, event="push", head_branch="master", head_sha=SHA)]}
            jobs[102] = copy.deepcopy(jobs[index])
            rows.pop()
            jobs[index]["total_count"] = len(rows)
            requiredSteps = (
                "Exercise documentation boundaries and enforce per-tool branch coverage",
                             "Prove real offline formula rendering")
            rows[0]["steps"].extend({"name": name, "status": "completed", "conclusion": "success"}
                                    for name in requiredSteps)

    def Fetch(path):
        """Return the requested API shape and reject an incorrect workflow selector."""

        if path.endswith(f"/commits/{SHA}/pulls?per_page=100"):
            return {"items": [pull]}

        if "/git/commits/" in path:
            sha = path.rsplit("/", 1)[1]
            assert sha in (SHA, MERGE), "Expected the landed commit or the tested PR merge commit"
            parents = [BASE] if sha == SHA else [BASE, HEAD]
            return {"sha": sha, "tree": {"sha": TREE},
                    "parents": [{"sha": item} for item in parents]}

        if "/workflows/" in path:
            filename = path.split("/workflows/")[1].split("/")[0]

            if f"head_sha={SHA}&event=push&branch=master&per_page=100" in path:
                assert filename == "documentation.yml", (
                    "Master push evidence must select the Pages publication workflow")
                return runs["publication"]

            assert f"head_sha={HEAD}&event=pull_request&branch=develop&per_page=100" in path, (
                "Promotion evidence must select the develop PR's exact head and pull_request event")
            return runs[filename]

        return jobs[int(path.split("/runs/")[1].split("/")[0])]

    return runs, jobs, Fetch


def test_MasterEvidenceUsesActualNamedJobsAndCurrentAttempt():
    """Allow unrelated skipped diagnostics without credit for actual required execution."""

    _, jobs, fetch = GateInputs()
    jobs[1]["jobs"].append({"name": "Optional diagnostic", "conclusion": "skipped"})
    jobs[1]["total_count"] += 1
    evidence = delivery.MasterChecks(SHA, fetch)
    assert evidence["commit"] == SHA and len(evidence["accepted_workflows"]) == (
        len(delivery.MASTER_JOBS)
    ), (
        "Master acceptance must retain each exact successful workflow attempt")
    assert len(evidence["accepted_workflows"][0]["jobs"]) == 8, (
        "Skipped diagnostics must never count as required successful jobs")


@pytest.mark.parametrize("workflow,position", [
    *(('owned-content-header-acceptance.yml', index) for index in range(6)),
    ("native-configuration-product.yml", 0), ("owned-gitlab-acceptance.yml", 0),
    ("local-image-product.yml", 0),
    ("zap-inert-acceptance.yml", 0)])
@pytest.mark.parametrize("fault", ["missing-workflow", "missing-job", "skipped-job",
                                   "missing-step", "skipped-step"])
def test_RequiredProductAndClosedInertActualExecutionCannotBeOmitted(workflow, position, fault):
    """Release requires HTTP, native configuration, real GitLab and closed inert execution."""

    runs, jobs, fetch = GateInputs()
    selected = runs[workflow]["workflow_runs"][0]
    rows = jobs[selected["id"]]["jobs"]

    if fault == "missing-workflow":
        runs[workflow]["workflow_runs"] = []

    elif fault == "missing-job":
        rows[position]["name"] = "An unrelated green job"

    elif fault == "skipped-job":
        rows[position]["conclusion"] = "skipped"

    elif fault == "missing-step":
        rows[position]["steps"][0]["name"] = "Unrelated successful setup"

    else:
        rows[position]["steps"][0]["conclusion"] = "skipped"

    with pytest.raises(ValueError):
        delivery.MasterChecks(SHA, fetch)


def test_ReleaseAllowlistNamesActualCanonicalHttpAndClosedInertJobs():
    """Pin the exact required execution inventory independently of its synthetic API builder."""

    http = delivery.MASTER_JOBS["owned-content-header-acceptance.yml"]
    assert set(http) == {
        "Installed fresh content header and relocated replay",
        "Installed controlled actor mismatch without analysis Save",
        "Installed content analysis policy refusal without Save",
        "Installed fixed content header and relocated negative replay",
        "Installed body-decoy content header and relocated replay",
        "Installed content analysis approval refusal without Save"}, (
        "All six actual canonical HTTP jobs must remain mandatory release evidence")
    assert delivery.MASTER_JOBS["zap-inert-acceptance.yml"] == {
        "Rootless static inert prerequisite": (
            "First serial genuine capability case", "Remaining independent genuine cases")}, (
        "Both real closed inert cohorts must execute; a setup success alone is insufficient")
    assert delivery.MASTER_JOBS["owned-gitlab-acceptance.yml"] == {
        "GitLab CE 19.5.1 / actual public template": (
            "Execute actual owned GitLab approval cohort",
            "Require executed GitLab cohort and original platform evidence")}, (
        "Actual server/runner execution and its original evidence gate are both mandatory")
    assert delivery.MASTER_JOBS["local-image-product.yml"] == {
        "Owned local Docker reference and separate native archive scan": (
            "Run installed product with private daemons and no external route",
            "Require actual two-case execution and confirmed daemon cleanup")}, (
        "Local-image original daemon ownership and both executed cases remain mandatory")


@pytest.mark.parametrize("workflow,job,step", [
    ("nmap-acceptance.yml", "Nmap 7.992 / owned TCP-connect product",
        "Require every genuine SDK and raw profile case to execute"),
    ("python-quality.yml", "Pinned external target regression",
        "Execute six fresh comparative Nuclei application cases"),
    ("python-quality.yml", "Pinned external target regression",
        "Require six original Nuclei application observations"),
    ("local-image-product.yml", "Owned local Docker reference and separate native archive scan",
        "Run installed product with private daemons and no external route"),
    ("local-image-product.yml", "Owned local Docker reference and separate native archive scan",
        "Require actual two-case execution and confirmed daemon cleanup"),
    ("owned-gitlab-acceptance.yml", "GitLab CE 19.5.1 / actual public template",
        "Execute actual owned GitLab approval cohort"),
    ("owned-gitlab-acceptance.yml", "GitLab CE 19.5.1 / actual public template",
        "Require executed GitLab cohort and original platform evidence"),
    ("native-configuration-product.yml", "Installed configuration product / Linux x86_64",
        "Require eleven executed current-revision cases and original evidence")])
@pytest.mark.parametrize("fault", ["missing", "skipped"])
def test_EveryNewProductExecutionAndOriginalEvidenceStepIsIndependentlyRequired(
    workflow, job, step, fault
):
    """Each actual product step must execute; an unrelated green setup cannot replace it."""

    runs, jobs, fetch = GateInputs()
    selected = runs[workflow]["workflow_runs"][0]
    row = next(row for row in jobs[selected["id"]]["jobs"] if row["name"] == job)
    matches = [candidate for candidate in row["steps"] if candidate["name"] == step]
    assert len(matches) == 1, "The exact independently named product step must be in the allowlist"

    if fault == "missing":
        row["steps"].remove(matches[0])

    else:
        matches[0]["conclusion"] = "skipped"

    with pytest.raises(ValueError, match="execution steps"):
        delivery.MasterChecks(SHA, fetch)


@pytest.mark.parametrize("fault", ["missing-run", "older-success", "wrong-commit", "fork", "pr",
    "develop", "wrong-file", "pending", "failed", "bool-id", "missing-job", "skip-job",
    "failed-job", "missing-step", "skip-step", "empty-steps", "incomplete-page", "bool-count"])
def test_MasterEvidenceRejectsMissingSkippedOrForeignExecution(fault):
    """Old green summaries and skipped jobs/steps cannot establish release acceptance."""

    runs, jobs, fetch = GateInputs()
    run = runs["python-quality.yml"]["workflow_runs"][0]
    job = jobs[1]["jobs"][0]

    if fault == "missing-run":
        runs["python-quality.yml"]["workflow_runs"] = []

    elif fault == "older-success":
        latest = copy.deepcopy(run)
        latest.update(run_number=6, conclusion="failure")
        runs["python-quality.yml"]["workflow_runs"].append(latest)
        runs["python-quality.yml"]["total_count"] = 2

    elif fault in {"wrong-commit", "pr", "develop", "wrong-file", "pending", "failed", "bool-id"}:
        key, value = {"wrong-commit": ("head_sha", "d" * 40), "pr": ("event", "push"),
            "develop": ("head_branch", "other"), "wrong-file": ("path", "foreign.yml"),
            "pending": ("status", "in_progress"), "failed": ("conclusion", "failure"),
            "bool-id": ("id", True)}[fault]
        run[key] = value

    elif fault == "fork":
        run["head_repository"]["full_name"] = "foreign/1337"

    elif fault == "missing-job":
        job["name"] = "A different successful job"

    elif fault in {"skip-job", "failed-job"}:
        job["conclusion"] = "skipped" if fault == "skip-job" else "failure"

    elif fault == "missing-step":
        job["steps"][0]["name"] = "No actual quality gate"

    elif fault == "skip-step":
        job["steps"][0]["conclusion"] = "skipped"

    elif fault == "empty-steps":
        job["steps"] = []

    else:
        jobs[1]["total_count"] = True if fault == "bool-count" else 1000

    with pytest.raises(ValueError):
        delivery.MasterChecks(SHA, fetch)


def Distributions(root, *, version=VERSION, wheel_version=None, sdist_name="1337",
                  duplicate=False):
    """Build tiny marked metadata archives; these are never installed or uploaded."""

    root.mkdir()
    wheel = root / f"1337-{version}-py3-none-any.whl"
    metadata = f"Name: 1337\nVersion: {wheel_version or version}\nRequires-Python: >=3.11\n"

    with zipfile.ZipFile(wheel, "w") as archive:
        name = f"1337-{version}.dist-info/METADATA"
        archive.writestr(name, metadata)

        if duplicate:
            with pytest.warns(UserWarning, match="Duplicate name"):
                archive.writestr(name, metadata)

    with tarfile.open(root / f"1337-{version}.tar.gz", "w:gz") as archive:
        raw = f"Name: {sdist_name}\nVersion: {version}\nRequires-Python: >=3.11\n".encode()
        member = tarfile.TarInfo(f"1337-{version}/PKG-INFO")
        member.size = len(raw)
        archive.addfile(member, io.BytesIO(raw))


def Bundle(root):
    """Seal one finite synthetic artifact handoff with actual-shaped source evidence."""

    root.mkdir()
    Distributions(root / "dist")
    _, _, fetch = GateInputs()
    docs, transfer = DocumentationInputs(root.with_name(root.name + "-documentation"))

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(delivery, "VerifyDocumentationTransfer", lambda *args: transfer)

        return delivery.Seal(root, SOURCE, delivery.MasterChecks(SHA, fetch),
            LocalInstall(root / "dist/1337-0.3.0-py3-none-any.whl"), CARD.encode(), docs)


def DocumentationInputs(directory):
    """Create a marked transfer pair; archive validity is owned by its separate verifier tests."""

    directory.mkdir()
    name = "1337-0.3.0-api-docs.tar.gz"
    raw = b"marked synthetic documentation archive, never publish"
    (directory / name).write_bytes(raw)
    transfer = {"filename": name, "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw), "version": VERSION, "revision": SHA, "tree": TREE,
        "source_date_epoch": SOURCE["source_date_epoch"]}
    delivery.WriteJson(directory / "1337-0.3.0-api-docs.manifest.json", transfer)

    return directory, transfer


def test_OriginalDocumentationDelegatesExactReleaseProvenanceToSharedVerifier(
    tmp_path, monkeypatch
):
    """Reuse the archive owner's strict verifier with exact source/time and no second render."""

    directory, transfer = DocumentationInputs(tmp_path / "docs")
    calls = []

    def Verify(*arguments):
        """Observe the exact shared public verifier contract without claiming archive execution."""

        calls.append(arguments)

        return transfer

    monkeypatch.setattr(delivery.importlib, "import_module", lambda name: SimpleNamespace(
        VerifyVersionTransfer=Verify))
    assert delivery.VerifyDocumentationTransfer(directory, SOURCE) == transfer, (
        "The original shared archive verifier must own release-documentation admission")
    assert calls == [(directory / transfer["filename"],
        directory / "1337-0.3.0-api-docs.manifest.json", SHA, TREE, VERSION,
        SOURCE["source_date_epoch"])], (
        "Archive provenance must bind exact commit, tree, version and source timestamp")


def test_OriginalDocumentationRejectsUnlistedTransferFilesBeforeVerifier(tmp_path):
    """A downloaded artifact cannot smuggle extra release assets beyond the declared pair."""

    directory, _ = DocumentationInputs(tmp_path / "docs")
    (directory / "unlisted.txt").write_text("marked extra", encoding="utf-8")

    with pytest.raises(ValueError, match="exact original archive/manifest pair"):
        delivery.VerifyDocumentationTransfer(directory, SOURCE)


@pytest.mark.parametrize("fault", [None, "missing", "duplicate", "older-attempt", "expired",
    "foreign-run", "foreign-commit", "incomplete", "bool-id"])
def test_DocumentationArtifactBindsExactMasterRunAttemptAndImmutableIdentity(fault):
    """An old, duplicated, expired or foreign API archive cannot inherit a current master gate."""

    _, _, fetch = GateInputs()
    checks = delivery.MasterChecks(SHA, fetch)
    artifact = {"id": 123, "name": f"api-docs-{SHA}-2", "expired": False, "size_in_bytes": 1024,
        "workflow_run": {"id": 102, "head_sha": SHA}}
    response = {"total_count": 1, "artifacts": [artifact]}

    if fault == "missing":
        response = {"total_count": 0, "artifacts": []}

    elif fault == "duplicate":
        response["artifacts"].append(copy.deepcopy(artifact))
        response["total_count"] = 2

    elif fault == "older-attempt":
        artifact["name"] = f"api-docs-{SHA}-1"

    elif fault == "expired":
        artifact["expired"] = True

    elif fault in {"foreign-run", "foreign-commit"}:
        artifact["workflow_run"]["id" if fault == "foreign-run" else "head_sha"] = (
            999 if fault == "foreign-run" else "c" * 40)

    elif fault == "incomplete":
        response["total_count"] = 1000

    elif fault == "bool-id":
        artifact["id"] = True

    if fault is None:
        assert delivery.DocumentationArtifact(SOURCE, checks, lambda path: response) == {
            "artifact_id": 123, "run_id": 102, "name": f"api-docs-{SHA}-2"}, (
            "The download must select the exact immutable artifact, never a name-only fallback")

    else:
        with pytest.raises(ValueError):
            delivery.DocumentationArtifact(SOURCE, checks, lambda path: response)


def LocalInstall(wheel):
    """Construct a marked pip-shaped fixture, never claim an actual installation occurred."""

    return {"version": VERSION, "state": "verified-installed-demo", "source": "local-wheel",
        "pip_install": {"install": [{"metadata": {"name": "1337", "version": VERSION},
            "download_info": {"url": wheel.absolute().as_uri(), "archive_info": {
                "hashes": {"sha256": hashlib.sha256(wheel.read_bytes()).hexdigest()}}}}]}}


def test_WheelReplacementAfterInstallationRefusesBeforeSealing(tmp_path):
    """Same Name/Version/Python metadata cannot transfer wheel A's actual-install proof to B."""

    root = tmp_path / "bundle"
    root.mkdir()
    Distributions(root / "dist")
    wheel = root / "dist/1337-0.3.0-py3-none-any.whl"
    smoke = LocalInstall(wheel)

    with zipfile.ZipFile(wheel, "a") as changed:
        changed.writestr("fuzzy1337/marked_replacement.py", "MARKED_TEST_ONLY = True\n")

    assert delivery.DistributionMetadata(root / "dist", VERSION, ">=3.11")["version"] == VERSION, (
        "The counterexample must keep matching original metadata while changing wheel bytes")
    _, _, fetch = GateInputs()

    with pytest.raises(ValueError, match="installed local wheel differs"):
        delivery.Seal(root, SOURCE, delivery.MasterChecks(SHA, fetch), smoke, CARD.encode(),
                      tmp_path / "unused-documentation")

    assert set(path.name for path in root.iterdir()) == {"dist"}, (
        "An unbound wheel must not receive a sealed manifest, checksums or release evidence")


@pytest.mark.parametrize("fault", [None, "index-source", "multiple", "name", "version",
                                   "url", "hash"])
def test_PrepublicationLocalInstallBindsExactSourcePathPackageAndOriginalBytes(tmp_path, fault):
    """The original local pip report is independent proof before a publisher can upload bytes."""

    Distributions(tmp_path / "dist")
    wheel = tmp_path / "dist/1337-0.3.0-py3-none-any.whl"
    smoke = LocalInstall(wheel)
    package = smoke["pip_install"]["install"][0]

    if fault == "index-source":
        smoke["source"] = "pypi"

    elif fault == "multiple":
        smoke["pip_install"]["install"].append(copy.deepcopy(package))

    elif fault in {"name", "version"}:
        package["metadata"][fault] = "foreign"

    elif fault == "url":
        package["download_info"]["url"] = (tmp_path / "different.whl").as_uri()

    elif fault == "hash":
        package["download_info"]["archive_info"]["hashes"]["sha256"] = "0" * 64

    if fault is None:
        delivery.VerifyLocalInstall(smoke, wheel, VERSION)

    else:
        with pytest.raises(ValueError):
            delivery.VerifyLocalInstall(smoke, wheel, VERSION)


def test_ReleaseHandoffKeepsOriginalDistributionMetadataAndByteDigests(tmp_path):
    """One sealed producer handoff verifies without rebuilding its two distribution archives."""

    root = tmp_path / "bundle"
    receipt = Bundle(root)
    manifest = delivery.Verify(root, receipt["checksums_sha256"])
    assert manifest["source"] == SOURCE and len(manifest["files"]) == 9, (
        "The manifest must retain exact distributions, source, installed and validation evidence")
    assert delivery.VALIDATION_MARKER not in (root / "RELEASE_NOTES.md").read_text(
        encoding="utf-8"), (
        "Published notes must contain actual master validation links rather than a draft marker")
    assert "named execution jobs passed" in (root / "RELEASE_NOTES.md").read_text(
        encoding="utf-8"), (
        "The release card must name the exact accepted master workflow evidence")


@pytest.mark.parametrize("fault", ["changed-wheel", "extra", "missing", "checksums", "hash",
    "manifest", "symlink", "hidden", "hardlink"])
def test_HandoffVerificationRefusesTamperAndUnlistedMaterial(tmp_path, fault):
    """The independent producer digest and closed inventory bind every handed-off byte."""

    root = tmp_path / "bundle"
    receipt = Bundle(root)

    if fault == "changed-wheel":
        (root / "dist/1337-0.3.0-py3-none-any.whl").write_bytes(b"changed")

    elif fault in {"extra", "hidden"}:
        (root / ("extra.txt" if fault == "extra" else ".hidden")).write_text(
            "unlisted", encoding="utf-8")

    elif fault == "missing":
        (root / "source.json").unlink()

    elif fault == "checksums":
        (root / "SHA256SUMS").write_text("foreign checksum list", encoding="utf-8")

    elif fault == "manifest":
        (root / "release-manifest.json").write_text("{}", encoding="utf-8")

    elif fault == "symlink":
        (root / "linked").symlink_to(root / "source.json")

    elif fault == "hardlink":
        (root / "linked").hardlink_to(root / "source.json")

    else:
        receipt["checksums_sha256"] = "0" * 64

    with pytest.raises(ValueError):
        delivery.Verify(root, receipt["checksums_sha256"])


@pytest.mark.parametrize("fault", ["wheel-version", "sdist-name", "duplicate", "python"])
def test_DistributionMetadataMustMatchTheAnnotatedRelease(tmp_path, fault):
    """Labels and archive filenames cannot substitute for exact original distribution headers."""

    root = tmp_path / "dist"
    Distributions(root, wheel_version="0.2.1" if fault == "wheel-version" else VERSION,
        sdist_name="foreign" if fault == "sdist-name" else "1337", duplicate=fault == "duplicate")

    with pytest.raises(ValueError):
        delivery.DistributionMetadata(root, VERSION, ">=3.12" if fault == "python" else ">=3.11")


def IndexInstall(manifest):
    """Describe a marked public-index pip report whose artifact hash is independently known."""

    digest = manifest["files"]["dist/1337-0.3.0-py3-none-any.whl"]["sha256"]

    return {"source": "pypi", "state": "verified-installed-demo", "version": VERSION,
        "pip_install": {"install": [{"metadata": {"name": "1337", "version": VERSION},
            "download_info": {"url": "https://files.pythonhosted.org/packages/owned/package.whl",
                "archive_info": {"hashes": {"sha256": digest}}}}]}}


@pytest.mark.parametrize("fault", [None, "local", "version", "multiple", "digest", "http",
    "foreign-host", "credentials", "query"])
def test_PostPyPIInstallRequiresOriginalWheelAndPublicIndex(tmp_path, fault):
    """A clean installed version alone cannot authenticate which wheel PyPI actually supplied."""

    root = tmp_path / "bundle"
    receipt = Bundle(root)
    manifest = delivery.Verify(root, receipt["checksums_sha256"])
    smoke = IndexInstall(manifest)
    package = smoke["pip_install"]["install"][0]

    if fault == "local":
        smoke["source"] = "local-wheel"

    elif fault == "version":
        package["metadata"]["version"] = "0.2.1"

    elif fault == "multiple":
        smoke["pip_install"]["install"].append(copy.deepcopy(package))

    elif fault == "digest":
        package["download_info"]["archive_info"]["hashes"]["sha256"] = "0" * 64

    elif fault is not None:
        package["download_info"]["url"] = {
            "http": "http://files.pythonhosted.org/packages/file.whl",
            "foreign-host": "https://foreign.invalid/packages/file.whl",
            "credentials": "https://user:synthetic@files.pythonhosted.org/packages/file.whl",
            "query": "https://files.pythonhosted.org/packages/file.whl?different=1"}[fault]

    if fault is None:
        delivery.VerifyIndexInstall(smoke, manifest)

    else:
        with pytest.raises(ValueError):
            delivery.VerifyIndexInstall(smoke, manifest)


@pytest.mark.parametrize("raw", [b"", b"{}" * 2, b"[]", b'{"a":1,"a":2}', b'{"x":NaN}',
                                b"x" * (delivery.MAX_JSON_BYTES + 1)],
    ids=("empty", "two-objects", "array", "duplicate", "nan", "oversized"))
def test_StrictReleaseJsonRefusesAmbiguousOrUnboundedData(raw):
    """Public release metadata cannot hide overwritten identities or unbounded decoder inputs."""

    with pytest.raises((ValueError, json.JSONDecodeError)):
        delivery.Json(raw)


def test_ReleaseApiRequiresExactRepositoryAndNoRedirects(monkeypatch):
    """A fake read token never leaves the fixed repository route or follows redirects."""

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    with pytest.raises(ValueError, match="read-only GitHub token"):
        delivery.GitHubJson("/repos/Fuzzy-Technologies/1337/actions/runs")

    with pytest.raises(ValueError, match="this repository"):
        delivery.GitHubJson("/repos/foreign/1337/actions/runs")

    with pytest.raises(ValueError, match="redirects"):
        delivery.NoRedirect().redirect_request(None, None, 302, None, None, "https://foreign")


def test_WriteAndInvokeRetainNoClobberAndActualExitStatus(tmp_path, monkeypatch):
    """Release metadata refuses replacement and unexpected installed-command failure."""

    path = tmp_path / "new.json"
    delivery.WriteJson(path, {"actual": True})

    with pytest.raises(FileExistsError):
        delivery.WriteJson(path, {})

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=4))

    with pytest.raises(ValueError, match="unexpected exit"):
        delivery.Invoke(("inert",), tmp_path)

    retained = json.loads((tmp_path / "commands.jsonl").read_text(encoding="utf-8"))
    assert retained["argv"] == ["inert"] and retained["exit_code"] == 4, (
        "Even a rejected command must retain its exact invocation and actual exit status")


def SmokeCommands(root, monkeypatch, fault=None):
    """Provide deterministic CLI-shaped outputs; never claim these fixtures are real installs."""

    commands = []

    def Invoke(arguments, cwd, expected=0):
        """Emulate only the fixed bounded installed command family and its owned files."""

        commands.append((arguments, expected))
        response = ""

        if "install" in arguments:
            delivery.WriteJson(root / "pip-install.json", {"install": []})

        elif arguments[-1] == "--version":
            response = "1337 " + ("0.2.1" if fault == "version" else VERSION)

        elif "demo" in arguments:
            if expected == 3:
                response = json.dumps({"state": "denied", "failure": "approval_required"})

                if fault == "planning-created-root":
                    (root / "demo").mkdir()

            elif expected == 0:
                (root / "demo/reports").mkdir(parents=True)
                (root / "demo/reports/model.json").write_bytes(b'{"original":true}')
                response = json.dumps({"state": "completed",
                    "target_teardown_completed": fault != "teardown"})

            elif fault == "clobber":
                (root / "demo/reports/model.json").write_bytes(b"changed")

        elif "workspace" in arguments:
            response = json.dumps({"model_revision": 2 if fault == "revision" else 3})

        elif "export" in arguments:
            (root / "reopened.json").write_bytes(
                b"different" if fault == "export" else b'{"original":true}')

        return SimpleNamespace(stdout=response, returncode=expected)

    monkeypatch.setattr(delivery, "Invoke", Invoke)
    monkeypatch.setattr(delivery, "ProvisionLocalWheelRuntime", lambda *_: False)

    return commands


@pytest.mark.parametrize("local", [True, False], ids=("wheel", "index"))
def test_InstalledSmokeDeclaresIsolatedInputsAndChecksActualOutputs(tmp_path, monkeypatch, local):
    """The smoke coordinator fixes install provenance, approval, reopen and no-clobber checks."""

    root = tmp_path / "owned-install"
    commands = SmokeCommands(root, monkeypatch)
    wheel = tmp_path / "1337-0.3.0-py3-none-any.whl" if local else None
    result = delivery.Smoke(root, VERSION, wheel)
    assert result["state"] == "verified-installed-demo" and result["model_revision"] == 3, (
        "The result must be derived from the checked installed command outputs")
    assert result["source"] == ("local-wheel" if local else "pypi"), (
        "Local wheel validation and public index validation must remain distinct")
    installer = commands[1][0]
    assert "--isolated" in installer and "--no-deps" in installer and (
        "--no-cache-dir" in installer and installer[installer.index("--retries") + 1] == "0"
    ), "The clean install must avoid ambient pip settings, dependencies, cache and hidden retries"
    assert ("--no-index" in installer) is local and (
        installer[-1] == (str(wheel) if local else "1337==0.3.0")
    ), "The exact local artifact or exact public release version must be selected"
    assert len(commands) == 10 and commands[5][1] == 3 and commands[-1][1] == 2, (
        "Planning refusal and existing-root refusal must be required actual outcomes")


@pytest.mark.parametrize("fault", ["version", "planning-created-root", "teardown", "revision",
                                  "export", "clobber"])
def test_InstalledSmokeRefusesBrokenProductOutcomes(tmp_path, monkeypatch, fault):
    """No installed version, target cleanup, revision, report or no-clobber error becomes green."""

    root = tmp_path / "owned-install"
    SmokeCommands(root, monkeypatch, fault)

    with pytest.raises(ValueError):
        delivery.Smoke(root, VERSION)


def test_InstalledSmokeRefusesExistingRootAndInvalidVersion(tmp_path):
    """A rerun never resets an existing install root or broadens the selected version."""

    with pytest.raises(ValueError, match="new owned directory"):
        delivery.Smoke(tmp_path, VERSION)

    with pytest.raises(ValueError, match="exact version"):
        delivery.Smoke(tmp_path / "missing", "0.3.0a1")


def test_ReleaseWorkflowSeparatesBuildRegistryAndGitHubAuthority():
    """The actual workflow never publishes from PRs, rebuilds after approval or shares OIDC."""

    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    events = workflow.get("on", workflow.get(True))
    assert events["push"] == {"tags": ["v*"]} and set(events) == {
        "push", "workflow_dispatch"}, "Only existing-tag push or explicit continuation may publish"
    assert events["workflow_dispatch"]["inputs"]["version"]["options"] == ["0.3.0"], (
        "Manual continuation cannot select another version")
    assert workflow["permissions"] == {"contents": "read"}, "Default authority must be read-only"
    assert workflow["concurrency"]["cancel-in-progress"] is False, (
        "An in-progress registry upload must not be cancelled by a later same-tag attempt")
    jobs = workflow["jobs"]
    assert set(jobs) == {"preflight", "build", "recover", "handoff", "publish-pypi",
                         "verify-pypi", "github-release"}, (
        "Preflight, build, upload, actual-index verification and release publication are separate")
    assert jobs["build"]["needs"] == "preflight" and "if" not in jobs["preflight"], (
        "A manual branch dispatch must fail preflight instead of skipping publication green")
    assert jobs["build"]["permissions"] == {
        "contents": "read", "actions": "read", "pull-requests": "read"}, (
        "Build and master acceptance must have no publication token")
    originalDocs = next(step for step in jobs["build"]["steps"] if step.get("name") == (
        "Download only that exact original documentation attempt"))
    assert originalDocs["with"] == {
        "artifact-ids": "${{ steps.documentation.outputs.artifact_id }}",
        "run-id": "${{ steps.documentation.outputs.run_id }}",
        "github-token": "${{ github.token }}", "path": "${{ runner.temp }}/release-documentation",
        "digest-mismatch": "error"}, (
        "The API archive must come from the immutable accepted master run/attempt artifact")
    publish = jobs["publish-pypi"]
    assert publish["needs"] == "handoff" and publish["permissions"] == {"id-token": "write"}, (
        "Only the separate publisher may obtain the project-bound OIDC identity")
    assert publish["environment"] == {"name": "pypi", "url": "https://pypi.org/p/1337"}, (
        "PyPI-side publisher configuration must name the exact protected workflow environment")
    assert len(publish["steps"]) == 3 and all("checkout" not in str(step.get("uses", ""))
        for step in publish["steps"]), "The OIDC job cannot build, install or check out source"
    action = publish["steps"][-1]
    assert action["uses"] == (
        "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086"
    ) and action["with"] == {"packages-dir": "release-bundle/dist/", "attestations": True,
        "skip-existing": False, "verify-metadata": True}, (
        "The checksum-pinned publisher must attest exact artifacts and refuse existing versions")
    assert jobs["verify-pypi"]["needs"] == ["handoff", "publish-pypi"] and (
        jobs["github-release"]["needs"] == ["handoff", "verify-pypi"]
    ), "GitHub release publication must wait for actual PyPI clean-install verification"
    assert jobs["github-release"]["permissions"] == {"contents": "write"}, (
        "GitHub asset publication has no PyPI OIDC or unrelated write privilege")
    command = jobs["github-release"]["steps"][-1]["run"]
    assert "gh release create" in command and "--verify-tag" in command and "--latest" in (
        command), "GitHub publication must reuse the existing verified tag without update semantics"
    assert "/api-docs/1337-$RELEASE_VERSION-api-docs.tar.gz" in command and (
        "/api-docs/1337-$RELEASE_VERSION-api-docs.manifest.json" in command
    ), "Only GitHub release publication may expose the verified versioned API pair"


@pytest.mark.parametrize("command", ["source", "gates", "smoke", "seal", "verify", "verify-index",
                                     "docs-artifact"])
def test_ReleaseCliDispatchKeepsExplicitOwnedInputs(tmp_path, monkeypatch, command):
    """The CLI dispatches only the declared finite operation and writes a new result."""

    for name in ("source", "checks", "smoke"):
        delivery.WriteJson(tmp_path / (name + ".json"), {"inert": True})

    (tmp_path / "card.md").write_text(CARD, encoding="utf-8")
    expected = {"observed": command}
    monkeypatch.setattr(delivery, "SourceFacts", lambda *args: expected)
    monkeypatch.setattr(delivery, "MasterChecks", lambda *args: expected)
    monkeypatch.setattr(delivery, "Smoke", lambda *args: expected)
    monkeypatch.setattr(delivery, "Seal", lambda *args: expected)
    monkeypatch.setattr(delivery, "Verify", lambda *args: expected)
    monkeypatch.setattr(delivery, "VerifyIndexInstall", lambda *args: None)
    monkeypatch.setattr(delivery, "DocumentationArtifact", lambda *args: expected)
    output = tmp_path / "output.json"
    assert delivery.Main([command, "--root", str(tmp_path), "--source",
        str(tmp_path / "source.json"), "--checks", str(tmp_path / "checks.json"), "--smoke",
        str(tmp_path / "smoke.json"), "--card", str(tmp_path / "card.md"), "--output",
        str(output), "--documentation", str(tmp_path)]) == 0, (
        "The finite command must report its actual successful dispatch")
    assert json.loads(output.read_bytes()) == expected, "The retained result must match dispatch"


@pytest.mark.parametrize("requirement", [None, "fuzzyroutines==2.1.0"])
def test_LocalWheelRuntimeUsesOnlyExactOriginalMetadataAndOfflineCache(
    tmp_path, monkeypatch, requirement,
):
    """Historical wheels stay dependency-free; current wheels provision their exact library."""

    monkeypatch.delenv("FUZZY1337_RUNTIME_WHEELHOUSE", raising=False)

    wheel = tmp_path / "original.whl"
    metadata = "Metadata-Version: 2.5\nName: 1337\nVersion: 0.4.0\n"

    if requirement is not None:
        metadata += "Requires-Dist: " + requirement + "\n"

    metadata += "Requires-Dist: PyYAML==6.0.3; extra == 'openapi-yaml'\n"

    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("1337-0.4.0.dist-info/METADATA", metadata)

    commands = []
    monkeypatch.setattr(delivery.shutil, "which", lambda _: "/owned/uv")
    monkeypatch.setattr(delivery, "Invoke", lambda arguments, cwd, **options:
        commands.append((arguments, options)))
    python = tmp_path / "environment/bin/python"
    assert delivery.ProvisionLocalWheelRuntime(wheel, python, tmp_path) is (
        requirement is not None
    ), "Runtime preparation must follow the selected original wheel, including historical absence"
    expected = (("/owned/uv", "--offline", "--no-config", "--no-python-downloads", "sync",
        "--project", str(Path(delivery.__file__).resolve().parents[1]), "--locked", "--no-dev",
        "--no-install-project", "--inexact"),
        {"project_environment": tmp_path / "environment"})
    assert commands == ([] if requirement is None else [expected]), (
        "Runtime preparation must use the exact locked cache and preserve the isolated app wheel"
    )


@pytest.mark.parametrize("fault", ["missing-metadata", "extra-metadata", "oversized-metadata",
                                  "changed-pin", "no-uv"])
def test_LocalWheelRuntimeRefusesAmbiguousRequirementsOrMissingProvisioner(
    tmp_path, monkeypatch, fault,
):
    """Runtime uncertainty fails before installation instead of pretending dependency success."""

    monkeypatch.delenv("FUZZY1337_RUNTIME_WHEELHOUSE", raising=False)

    wheel = tmp_path / "original.whl"
    metadata = "Metadata-Version: 2.5\nName: 1337\nVersion: 0.4.0\nRequires-Dist: "
    metadata += "fuzzyroutines==" + ("2.0.0" if fault == "changed-pin" else "2.1.0") + "\n"

    if fault == "oversized-metadata":
        metadata += "x" * 262144

    with zipfile.ZipFile(wheel, "w") as archive:
        if fault != "missing-metadata":
            archive.writestr("1337-0.4.0.dist-info/METADATA", metadata)

        if fault == "extra-metadata":
            archive.writestr("other-0.4.0.dist-info/METADATA", metadata)

    monkeypatch.setattr(delivery.shutil, "which", lambda _: None if fault == "no-uv" else "/uv")
    commands = []
    monkeypatch.setattr(delivery, "Invoke", lambda arguments, cwd: commands.append(arguments))

    with pytest.raises(ValueError):
        delivery.ProvisionLocalWheelRuntime(wheel, tmp_path / "python", tmp_path)

    assert commands == [], "Unknown wheel metadata or unavailable uv must not launch an installer"


def test_LocalWheelRuntimeReportsOfflinePreparationFailureWithoutFallback(tmp_path, monkeypatch):
    """A cold cache preserves its failed command and offers explicit setup without networking."""

    monkeypatch.delenv("FUZZY1337_RUNTIME_WHEELHOUSE", raising=False)

    wheel = tmp_path / "original.whl"

    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("1337-0.4.0.dist-info/METADATA", "Metadata-Version: 2.5\n"
            "Name: 1337\nVersion: 0.4.0\nRequires-Dist: fuzzyroutines==2.1.0\n")

    commands = []
    monkeypatch.setattr(delivery.shutil, "which", lambda _: "/owned/uv")

    def Failed(arguments, cwd, **options):
        """Retain the single actual offline attempt without simulating cached success."""

        commands.append(arguments)

        raise ValueError("cache miss")

    monkeypatch.setattr(delivery, "Invoke", Failed)

    with pytest.raises(ValueError, match="run uv sync --locked") as failure:
        delivery.ProvisionLocalWheelRuntime(wheel, tmp_path / "python", tmp_path)

    assert str(failure.value.__cause__) == "cache miss" and len(commands) == 1, (
        "A cache miss must retain its cause and cannot launch an implicit index retry"
    )
    assert "--offline" in commands[0], "Runtime test preparation must remain network-free"


@pytest.mark.parametrize("profile,commit", [("unknown", SHA), ("", SHA),
    ("v0.3.0-original", SHA)])
def test_MasterEvidenceRejectsUnknownOrForeignHistoricalProfiles(profile, commit):
    """A historical matrix cannot bypass current gates for any arbitrary source commit."""

    def NoFetch(_):
        """Refuse to consult any service for a caller-selected invalid evidence profile."""

        pytest.fail("Invalid gate profiles must fail before network inspection")

    with pytest.raises(ValueError, match="supported source-bound gate profile"):
        delivery.MasterChecks(commit, NoFetch, profile=profile)


@pytest.mark.parametrize("fault", [None, "foreign-directory", "changed-bytes", "symlink",
    "missing", "changed-pin", "ambiguous", "foreign-name", "changed-size"])
def test_ImageWheelhouseUsesOnlyPhysicalHashLockedBytesWithoutCache(
    tmp_path, monkeypatch, fault,
):
    """A no-cache image installs only its original locked library and never falls back online."""

    wheel = tmp_path / "app.whl"

    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("1337-0.3.0.dist-info/METADATA", "Name: 1337\nVersion: 0.3.0\n"
            "Requires-Dist: fuzzyroutines==2.1.0\n")

    wheelhouse = tmp_path / "image-runtime-wheels"
    wheelhouse.mkdir()
    name = "fuzzyroutines-2.1.0-py3-none-any.whl"
    artifact = wheelhouse / name
    raw = b"inert pure-test artifact; no runtime installation is claimed"
    artifact.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    lockedName = "foreign.whl" if fault == "foreign-name" else name
    lockedVersion = "2.0.0" if fault == "changed-pin" else "2.1.0"
    lockedSize = len(raw) + (1 if fault == "changed-size" else 0)
    lock = ('[[package]]\nname="fuzzyroutines"\nversion="' + lockedVersion + '"\n'
        'wheels=[{url="https://files.pythonhosted.org/packages/owned/' + lockedName + '", '
        'hash="sha256:' + digest + '", size=' + str(lockedSize) + '}]\n').encode()

    if fault == "ambiguous":
        lock += lock

    if fault == "changed-bytes":
        artifact.write_bytes(b"changed")

    if fault in ("missing", "symlink"):
        artifact.unlink()

    if fault == "symlink":
        artifact.symlink_to(wheel)

    monkeypatch.setattr(delivery, "RUNTIME_WHEELHOUSE", wheelhouse)
    monkeypatch.setenv("FUZZY1337_RUNTIME_WHEELHOUSE",
        str(tmp_path / "foreign") if fault == "foreign-directory" else str(wheelhouse))
    monkeypatch.setenv("UV_NO_CACHE", "1")
    originalRead = delivery.Read

    def Read(path, maximum=delivery.MAX_FILE_BYTES):
        """Substitute only a handwritten lock; artifact bytes and alias checks remain real."""

        return lock if path.name == "uv.lock" else originalRead(path, maximum)

    monkeypatch.setattr(delivery, "Read", Read)
    commands = []
    monkeypatch.setattr(delivery, "Invoke", lambda arguments, cwd:
        commands.append(arguments))
    python = tmp_path / "isolated/bin/python"

    if fault is not None:
        with pytest.raises((ValueError, FileNotFoundError)):
            delivery.ProvisionLocalWheelRuntime(wheel, python, tmp_path)

        assert commands == [], "Uncertain wheelhouse material cannot reach any installer or cache"

        return

    assert delivery.ProvisionLocalWheelRuntime(wheel, python, tmp_path) is True, (
        "Only the explicit successfully verified image wheelhouse may provide the runtime"
    )
    requirements = tmp_path / "runtime-requirements.txt"
    assert requirements.read_text() == (
        "fuzzyroutines @ " + artifact.as_uri() + " --hash=sha256:" + digest + "\n"
    ), "Installer requirements must bind one exact local artifact to its source-lock hash"
    assert commands == [(str(python), "-m", "pip", "--isolated", "install", "--no-index",
        "--no-deps", "--require-hashes", "--requirement", str(requirements))], (
        "The image path must avoid uv caches, external indexes and unverified dependency lookup"
    )


@pytest.mark.parametrize("fault", ["wrong-pr", "wrong-title", "no-merge", "duplicate-merge",
    "wrong-head", "wrong-base", "different-tree", "wrong-merge", "bad-publication", "missing-page",
    "no-page", "fork", "invalid-landed", "bad-array", "partial-associations"])
def test_PromotionCannotBorrowAnotherPrTreeParentOrPublication(fault):
    """Require the actual merged PR, both tested parents, landed tree and exact Pages push."""

    runs, _, fetch = GateInputs()
    run = runs["python-quality.yml"]["workflow_runs"][0]

    if fault == "wrong-pr":
        run["display_title"] = "pull_request 18 " + MERGE

    elif fault == "wrong-title":
        run["display_title"] = "pull_request 17 not-a-commit"

    elif fault == "bad-publication":
        runs["publication"]["workflow_runs"][0]["conclusion"] = "failure"

    elif fault == "no-page":
        runs["publication"]["workflow_runs"] = []

    def Read(path):
        """Mutate independent custody data without changing another workflow's observation."""

        data = fetch(path)

        if "/pulls?" in path:
            item = data["items"][0]

            if fault == "no-merge":
                item["merged_at"] = None

            elif fault == "duplicate-merge":
                data["items"].append(item)

            elif fault == "partial-associations":
                data["items"] *= 100

            elif fault == "fork":
                item["head"]["repo"] = {"full_name": "foreign/repository"}

            elif fault == "bad-array":
                data["items"] = {}

        if path.endswith("/git/commits/" + MERGE):
            if fault == "wrong-head":
                data["parents"][1]["sha"] = SHA

            elif fault == "wrong-base":
                data["parents"][0]["sha"] = SHA

            elif fault == "different-tree":
                data["tree"]["sha"] = SHA

            elif fault == "wrong-merge":
                data["sha"] = HEAD

        if path.endswith("/git/commits/" + SHA) and fault == "invalid-landed":
            data["parents"] = []

        if (fault == "missing-page" and "workflows/documentation.yml" in path
            and "event=push" in path):
            data["total_count"] = 2

        return data

    with pytest.raises(ValueError):
        delivery.MasterChecks(SHA, Read)


def test_PromotionJsonRequiresAnOriginalArrayWithoutDuplicateKeys():
    """Only the GitHub association array receives a distinct explicit decoding contract."""

    assert delivery.Json(b'[{"number":7}]', array=True) == {"items": [{"number": 7}]}, (
        "Original PR metadata must survive a strict bounded decode")

    for raw in (b'{}', b'[{"number":7,"number":8}]', b'[], "extra": 1'):
        with pytest.raises(ValueError):
            delivery.Json(raw, array=True)

@pytest.mark.parametrize("profile", ["current", "v0.4.0-original"])
@pytest.mark.parametrize("fault", [None, "foreign-sha", "missing-lifecycle", "failed-pages"])
def test_PublishedV040UsesItsOriginalNamedPushGate(profile, fault):
    """The actual 0.4.0 tag predates PR receipts and has its own exact master push contract."""

    sha = delivery.ORIGINAL_V040_COMMIT
    names = {f"Python {version} / {system}" for version, system in
             (("3.13", "ubuntu-24.04"), ("3.14", "ubuntu-24.04"), ("3.13", "macos-15"),
              ("3.13", "windows-2022"))}
    jobs = {1: {**{name: ["Run repository quality gate"] for name in names},
                "Synthetic lab lifecycle": ["Verify saved workspace lifecycle"],
                "Container configuration and quality": ["Run container quality gate"]},
            2: {"deterministic-documentation": [
                "Build a reproducible static reference from a clean installed wheel",
                "Compose and verify the single Pages artifact"],
                "deploy-pages": ["Deploy"]}}

    def Fetch(path):
        """Only the fixed original workflow attempts and named jobs are available."""

        if "/workflows/" in path:
            filename = path.split("/workflows/")[1].split("/")[0]
            assert filename in ("python-quality.yml", "documentation.yml"), (
                "The v0.4.0 release used only the Python quality and documentation workflows")
            assert f"head_sha={sha}&event=push&branch=master&per_page=100" in path, (
                "Historical release evidence must select the master push for the v0.4.0 commit")
            runId = 1 if filename == "python-quality.yml" else 2
            return {"total_count": 1, "workflow_runs": [{"id": runId,
                "run_number": 3, "run_attempt": 1, "event": "push", "head_branch": "master",
                "head_sha": HEAD if fault == "foreign-sha" else sha,
                "head_repository": {"full_name": delivery.REPOSITORY},
                "path": ".github/workflows/" + filename,
                "status": "completed", "conclusion": "success"}]}

        number = int(path.split("/runs/")[1].split("/")[0])
        rows = [{"name": name, "status": "completed",
                 "conclusion": ("failure" if fault == "failed-pages" and name == "deploy-pages"
                                else "success"),
                 "steps": [{"name": step, "status": "completed", "conclusion": "success"}
                           for step in steps]} for name, steps in jobs[number].items()
                if fault != "missing-lifecycle" or name != "Synthetic lab lifecycle"]
        return {"total_count": len(rows), "jobs": rows}

    if fault:
        with pytest.raises(ValueError):
            delivery.MasterChecks(sha, Fetch, profile=profile)

    else:
        evidence = delivery.MasterChecks(sha, Fetch, profile=profile)
        assert evidence["commit"] == sha and evidence["event"] == "push", (
            "Accepted v0.4.0 evidence must identify the released commit and its push event")
        assert [row["run_id"] for row in evidence["accepted_workflows"]] == [1, 2], (
            "Expected the original Python quality run 1 followed by documentation run 2")
