# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Bind release source, executed master gates and immutable distribution handoffs.

This tool never creates a tag, grants publication authority or uploads a package.
The reviewed release workflow owns its separate PyPI and GitHub publication jobs.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tomllib
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from email.parser import BytesParser
from pathlib import Path

REPOSITORY = "Fuzzy-Technologies/1337"
PROJECT = "1337"
PYPI_INDEX = "https://pypi.org/simple"
RUNTIME_PROJECT = "fuzzyroutines"
RUNTIME_VERSION = "2.1.0"
RUNTIME_REQUIREMENT = f"{RUNTIME_PROJECT}=={RUNTIME_VERSION}"
RUNTIME_WHEEL = f"{RUNTIME_PROJECT}-{RUNTIME_VERSION}-py3-none-any.whl"
MAX_FILE_BYTES = 64 * 1024 * 1024
RUNTIME_WHEELHOUSE = Path("/opt/1337/runtime-wheels")
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_DOCUMENTATION_BYTES = 128 * 1024 * 1024
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
COMMIT = re.compile(r"[a-f0-9]{40}\Z")
VALIDATION_MARKER = "<!-- RELEASE_VALIDATION -->"
# The fixed 0.3.0 recovery receipt retains its original workflows and interpreter lanes.
ORIGINAL_MASTER_JOBS = {
    "python-quality.yml": {
        **{f"Python {python} / {system}": ("Run repository quality gate",)
           for python, system in (("3.11", "ubuntu-24.04"), ("3.14", "ubuntu-24.04"),
                                  ("3.12", "windows-2022"), ("3.13", "macos-15"))},
        "Offline browser page acceptance": (
            "Verify real browser descendant cancellation and timeout",
            "Verify real offline DOM and original source custody"),
        "Container configuration and quality": ("Run container quality gate",),
        "Synthetic lab lifecycle": (
            "Verify safe target contract", "Verify attack-path mini lifecycle"),
        "Pinned external target regression": (
            "Execute installed native scanner against three fresh pinned targets",
            "Execute one target-free installed Nuclei prerequisite",
            "Require original target-free Nuclei prerequisite evidence",
            "Execute six fresh comparative Nuclei application cases",
            "Require six original Nuclei application observations"),
    },
    "documentation.yml": {
        "deterministic-documentation": (
            "Build a reproducible static reference from a clean installed wheel",
            "Compose and verify the single Pages artifact"),
        "deploy-pages": (),
    },
    "nmap-acceptance.yml": {"Nmap 7.992 / owned TCP-connect product": (
        "Execute genuine SDK and installed CLI against pytest-owned loopback only",
        "Require every genuine SDK and raw profile case to execute")},
    "nuclei-acceptance.yml": {"Nuclei 3.4.10 / owned loopback": (
        "Execute genuine provider against pytest-owned loopback only",)},
    "trivy-acceptance.yml": {"Trivy 0.75.0 / owned offline archive": (
        "Run genuine adapter acceptance with no external network interface or route",
        "Require executed native configuration compatibility evidence")},
    "native-configuration-material.yml": {"Installed read helper / Linux x86_64": (
        "Require four executed cases and original bounded receipts",)},
    "native-configuration-product.yml": {"Installed configuration product / Linux x86_64": (
        "Require eleven executed current-revision cases and original evidence",)},
    "owned-gitlab-acceptance.yml": {"GitLab CE 19.5.1 / actual public template": (
        "Execute actual owned GitLab approval cohort",
        "Require executed GitLab cohort and original platform evidence")},
    "local-image-product.yml": {
        "Owned local Docker reference and separate native archive scan": (
            "Run installed product with private daemons and no external route",
            "Require actual two-case execution and confirmed daemon cleanup")},
    "owned-content-header-acceptance.yml": {
        "Installed fresh content header and relocated replay": (
            "Execute the one fresh installed content header pipeline",
            "Require one genuine pass and original pipeline result"),
        "Installed controlled actor mismatch without analysis Save": (
            "Execute the one fresh controlled actor mismatch",
            "Require two actual actor reads and a refusal without writes"),
        "Installed content analysis policy refusal without Save": (
            "Execute the one fresh content policy refusal",
            "Require one genuine refusal without interpretation or Save"),
        "Installed fixed content header and relocated negative replay": (
            "Execute the one fresh fixed content header pipeline",
            "Require one genuine fixed pass and original negative result"),
        "Installed body-decoy content header and relocated replay": (
            "Execute the one fresh body-decoy content header pipeline",
            "Require the original body-decoy Finding and historical replay"),
        "Installed content analysis approval refusal without Save": (
            "Execute the one fresh content approval refusal",
            "Require explicit False approval with independently granted authority"),
    },
    "zap-inert-acceptance.yml": {"Rootless static inert prerequisite": (
        "First serial genuine capability case", "Remaining independent genuine cases")},
}


ORIGINAL_V030_COMMIT = "04a2ea7f83fa57cda887e916df02daea8eb7313a"
MASTER_JOBS = {
    "python-quality.yml": {
        **{f"Python {python} / {system}": ("Run repository quality gate",)
           for python, system in (("3.13", "ubuntu-24.04"), ("3.14", "ubuntu-24.04"),
                                  ("3.13", "windows-2022"), ("3.13", "macos-15"))},
        "Container configuration and quality": ("Run container quality gate",),
        "Synthetic lab lifecycle": ("Verify saved workspace lifecycle",),
    },
    "documentation.yml": ORIGINAL_MASTER_JOBS["documentation.yml"],
}


def Json(raw: bytes) -> dict:
    """Decode one bounded strict object without duplicate keys or nonfinite constants.

    Args:
        raw: Original UTF-8 JSON bytes with a finite size limit.
    Returns:
        The unambiguous decoded metadata object.
    """

    def Pairs(values):
        """Reject duplicate object members before they can overwrite a release identity."""

        result = {}

        for key, value in values:
            if key in result:
                raise ValueError("Release JSON repeats a key")

            result[key] = value

        return result

    def Constant(value):
        """Reject JSON extensions that cannot identify a reproducible release."""

        raise ValueError("Release JSON contains a nonfinite constant")

    if type(raw) is not bytes or not 0 < len(raw) <= MAX_JSON_BYTES:
        raise ValueError("Release JSON exceeds its finite byte limit")

    value = json.loads(raw, object_pairs_hook=Pairs, parse_constant=Constant)

    if type(value) is not dict:
        raise ValueError("Release JSON must be an object")

    return value


def WriteJson(path: Path, value: dict) -> None:
    """Create new canonical public release metadata without replacing existing evidence.

    Args:
        path: New owned output file, which must not already exist.
        value: Finite public metadata to serialize canonically.
    """

    with path.open("xb") as output:
        output.write((json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())


def Read(path: Path, maximum: int = MAX_FILE_BYTES) -> bytes:
    """Read one bounded ordinary singly linked file without observed symbolic aliases.

    Args:
        path: Original material whose observed ancestry must not contain symlinks.
        maximum: Inclusive finite byte limit.
    Returns:
        Original bytes matching the observed ordinary file size.
    """

    for component in (*reversed(path.absolute().parents), path.absolute()):
        metadata = component.lstat()

        if stat.S_ISLNK(metadata.st_mode):
            raise ValueError("Release material cannot traverse symbolic links")

    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or not (
        0 <= metadata.st_size <= maximum
    ):
        raise ValueError("Release material must be a bounded singly linked ordinary file")

    with path.open("rb") as source:
        raw = source.read(maximum + 1)

    if len(raw) != metadata.st_size or len(raw) > maximum:
        raise ValueError("Release material changed or exceeded its byte limit")

    return raw


def Git(root: Path, *arguments: str) -> str:
    """Run a bounded read-only Git command with literal arguments and retained failure status.

    Args:
        root: Reviewed source checkout.
        *arguments: Explicit read-only Git operation and operands.
    Returns:
        Stripped standard output after successful completion.
    """

    return subprocess.run(("git", "-c", "core.fsmonitor=false", *arguments), cwd=root,
        check=True, capture_output=True, text=True, timeout=30).stdout.strip()


def SourceMetadata(root: Path, version: str) -> dict:
    """Require matching package/lock/changelog and structured card without inventing a tag.

    Args:
        root: Explicit reviewed checkout owning all selected release metadata.
        version: Exact canonical final X.Y.Z package version.
    Returns:
        Original validated project metadata; no source mutation or publication occurs.
    """

    if VERSION.fullmatch(version) is None:
        raise ValueError("Release metadata requires an exact final package version")

    project = tomllib.loads(Read(root / "pyproject.toml").decode())["project"]
    lock = tomllib.loads(Read(root / "uv.lock").decode())
    locked = [item for item in lock["package"] if item["name"] == PROJECT]
    card = Read(root / "docs/releases" / ("v" + version + ".md")).decode()

    if project["name"] != PROJECT or project["version"] != version or len(locked) != 1 or (
        locked[0]["version"] != version or card.count(VALIDATION_MARKER) != 1
        or not all(section in card for section in (
            "## Digest", "## What's Changed", "## Validation", "## Breaking Changes",
            "## Try it from source", "## Notes"))
        or f"v{version}" not in Read(root / "CHANGELOG.md").decode()
    ):
        raise ValueError("Release package, lock, changelog and structured release card must agree")

    return project


def SourceFacts(root: Path, tag: str, event_sha: str) -> dict:
    """Require an existing annotated final-version tag on the exact current master commit.

    Args:
        root: Clean reviewed source checkout with complete tag and master refs.
        tag: Exact existing annotated vX.Y.Z tag.
        event_sha: Full commit or annotated-tag identity from the push event.
    Returns:
        Validated package, source, tree and tag identities.
    """

    version = tag.removeprefix("v")

    if tag != "v" + version or VERSION.fullmatch(version) is None or (
        COMMIT.fullmatch(event_sha) is None
    ):
        raise ValueError("Release requires an exact vX.Y.Z tag and full event SHA")

    head = Git(root, "rev-parse", "HEAD")

    if Git(root, "cat-file", "-t", "refs/tags/" + tag) != "tag" or (
        Git(root, "rev-parse", "refs/tags/" + tag + "^{commit}") != head
        or Git(root, "rev-parse", event_sha + "^{commit}") != head
        or Git(root, "rev-parse", "refs/remotes/origin/master") != head
        or Git(root, "status", "--porcelain")
    ):
        raise ValueError("Release tag, event, clean checkout and current master must agree")

    project = SourceMetadata(root, version)

    source = {"schema_version": 1, "repository": REPOSITORY, "project": PROJECT,
        "version": version, "tag": tag, "commit": head,
        "tree": Git(root, "rev-parse", "HEAD^{tree}"), "tag_type": "tag",
        "source_date_epoch": int(Git(root, "show", "-s", "--format=%ct", "HEAD")),
        "requires_python": project["requires-python"]}

    if project.get("dependencies"):
        source["runtime_requirements"] = sorted(project["dependencies"])

    return source


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent authorization-bearing release API requests from following redirects."""

    def redirect_request(self, request: object, source: object, code: int, message: object,
                         headers: object, new_url: str) -> None:
        """Refuse redirects rather than forwarding a job token to another destination.

        Args:
            request: Original urllib request, never forwarded.
            source: Original response stream.
            code: Redirect status supplied by urllib.
            message: Original redirect status description.
            headers: Original response headers.
            new_url: Unadmitted redirect destination.
        """

        raise ValueError("Release API redirects are unadmitted")


def GitHubJson(path: str) -> dict:
    """Read only the fixed repository API using the runner's short-lived read token.

    Args:
        path: Fixed-repository Actions API path with bounded query parameters.
    Returns:
        Original bounded and unambiguous API response object.
    """

    if not path.startswith("/repos/" + REPOSITORY + "/actions/") or any(
        value in path for value in ("..", "\\", "\r", "\n", "#")
    ):
        raise ValueError("Release API path must address this repository's Actions evidence")

    token = os.environ.get("GITHUB_TOKEN")

    if not token:
        raise ValueError("Release master evidence needs the runner's read-only GitHub token")

    request = urllib.request.Request("https://api.github.com" + path, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"})

    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        return Json(response.read(MAX_JSON_BYTES + 1))


def MasterChecks(commit: str, fetch: Callable[[str], dict] = GitHubJson, *,
                 profile: str = "current") -> dict:
    """Require named executed jobs and steps from each latest exact-master push attempt.

    Args:
        commit: Exact full master source SHA selected for the release.
        fetch: Read-only fixed-repository API transport.
        profile: Closed current profile, or v0.3.0-original for its exact original source only.
    Returns:
        Accepted workflow attempt identities and their required actual jobs.
    """

    if COMMIT.fullmatch(commit) is None:
        raise ValueError("Master evidence requires one full commit SHA")

    if profile == "current":
        requiredJobs = MASTER_JOBS

    elif profile == "v0.3.0-original" and commit == ORIGINAL_V030_COMMIT:
        requiredJobs = ORIGINAL_MASTER_JOBS

    else:
        raise ValueError("Master evidence requires a supported source-bound gate profile")

    accepted = []

    for filename, required in requiredJobs.items():
        query = urllib.parse.urlencode({"head_sha": commit, "event": "push",
                                       "branch": "master", "per_page": 100})
        value = fetch(f"/repos/{REPOSITORY}/actions/workflows/{filename}/runs?{query}")
        runs = value["workflow_runs"]

        if not runs or len(runs) > 100 or any(type(run["run_number"]) is not int for run in runs):
            raise ValueError("Required master workflow evidence is missing or ambiguous")

        run = max(runs, key=lambda item: item["run_number"])

        if (run["event"] != "push" or run["head_branch"] != "master"
            or run["head_sha"] != commit or run["head_repository"]["full_name"] != REPOSITORY
            or run["path"] != ".github/workflows/" + filename
            or run["status"] != "completed" or run["conclusion"] != "success"
            or type(run["id"]) is not int or type(run["run_attempt"]) is not int
            or run["id"] <= 0 or run["run_attempt"] <= 0):
            raise ValueError("Required exact-master push workflow has not succeeded")

        jobs = fetch(f"/repos/{REPOSITORY}/actions/runs/{run['id']}/attempts/"
                     f"{run['run_attempt']}/jobs?per_page=100")

        if type(jobs["total_count"]) is not int or jobs["total_count"] != len(jobs["jobs"]):
            raise ValueError("Master job evidence must be complete within one bounded page")

        for name, requiredSteps in required.items():
            matches = [job for job in jobs["jobs"] if job["name"] == name]

            if len(matches) != 1 or matches[0]["status"] != "completed" or (
                matches[0]["conclusion"] != "success"
            ):
                raise ValueError("A required named master job is absent, skipped or unsuccessful")

            steps = matches[0]["steps"]

            if not any(step["status"] == "completed" and step["conclusion"] == "success"
                       for step in steps) or any(not any(
                step["name"] == expected and step["status"] == "completed"
                and step["conclusion"] == "success" for step in steps)
                for expected in requiredSteps):
                raise ValueError("Required actual master execution steps have not succeeded")

        accepted.append({"workflow": filename, "run_id": run["id"],
            "attempt": run["run_attempt"], "jobs": sorted(required),
            "url": f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}"})

    return {"schema_version": 1, "commit": commit, "event": "push", "branch": "master",
            "accepted_workflows": accepted}


def Inventory(root: Path) -> dict[str, dict]:
    """Inventory only finite ordinary bundle files; reject hidden paths and unreviewed entries.

    Args:
        root: Owned original bundle or retained demo directory.
    Returns:
        Relative names mapped to original sizes and SHA-256 identities.
    """

    result = {}

    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)

        if path.is_symlink() or any(part.startswith(".") for part in relative.parts):
            raise ValueError("Release bundle cannot contain aliases or hidden files")

        if path.is_dir():
            continue

        raw = Read(path, MAX_DOCUMENTATION_BYTES if path.name.endswith("-api-docs.tar.gz")
                   else MAX_FILE_BYTES)
        result[relative.as_posix()] = {"size_bytes": len(raw),
                                      "sha256": hashlib.sha256(raw).hexdigest()}

    return result


def RuntimeRequirements(headers: list[str]) -> tuple[str, ...]:
    """Return every dependency except those activated solely by a named extra.

    Args:
        headers: Original Requires-Dist values from wheel or sdist metadata.
    Returns:
        Sorted requirements, preserving markers and duplicates for exact source comparison.
    """

    requirements = []

    for header in headers:
        marker = header.partition(";")[2].strip()

        if not re.fullmatch(r"""extra\s*==\s*(["'])[a-z0-9]+(?:[-_.][a-z0-9]+)*\1""", marker):
            requirements.append(header.strip())

    return tuple(sorted(requirements))


def DistributionMetadata(directory: Path, version: str, requires_python: str,
                         runtimeRequirements: tuple[str, ...] = ()) -> dict:
    """Read bounded original wheel/sdist metadata without extraction or importing package code.

    Args:
        directory: Owned directory containing both original distributions.
        version: Exact final source version required in both archives.
        requires_python: Exact reviewed source Python compatibility declaration.
        runtimeRequirements: Mandatory dependency declarations from the reviewed package source.
    Returns:
        Matching distribution metadata without importing or extracting content.
    """

    wheel = directory / f"{PROJECT}-{version}-py3-none-any.whl"
    sdist = directory / f"{PROJECT}-{version}.tar.gz"
    texts = {}

    with zipfile.ZipFile(io.BytesIO(Read(wheel))) as archive:
        members = [item for item in archive.infolist()
                   if item.filename == f"{PROJECT}-{version}.dist-info/METADATA"]

        if len(members) != 1 or not 0 < members[0].file_size <= 262144:
            raise ValueError("Release wheel requires one bounded original METADATA")

        with archive.open(members[0]) as source:
            texts["wheel"] = source.read(262145)

    with tarfile.open(fileobj=io.BytesIO(Read(sdist)), mode="r:gz") as archive:
        members = []
        total = 0

        for index, item in enumerate(archive):
            total += item.size

            if index >= 4096 or not 0 <= item.size <= MAX_FILE_BYTES or total > 2 * MAX_FILE_BYTES:
                raise ValueError("Release sdist inventory exceeds its finite member/byte budgets")

            if item.name == f"{PROJECT}-{version}/PKG-INFO":
                members.append(item)

        if len(members) != 1 or not members[0].isfile() or not 0 < members[0].size <= 262144:
            raise ValueError("Release sdist requires one bounded regular original PKG-INFO")

        source = archive.extractfile(members[0])

        if source is None:
            raise ValueError("Release sdist metadata is unavailable")

        with source:
            texts["sdist"] = source.read(262145)

    expected = {"Name": PROJECT, "Version": version, "Requires-Python": requires_python}

    for raw in texts.values():
        metadata = BytesParser().parsebytes(raw)

        if len(raw) > 262144 or any(metadata.get_all(key) != [value]
                                   for key, value in expected.items()):
            raise ValueError("Release distribution metadata differs from its annotated source")

        if RuntimeRequirements(metadata.get_all("Requires-Dist", [])) != runtimeRequirements:
            raise ValueError("Release distribution runtime requirements differ from its source")

    receipt = {"schema_version": 1, "project": PROJECT, "version": version,
               "requires_python": requires_python, "artifacts": sorted(texts)}

    if runtimeRequirements:
        receipt["runtime_requirements"] = list(runtimeRequirements)

    return receipt


def VerifyDistributionContents(directory: Path, source: Path) -> dict:
    """Compare every shipped product file to the exact paths and bytes of the reviewed source.

    Args:
        directory: Original distributions built once from the annotated release.
        source: Checkout with the reviewed packaging selections and original files.

    Returns:
        Counts of source files and supplemental materials verified across both formats.
    """

    project = tomllib.loads(Read(source / "pyproject.toml").decode())
    version = project["project"]["version"]
    build = project["tool"]["hatch"]["build"]
    runtime = {name.removeprefix("/") for name in build["include"]}
    extra = {name.removeprefix("/") for name in build["targets"]["sdist"]["artifacts"]}
    extra.add(".gitignore")  # Hatch preserves the repository exclusions with the sdist.

    if version != "0.4.0" or not runtime or any(
        not name.startswith("src/fuzzy1337/") for name in runtime
    ):
        raise ValueError("M3 must select its reviewed package source files explicitly")

    product = source / "src/fuzzy1337"
    checkout = {path.relative_to(source).as_posix() for path in product.rglob("*")
                if path.is_file() and "__pycache__" not in path.relative_to(product).parts}

    if checkout != runtime:
        raise ValueError("Reviewed package selections must match the complete M3 source tree")

    expected = {name: Read(source / name) for name in runtime | extra}
    stem = f"{PROJECT}-{version}"
    wheel = directory / (stem + "-py3-none-any.whl")
    sdist = directory / (stem + ".tar.gz")
    metadata = {f"{stem}.dist-info/{name}" for name in
                ("WHEEL", "METADATA", "RECORD", "entry_points.txt", "licenses/LICENSE")}
    payload = {name.removeprefix("src/"): name for name in runtime}

    with zipfile.ZipFile(io.BytesIO(Read(wheel))) as archive:
        members = archive.infolist()

        if len(members) != len(payload) + len(metadata) or (
            {item.filename for item in members} != set(payload) | metadata
            or any(stat.S_ISLNK(item.external_attr >> 16) for item in members)
        ):
            raise ValueError("Wheel file inventory differs from the reviewed M3 package")

        for name, original in payload.items():
            raw = expected[original]

            if archive.getinfo(name).file_size != len(raw) or archive.read(name) != raw:
                raise ValueError("Wheel product bytes differ from the annotated source")

        if archive.read(f"{stem}.dist-info/licenses/LICENSE") != expected["LICENSE"]:
            raise ValueError("Wheel license differs from the annotated source")

    seen = set()

    with tarfile.open(fileobj=io.BytesIO(Read(sdist)), mode="r:gz") as archive:
        for member in archive:
            name = member.name.removeprefix(stem + "/")

            if not member.isfile() or name == member.name or name in seen or (
                name not in expected and name != "PKG-INFO"
            ):
                raise ValueError("Source archive contains an unexpected, repeated or aliased path")

            seen.add(name)

            if name == "PKG-INFO":
                continue

            raw = expected[name]
            contents = archive.extractfile(member)

            if contents is None:
                raise ValueError("Source archive contains an unreadable file")

            with contents:
                if member.size != len(raw) or contents.read(len(raw) + 1) != raw:
                    raise ValueError("Source archive bytes differ from the annotated source")

    if seen != set(expected) | {"PKG-INFO"}:
        raise ValueError("Source archive omitted reviewed files")

    return {"version": version, "product_files": len(runtime), "source_materials": len(extra)}


def VerifyDocumentationTransfer(directory: Path, source: dict) -> dict:
    """Consume only the original versioned documentation pair from the accepted master build.

    Args:
        directory: Downloaded exact-run/attempt documentation artifact containing only its pair.
        source: Validated release commit, tree, version and source timestamp.
    Returns:
        The original transfer manifest after the shared strict archive verifier succeeds.
    """

    stem = f"{PROJECT}-{source['version']}-api-docs"
    archive = directory / (stem + ".tar.gz")
    manifest = directory / (stem + ".manifest.json")

    if set(directory.iterdir()) != {archive, manifest}:
        raise ValueError("Release API documentation requires its exact original "
                         "archive/manifest pair")

    Read(archive, MAX_DOCUMENTATION_BYTES)
    Read(manifest, MAX_JSON_BYTES)
    module = importlib.import_module("tools.compose_documentation" if __package__ else
                                     "compose_documentation")

    return module.VerifyVersionTransfer(archive, manifest, source["commit"], source["tree"],
        source["version"], source["source_date_epoch"])


def DocumentationArtifact(source: dict, checks: dict,
                          fetch: Callable[[str], dict] = GitHubJson) -> dict:
    """Select one immutable original API artifact from the accepted exact master run attempt.

    Args:
        source: Validated release source identity.
        checks: Actual accepted master workflow/job evidence.
        fetch: Fixed-repository read-only GitHub API transport.
    Returns:
        Exact original artifact and workflow run IDs for a same-byte download.
    """

    selected = [item for item in checks["accepted_workflows"]
                if item["workflow"] == "documentation.yml"]

    if len(selected) != 1 or checks["commit"] != source["commit"]:
        raise ValueError("Release documentation needs one exact accepted master workflow")

    run = selected[0]
    name = f"api-docs-{source['commit']}-{run['attempt']}"
    response = fetch(f"/repos/{REPOSITORY}/actions/runs/{run['run_id']}/artifacts?per_page=100")

    if type(response["total_count"]) is not int or response["total_count"] != len(
        response["artifacts"]
    ) or len(response["artifacts"]) > 100:
        raise ValueError("Release documentation artifact inventory is incomplete")

    artifacts = [item for item in response["artifacts"] if item["name"] == name]

    if len(artifacts) != 1:
        raise ValueError("Release documentation needs one exact original attempt artifact")

    artifact = artifacts[0]

    if artifact["expired"] is not False or type(artifact["id"]) is not int or (
        artifact["id"] <= 0 or type(artifact["size_in_bytes"]) is not int
        or not 0 < artifact["size_in_bytes"] <= MAX_DOCUMENTATION_BYTES + MAX_JSON_BYTES
        or artifact["workflow_run"]["id"] != run["run_id"]
        or artifact["workflow_run"]["head_sha"] != source["commit"]
    ):
        raise ValueError("Release documentation artifact differs from its accepted master run")

    return {"artifact_id": artifact["id"], "run_id": run["run_id"], "name": name}


def Seal(root: Path, source: dict, checks: dict, smoke: dict, card: bytes,
         documentation: Path) -> dict:
    """Seal original distributions and actual evidence without rebuilding or relabeling bytes.

    Args:
        root: New owned bundle containing only the original dist directory.
        source: Validated annotated source identities.
        checks: Actual accepted master job evidence.
        smoke: Actual checked clean local-wheel installation result.
        card: Reviewed release card with one validation marker.
        documentation: Original exact-master/attempt API archive and transfer manifest.
    Returns:
        Independent checksum-file and manifest hashes for the immutable handoff.
    """

    version = source["version"]
    expected = {f"{PROJECT}-{version}.tar.gz", f"{PROJECT}-{version}-py3-none-any.whl"}

    names = set(path.name for path in (root / "dist").iterdir())

    if VERSION.fullmatch(version) is None or names != expected or (
        set(root.iterdir()) != {root / "dist"} or checks["commit"] != source["commit"] or
        smoke["version"] != version or smoke["state"] != "verified-installed-demo"
    ):
        raise ValueError("Release sealing needs exact distributions and matching actual evidence")

    metadata = DistributionMetadata(root / "dist", version, source["requires_python"],
                                    tuple(source.get("runtime_requirements", ())))
    VerifyLocalInstall(smoke, root / "dist" / f"{PROJECT}-{version}-py3-none-any.whl", version)

    if set(path.name for path in documentation.iterdir()) != {
        f"{PROJECT}-{version}-api-docs.tar.gz", f"{PROJECT}-{version}-api-docs.manifest.json"
    }:
        raise ValueError("Original documentation artifact must contain only its "
                         "exact transfer pair")

    ownedDocumentation = root / "api-docs"
    ownedDocumentation.mkdir()

    for suffix in (".tar.gz", ".manifest.json"):
        filename = f"{PROJECT}-{version}-api-docs" + suffix

        with (ownedDocumentation / filename).open("xb") as output:
            output.write(Read(documentation / filename, MAX_JSON_BYTES if suffix == ".manifest.json"
                              else MAX_DOCUMENTATION_BYTES))

    VerifyDocumentationTransfer(ownedDocumentation, source)

    if card.decode().count(VALIDATION_MARKER) != 1:
        raise ValueError("Release notes require exactly one validation marker")

    links = "\n".join(f"- [{item['workflow']}]({item['url']}) — named execution jobs passed."
                      for item in checks["accepted_workflows"])
    notes = card.decode().replace(VALIDATION_MARKER, links + (
        "\n- The installed wheel passed the saved demo, relocation and re-export checks. "
        "See the attached clean-install.json."))

    if VALIDATION_MARKER in notes or not links:
        raise ValueError("Release notes require actual accepted master validation links")

    (root / "RELEASE_NOTES.md").write_bytes(notes.encode())
    WriteJson(root / "source.json", source)
    WriteJson(root / "master-checks.json", checks)
    WriteJson(root / "clean-install.json", smoke)
    WriteJson(root / "distribution-metadata.json", metadata)

    manifest = {"schema_version": 1, "source": source, "files": Inventory(root)}
    WriteJson(root / "release-manifest.json", manifest)
    inventory = Inventory(root)
    checksums = "".join(f"{value['sha256']}  {name}\n" for name, value in inventory.items())
    (root / "SHA256SUMS").write_bytes(checksums.encode("ascii"))

    return {"schema_version": 1, "version": version,
            "checksums_sha256": hashlib.sha256(checksums.encode()).hexdigest(),
            "manifest_sha256": hashlib.sha256(Read(root / "release-manifest.json")).hexdigest()}


def Verify(root: Path, checksums_sha256: str) -> dict:
    """Rehash the entire same-byte handoff against the producer's independently retained digest.

    Args:
        root: Downloaded immutable original publication bundle.
        checksums_sha256: Independent checksum-file digest from the build job.
    Returns:
        Original manifest only after every file and closed inventory agrees.
    """

    if re.fullmatch(r"[a-f0-9]{64}", checksums_sha256) is None or (
        hashlib.sha256(Read(root / "SHA256SUMS", MAX_JSON_BYTES)).hexdigest() != checksums_sha256
    ):
        raise ValueError("Release handoff checksum identity differs")

    manifest = Json(Read(root / "release-manifest.json", MAX_JSON_BYTES))
    actual = Inventory(root)
    files = {name: value for name, value in actual.items()
             if name not in {"SHA256SUMS", "release-manifest.json"}}

    if manifest.get("schema_version") != 1 or manifest.get("files") != files:
        raise ValueError("Release handoff is incomplete or contains changed/unlisted material")

    expected = "".join(f"{value['sha256']}  {name}\n" for name, value in actual.items()
                       if name != "SHA256SUMS")

    if Read(root / "SHA256SUMS") != expected.encode("ascii"):
        raise ValueError("Release checksum list differs from the exact handed-off inventory")

    return manifest


def Invoke(arguments: tuple[str, ...], cwd: Path, expected: int = 0, *,
           project_environment: Path | None = None) -> subprocess.CompletedProcess:
    """Keep each installed CLI exit status and reject unexpected failure without a hidden retry.

    Args:
        arguments: Exact literal command vector without shell interpretation.
        cwd: Owned installation directory outside the source checkout.
        expected: Required actual process exit code.
        project_environment: Exact isolated uv environment for offline runtime preparation only.
    Returns:
        Original command output after retaining its invocation and actual status.
    """

    environment = {**os.environ, "PYTHONPATH": ""}

    if project_environment is not None:
        environment["UV_PROJECT_ENVIRONMENT"] = str(project_environment)

    result = subprocess.run(arguments, cwd=cwd, capture_output=True, text=True, timeout=120,
                            check=False, env=environment)

    with (cwd / "commands.jsonl").open("a", encoding="utf-8") as evidence:
        evidence.write(json.dumps({"argv": arguments, "cwd": str(cwd),
            "expected_exit_code": expected, "exit_code": result.returncode}) + "\n")

    if result.returncode != expected:
        raise ValueError("Release installed command returned an unexpected exit status")

    return result



def PublicArtifactUrl(url: object, filename: str) -> bool:
    """Match a public PyPI file URL with the exact artifact name and no other URL components.

    Args:
        url: Original download URL from the registry, pip report or reviewed lock.
        filename: Exact artifact basename expected for this distribution.
    Returns:
        True only for a public PyPI package path to that artifact.
    """

    prefix = r"https://files\.pythonhosted\.org(?::443)?/packages/(?:[A-Za-z0-9_-]+/)*"

    return isinstance(url, str) and re.fullmatch(prefix + re.escape(filename), url) is not None


def LockedRuntimeWheel() -> dict:
    """Read the exact universal runtime wheel from the reviewed checkout's lock.

    Returns:
        The original locked artifact record with its public PyPI URL, digest and size.
    Raises:
        ValueError: The lock lacks a unique matching public wheel with a SHA-256 identity.
    """

    lock = tomllib.loads(Read(Path(__file__).resolve().parents[1] / "uv.lock").decode("utf-8"))
    packages = [item for item in lock["package"] if item["name"] == RUNTIME_PROJECT]

    if len(packages) != 1 or packages[0]["version"] != RUNTIME_VERSION or (
        packages[0].get("source") != {"registry": PYPI_INDEX}
    ):
        raise ValueError("Runtime installation requires the exact reviewed PyPI library")

    wheels = packages[0].get("wheels", [])

    if not isinstance(wheels, list) or len(wheels) != 1:
        raise ValueError("Runtime installation requires exactly one locked universal wheel")

    selected = wheels[0]

    if not isinstance(selected, dict) or not PublicArtifactUrl(
        selected.get("url"), RUNTIME_WHEEL
    ) or (
        not isinstance(selected.get("hash"), str)
        or re.fullmatch(r"sha256:[a-f0-9]{64}", selected["hash"]) is None
    ):
        raise ValueError("Runtime wheel differs from its reviewed public artifact profile")

    return selected


def ProvisionLocalWheelRuntime(wheel: Path, python: Path, root: Path) -> bool:
    """Install the declared runtime from locked cache or the fixed hash-checked image wheelhouse.

    Args:
        wheel: Selected original wheel whose metadata owns its runtime requirements.
        python: Isolated target interpreter that receives only the declared library.
        root: Owned working directory retaining actual preparation commands.

    Returns:
        True after provisioning the required library, False for a dependency-free historical wheel.

    Raises:
        ValueError: Metadata, required uv or the exact cached dependency is unavailable.
    """

    with zipfile.ZipFile(io.BytesIO(Read(wheel))) as archive:
        members = [item for item in archive.infolist()
                   if item.filename.endswith(".dist-info/METADATA")]

        if len(members) != 1 or not 0 < members[0].file_size <= 262144:
            raise ValueError("Runtime preparation requires one bounded wheel metadata record")

        with archive.open(members[0]) as source:
            metadata = BytesParser().parsebytes(source.read(262145))

    requirements = RuntimeRequirements(metadata.get_all("Requires-Dist", []))

    if not requirements:
        return False

    if requirements != (RUNTIME_REQUIREMENT,):
        raise ValueError("Wheel runtime requirements differ from the reviewed pinned library")

    configured = os.environ.get("FUZZY1337_RUNTIME_WHEELHOUSE")

    if configured is not None:
        if configured != str(RUNTIME_WHEELHOUSE):
            raise ValueError("Runtime wheelhouse must be the fixed image prerequisite directory")

        selected = LockedRuntimeWheel()
        expected = selected["hash"]
        artifact = RUNTIME_WHEELHOUSE / RUNTIME_WHEEL
        raw = Read(artifact, 8 * 1024 * 1024)

        if len(raw) != selected["size"] or hashlib.sha256(raw).hexdigest() != expected[7:]:
            raise ValueError("Runtime wheelhouse bytes differ from the exact locked artifact")

        requirement = root / "runtime-requirements.txt"

        with requirement.open("x", encoding="utf-8") as output:
            output.write("fuzzyroutines @ " + artifact.as_uri() + " --hash=" + expected + "\n")

        Invoke((str(python), "-m", "pip", "--isolated", "install", "--no-index", "--no-deps",
            "--require-hashes", "--requirement", str(requirement)), root)

        return True

    uv = shutil.which("uv")

    if uv is None:
        raise ValueError("Offline runtime preparation requires uv from the locked setup")

    try:
        Invoke((uv, "--offline", "--no-config", "--no-python-downloads", "sync", "--project",
            str(Path(__file__).resolve().parents[1]), "--locked", "--no-dev",
            "--no-install-project", "--inexact"), root,
            project_environment=python.parent.parent)

    except ValueError as error:
        raise ValueError("Offline pinned runtime preparation failed; run uv sync --locked "
                         "--extra dev --reinstall-package fuzzyroutines before "
                         "installed-package checks") from error

    return True


def Smoke(root: Path, version: str, wheel: Path | None = None) -> dict:
    """Check a clean install, the saved demo, no-clobber refusal and relocation.

    Args:
        root: New owned environment and demo directory outside the checkout.
        version: Exact final package version to install and observe.
        wheel: Original wheel for offline validation; None selects the public index.
    Returns:
        Actual checked installation, owned demo and original offline model evidence.
    """

    if version != "0.4.0" or root.exists():
        raise ValueError("Installed release smoke needs an exact version and new owned directory")

    root.mkdir(parents=True)
    environment = root / "environment"
    Invoke((sys.executable, "-m", "venv", str(environment)), root)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    cli = python.parent / ("1337.exe" if os.name == "nt" else "1337")
    selection = ("--no-index", "--no-deps", str(wheel)) if wheel is not None else (
        "--index-url", PYPI_INDEX, "--only-binary=:all:", PROJECT + "==" + version)
    Invoke((str(python), "-m", "pip", "--isolated", "install", "--no-cache-dir",
        "--retries", "0", "--timeout", "30", "--report", str(root / "pip-install.json"),
        *selection), root)

    if wheel is None or ProvisionLocalWheelRuntime(wheel, python, root):
        Invoke((str(python), "-m", "pip", "--isolated", "check"), root)

    observed = Invoke((str(cli), "--version"), root).stdout.strip()

    if observed != "1337 " + version:
        raise ValueError("Installed package version differs from the selected release")

    Invoke((str(cli), "help"), root)
    Invoke((str(cli), "doctor"), root)
    demo = root / "demo"
    completed = Json(Invoke((str(cli), "demo", "saved-web", str(demo), "--json"),
                            root).stdout.encode())

    if completed.get("state") != "completed" or completed.get("evidence_verified") is not True or (
        completed.get("counts") != {"assessed": 6, "unknown": 1, "observations": 7}
        or completed.get("finding_count") != 7 or completed.get("model_revision") != 1
    ):
        raise ValueError("Installed offline demo did not verify its seven original findings")

    before = Inventory(demo)
    Invoke((str(cli), "demo", "saved-web", str(demo), "--json"), root, 2)

    if Inventory(demo) != before:
        raise ValueError("Installed existing-root refusal changed retained original material")

    relocated = root / "relocated"
    demo.rename(relocated)
    workspace = relocated / "workspace"
    reopened = Json(Invoke((str(cli), "workspace", "open", str(workspace), "--json"),
                           root).stdout.encode())
    export = root / "reopened.json"
    Invoke((str(cli), "report", "export", str(workspace), "--format", "json",
            "--output", str(export), "--json"), root)

    if Read(export) != Read(relocated / "reports/model.json") or (
        reopened.get("model_revision") != 1 or reopened.get("verified_evidence_records") != 1
    ):
        raise ValueError("Relocated workspace evidence or re-export differs from its original")

    installation = Json(Read(root / "pip-install.json", MAX_JSON_BYTES))

    return {"schema_version": 1, "state": "verified-installed-demo", "version": version,
        "source": "local-wheel" if wheel is not None else "pypi",
        "model_revision": reopened["model_revision"],
        "model_sha256": hashlib.sha256(Read(export)).hexdigest(),
        "pip_install": installation, "demo": completed}


def VerifyIndexInstall(smoke: dict, manifest: dict) -> None:
    """Bind all wheels in the clean PyPI install to the release and its reviewed runtime lock.

    Args:
        smoke: Actual public-index clean-install and installed CLI result.
        manifest: Independently verified original release bundle manifest.
    """

    source = manifest["source"]
    version = source["version"]
    installation = smoke.get("pip_install")
    installed = installation.get("install") if isinstance(installation, dict) else None

    if smoke.get("source") != "pypi" or smoke.get("state") != "verified-installed-demo" or (
        smoke.get("version") != version or not isinstance(installed, list)
    ):
        raise ValueError("Postpublication verification requires an actual clean PyPI installation")

    requirements = source.get("runtime_requirements", [])
    digest = manifest["files"][f"dist/{PROJECT}-{version}-py3-none-any.whl"]["sha256"]
    expected = {PROJECT: (version, digest, None)}

    if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise ValueError("The original release wheel requires a SHA-256 identity")

    if requirements != []:
        if requirements != [RUNTIME_REQUIREMENT]:
            raise ValueError("Release runtime requirements differ from the reviewed pinned library")

        runtime = LockedRuntimeWheel()
        expected[RUNTIME_PROJECT] = (RUNTIME_VERSION, runtime["hash"][7:], runtime["url"])

    if len(installed) != len(expected):
        raise ValueError("The clean PyPI install must contain exactly the required wheels")

    for package in installed:
        try:
            metadata = package["metadata"]
            name = metadata["name"]
            expectedVersion, expectedDigest, lockedUrl = expected.pop(name)
            installedVersion = metadata["version"]
            download = package["download_info"]
            url = download["url"]
            installedDigest = download["archive_info"]["hashes"]["sha256"]

        except (KeyError, TypeError) as error:
            raise ValueError("Unexpected, repeated or incomplete wheel in PyPI report") from error

        filename = f"{name}-{expectedVersion}-py3-none-any.whl"

        if installedVersion != expectedVersion or installedDigest != expectedDigest or (
            not PublicArtifactUrl(url, filename) or (lockedUrl is not None and url != lockedUrl)
        ):
            raise ValueError("The installed PyPI wheel differs from its reviewed artifact")


def VerifyPublicDistributions(manifest: dict) -> dict:
    """Download both public distributions and match their bytes to the sealed build.

    Args:
        manifest: Independently verified bundle containing the exact version, sizes and hashes.

    Returns:
        By-version registry identity and verified public artifact URLs, sizes and SHA-256 digests.
    """

    version = manifest["source"]["version"]

    if VERSION.fullmatch(version) is None:
        raise ValueError("PyPI verification requires a canonical release version")

    opener = urllib.request.build_opener(NoRedirect())
    endpoint = f"https://pypi.org/pypi/{PROJECT}/{version}/json"

    with opener.open(endpoint, timeout=30) as response:
        metadata = Json(response.read(MAX_JSON_BYTES + 1))

    if metadata["info"]["name"] != PROJECT or metadata["info"]["version"] != version:
        raise ValueError("PyPI metadata does not identify the selected project and version")

    names = {f"{PROJECT}-{version}-py3-none-any.whl": "bdist_wheel",
             f"{PROJECT}-{version}.tar.gz": "sdist"}
    verified = {}

    for row in metadata["urls"]:
        name = row["filename"]

        if name not in names or name in verified:
            raise ValueError("PyPI lists an unexpected or duplicate release artifact")

        original = manifest["files"]["dist/" + name]
        size = original["size_bytes"]
        digest = original["sha256"]
        url = row["url"]

        if row["yanked"] is not False or row["packagetype"] != names[name] or (
            not PublicArtifactUrl(url, name) or not 0 < size <= MAX_FILE_BYTES
            or row["size"] != size or row["digests"]["sha256"] != digest
        ):
            raise ValueError("PyPI artifact identity differs from the original release")

        with opener.open(url, timeout=30) as response:
            raw = response.read(size + 1)

        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Public artifact bytes differ from the original release")

        verified[name] = {**original, "url": url}

    if set(verified) != set(names):
        raise ValueError("PyPI must serve the original wheel and source distribution")

    return {"project": PROJECT, "version": version, "index": endpoint, "files": verified}


def VerifyLocalInstall(smoke: dict, wheel: Path, version: str) -> None:
    """Bind the actual local installation to the exact original wheel before irreversible upload.

    Args:
        smoke: Actual checked offline wheel installation and installed product result.
        wheel: Exact original distribution path which the publisher will receive.
        version: Exact annotated source version selected for publication.
    """

    installed = smoke["pip_install"]["install"]

    if smoke["source"] != "local-wheel" or smoke["state"] != "verified-installed-demo" or (
        smoke["version"] != version or len(installed) != 1
    ):
        raise ValueError("Prepublication verification requires one actual local wheel installation")

    package = installed[0]

    if package["metadata"]["name"] != PROJECT or package["metadata"]["version"] != version or (
        package["download_info"]["url"] != wheel.absolute().as_uri()
        or package["download_info"]["archive_info"]["hashes"]["sha256"] != hashlib.sha256(
            Read(wheel)
        ).hexdigest()
    ):
        raise ValueError("The installed local wheel differs from the original publication artifact")


def Main(arguments: list[str] | None = None) -> int:
    """Expose preflight, master evidence, sealing, verification and clean-install commands.

    Args:
        arguments: Explicit CLI selection, or None for the process command line.
    Returns:
        Zero only after the requested finite operation actually succeeds.
    """

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("source", "gates", "smoke", "seal", "verify",
                                           "verify-index", "docs-artifact", "contents"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--tag")
    parser.add_argument("--sha")
    parser.add_argument("--version")
    parser.add_argument("--wheel", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--checks", type=Path)
    parser.add_argument("--smoke", type=Path)
    parser.add_argument("--card", type=Path)
    parser.add_argument("--documentation", type=Path)
    parser.add_argument("--checksums-sha256")
    selected = parser.parse_args(arguments)

    if selected.command == "source":
        result = SourceFacts(selected.root, selected.tag or "", selected.sha or "")

    elif selected.command == "gates":
        result = MasterChecks(selected.sha or "")

    elif selected.command == "smoke":
        result = Smoke(selected.root, selected.version or "", selected.wheel)

    elif selected.command == "contents":
        if selected.source is None:
            parser.error("contents requires the checkout containing the packaging selection")

        result = VerifyDistributionContents(selected.root, selected.source)

    elif selected.command == "seal":
        if not all((selected.source, selected.checks, selected.smoke, selected.card,
                    selected.documentation)):
            parser.error("seal requires source, checks, smoke, card and original documentation")

        result = Seal(selected.root, Json(Read(selected.source)), Json(Read(selected.checks)),
                      Json(Read(selected.smoke)), Read(selected.card), selected.documentation)

    elif selected.command == "verify":
        result = Verify(selected.root, selected.checksums_sha256 or "")

    elif selected.command == "docs-artifact":
        if selected.source is None or selected.checks is None:
            parser.error("docs-artifact requires original source and accepted master checks")

        result = DocumentationArtifact(Json(Read(selected.source)), Json(Read(selected.checks)))

    else:
        if selected.smoke is None:
            parser.error("verify-index requires the actual clean PyPI smoke file")

        manifest = Verify(selected.root, selected.checksums_sha256 or "")
        VerifyIndexInstall(Json(Read(selected.smoke)), manifest)
        result = VerifyPublicDistributions(manifest)

    if selected.output is not None:
        WriteJson(selected.output, result)

    print(json.dumps(result, sort_keys=True, allow_nan=False))

    return 0


if __name__ == "__main__":
    raise SystemExit(Main())
