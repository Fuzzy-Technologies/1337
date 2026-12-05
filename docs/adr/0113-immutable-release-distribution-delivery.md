# ADR 0113: Immutable release distribution delivery

## Status

Accepted for implementation under the owner's explicit M2/v0.3.0 release
instruction. Actual publication still requires the validated release commit,
owner-configured Trusted Publisher and protected `pypi` environment. This source
decision does not claim a published package or completed M2 acceptance.

## Decision

An existing annotated `vX.Y.Z` tag on the exact current `master` commit starts
the single release workflow. It refuses lightweight tags, source/version/lock
drift and dirty source. The current format intentionally accepts final numeric
versions only; a future prerelease format requires a separate reviewed decision.

The integration coordinator additionally accepts a finite manual finalizer for
`0.3.0`, with an explicit expected master SHA. Its first inline guard checks the
repository, dispatch event, `master` ref, version and first run attempt before
source execution. The selected clean `master` checkout, live owned origin,
tracking master, package/lock/card/changelog and expected SHA must agree, and any
existing local or remote release tag refuses. Actual named master gates precede
one annotated local tag and one non-force push. Fresh source/master/tag checks
precede each mutation; failed or unacknowledged work is never overridden,
recreated, automatically retried or silently repaired.

The builtin `GITHUB_TOKEN` tag push does not start an ordinary push workflow.
A separate contents-read/actions-write job therefore verifies the existing
annotated tag on current master and dispatches `release.yml` on that exact tag.
The release workflow accepts this explicit continuation as well as an existing
tag push. Branch dispatches fail an inline preflight before source execution or
publishing; they do not turn an all-skipped workflow into apparent success.
The finalizer has no PAT, package credential, PyPI OIDC permission or publisher
environment. Only the unchanged protected publisher job receives PyPI OIDC.

Before building, the workflow reads the latest exact-master push attempts for
the required master workflows. Named required jobs and their actual required
execution steps must be successful. A successful workflow containing skipped
jobs is insufficient. Missing, pending, failed or incomplete evidence refuses;
there is no polling loop or old-success fallback. Finish master CI before
creating the release tag.

The read-only build job creates one sdist and its wheel. A clean environment
outside the source checkout installs that exact wheel and executes the installed
CLI, plan denial, approved owned demo, target teardown, offline reopen/export and
existing-root refusal. Source, actual master validation, installed behavior,
distribution metadata and the release card are sealed with original hashes.

An immutable same-run Actions artifact ID and independent checksum-file digest
bind the handoff. The separate Linux `pypi` job downloads and verifies these
same distributions, then uses the checksum-pinned official PyPA publisher with
OIDC and PEP 740 attestations. Only this job receives `id-token: write`; it has
no repository write token, build, installation or source-checkout step. Existing
distribution versions are never silently skipped or overwritten.

A subsequent fresh environment installs the exact version from the public PyPI
index without cache, verifies the installed wheel hash against the original
release manifest, and repeats the bounded product smoke. Only then can the
contents-write GitHub job create the release card and attach the unchanged
wheel/sdist and evidence. It verifies the existing annotated master tag again
and uses `gh release create --verify-tag`; it neither creates a tag nor updates
an existing GitHub Release.

## Owner configuration

The PyPI project name is `1337` unless the owner resolves an availability conflict
before release composition. Configure the publisher for repository owner
`Fuzzy-Technologies`, repository `1337`, workflow `release.yml`, environment
`pypi`. The GitHub environment must restrict release tags and require owner
approval. A pending publisher does not reserve a project name. No API token,
password, or credential file belongs in this repository.

## Failure and recovery

Registry publication is irreversible. A successful PyPI upload followed by failed
installation or GitHub publication remains an incomplete release; retain the
original artifacts and recover only the failed downstream job after diagnosis.
Do not rerun the upload with `skip-existing`, rebuild different bytes under the
same version, move an annotated tag, or treat an old artifact as fresh evidence.
If source changes are necessary after publication, choose a new version.

The existing Pages workflow remains a distinct protected-master publication
surface. Its source gate is included in release acceptance. The documentation
contract governs versioned rendering and onboarding for the English original
and Russian adaptation. See [ADR 0016](0016-composed-documentation-platform.md).
