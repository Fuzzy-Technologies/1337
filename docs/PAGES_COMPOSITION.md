# Product and API artifact composition

The EN/RU Jekyll product site remains the product, architecture, and
vision entry point. API documentation is built separately, without importing the
security runtime, then mounted into the same Pages artifact. This standalone
composition tool implements the artifact and validation portion of Task #222;
the integrated build, navigation, publication workflow, and owner-reviewed
rendered result remain separate acceptance evidence.

## CLI contract

Run from the repository root with the locked developer environment:

```bash
uv run --locked --extra dev python tools/compose_documentation.py \
  --product-site .tmp/product-site \
  --api-root .tmp/api-reference \
  --output .tmp/composed-pages \
  --base-path /1337 \
  --revision "$GITHUB_SHA"
```

`--revision` requires a full lowercase Git object ID (40 or 64 hexadecimal
characters). The output parent must already exist; the output directory must
not exist. Stdout is a deterministic JSON provenance object. A validation or
filesystem error returns exit status 1 and an actionable stderr diagnostic.
Incorrect CLI argument combinations return argparse's exit status 2.

API input must contain exactly the locale trees `en/` and `ru/`, each
with `index.html`. The product input must contain `index.html`.

| Input subtree | Composed artifact location |
| :------------ | :------------------------- |
| Product site  | `/`                        |
| `en/`         | `/api/latest/en/`          |
| `ru/`         | `/api/latest/ru/`          |

The tool preserves every existing product file byte for byte. API renderers
must generate relative links or links rooted at their final `/1337/api/latest/`
locale mount. Composition does not rewrite HTML, marketing pages, or URLs.

A `develop` preview selects both released API archives using
`--select-version-source . --require-published-archives`. Pass each selected
archive and SHA-256 as a paired `--retained-api-archive` and
`--retained-api-sha256` argument to composition with `--require-published-archives`.
The artifact includes the original versioned locale trees and their provenance
beside the latest build. Product staging builds the current operator guide from
the allowlisted authored sources, including English handbook chapters drawn
from the repository documentation. Its two locales share topic destinations.
It stages the 0.4.0 guide separately from the verified guide
receipt. Preview compatibility aliases fill historical guide paths that have
no current page.
The `/api/latest/` language picker offers English and Russian. Composition
generates redirects from the retired Chinese product, operator guide, Versions,
and latest API routes to their current English counterparts. The published API
archives keep their original three-locale manifests and bytes.

## Safety and failure contract

- Input trees and output paths cannot overlap, contain lexical `..` segments,
  or pass through symlinks. Nested symlinks and non-regular entries are rejected.
- Product files cannot occupy `api/latest`, the `api` directory as a file, or
  the reserved `documentation-provenance.json` name.
- Composition first copies both inputs into private staging and validates all
  local links. Copied file hashes must match the pre-copy input inventories.
- Publication reserves the absent output directory exclusively. Existing output
  is never replaced, including output created during validation by another run.
- A final move failure removes only the newly reserved output and staging.
  Consumers must wait for command success before packaging the destination;
  the sequence of moves is transactional on failure, rather than an atomic
  directory swap visible to concurrent readers.
- The final artifact allows HTML, CSS, JavaScript, JSON, XML, text, web images,
  web fonts, web manifests, root `CNAME`, and root `.nojekyll`. It rejects unknown
  extensions, source maps, PDFs, source/package files, hidden paths, and explicit
  source/test/tool/contract/evidence/credential/build directory names. Arbitrary
  secrets disguised inside allowed HTML/JSON/assets cannot be recognized by a
  file-type gate; upstream reviewed source staging remains mandatory.
- The command does not deploy, call network services, or delete previous builds.
  The deployment workflow owns protected-branch and environment authorization.

Inputs must be completed, immutable build artifacts during composition.
Filesystem cleanup failures and process termination outside Python's cleanup
handling cannot provide a transactional guarantee; CI must use an isolated
workspace and upload only after successful exit.

## Local link and anchor gate

A composed directory can also be checked independently:

```bash
uv run --locked --extra dev python tools/compose_documentation.py \
  --validate-only .tmp/composed-pages --base-path /1337
```

The gate parses rendered HTML `href` and `src` references, including self-closing
HTML elements. It verifies local files, directory `index.html` destinations,
HTML `id` and legacy named-anchor fragments. Percent-encoded paths and fragments
are decoded once; malformed escapes, backslashes, NUL, escaped artifact paths,
and unsupported URL schemes fail closed. HTML `<base>` elements are rejected
because they change reference resolution.

Absolute and protocol-relative links to `fuzzy-technologies.github.io` under
`/1337` are validated locally. A published-archive preview also treats
`fuzzy-technologies.com` under `/1337/api` as an artifact-local destination.
HTTP(S) links to other hosts or other project mounts, and `mailto`, `tel`, and
`data` references, are counted as external and never fetched. Existence checks
apply to SVG and other non-HTML assets; their fragments are not interpreted as
HTML anchors because asset-specific fragment semantics differ. CSS URLs,
JavaScript-generated references, `srcset`, remote availability, and visual
layout are outside this gate and require their own build/render checks.

## Provenance and rollback

`documentation-provenance.json` contains schema version 1, the tested source
revision, base path, locale mounts, source and final file SHA-256 inventories,
local/external reference counts, and an artifact SHA-256 identity. The identity
hashes canonical JSON of the final file inventory before adding the manifest;
this avoids a self-referential hash. The manifest contains no absolute local
paths, timestamps, or random identifiers, so identical inputs and revision
produce identical bytes regardless of staging or output location.

Retain successful complete Pages artifacts with their manifest and deployment
receipt. For rollback, select a retained artifact by tested revision and artifact
identity, re-run local validation, and use the protected publication workflow.
This tool never overwrites the previous artifact or changes repository state.

## Release locale coverage

Starting with 0.5.0, Documentation CI requires the current EN/RU locale coverage on PRs
to `master` and on its publication runs. The Russian source check fails for missing,
unapproved, or stale page and public API units. Ordinary `develop` previews
continue to show the marked fallback while translations are under review.

The workflow checks the composed product, Versions, current operator guide and
latest API pages together with the API edition matching the package version.
It checks page language metadata and main-content prose, including explicit
English fallback and unchanged English prose on a localized route. Source code
and code examples are excluded from the prose check. It compares staged guide
topics with rendered routes so a topic dropped in every locale fails the check.
The release renderer keeps each previously visible description, including those
shown through re-exports, and preserves the canonical source panels. This gate complements
accountable language review under [Source Documentation](SOURCE_DOCUMENTATION.md).

On a package-version change, CI renders the new edition from the same commit
as the latest API. Further publications for that version require the original
archive at its versioned route. Preserve the verified release archive through
the normal custody selection when adding a newly published version.

```bash
uv run --locked --extra dev python tools/locale_documentation.py validate-release
uv run --locked --extra dev python tools/verify_documentation_render.py \
  --pages-root _build/pages/site --product-source _build/product-source \
  --release-version 0.5.0 \
  --output _build/docs/release-locale-render.json
```

## Verification

`tests/unit/test_compose_documentation.py` exercises deterministic assembly,
preserved product bytes, locale entry points, collisions, overlapping trees,
symlinks, encoded traversal, broken anchors/assets, canonical-host links,
rollback after a synthetic publication failure, and CLI status/provenance.
These tests complement the full repository gate; they do not prove the real
Jekyll/MkDocs renderer output or an actual Pages deployment.
