# Documentation platform tooling

1337 adopts the portable Fuzzy Technologies documentation blueprint introduced
in FuzzyRoutines PR #261. The product site remains Jekyll; this directory owns
the separate static API reference. See ADR-0016 for the composition contract.
Documentation packages are development tooling and never runtime dependencies.

## Build and validate

From the repository root with Python 3.13 or later and `uv` installed:

```bash
python tools/locale_documentation.py validate
python tools/build_api_reference.py
```

The builder provisions a disposable environment outside the checkout from the
complete, SHA-256
hashed `docs/requirements-api.lock` and the base runtime requirements exported
from `uv.lock`. Both dependency sets are installed together with hash enforcement;
incompatible pins fail provisioning. The builder installs its fresh wheel without
further dependency resolution and launches an isolated Python process. Griffe inspection is
disabled. An import tripwire rejects every attempt to import `fuzzy1337`.
Installed wheel sources are the only configured Python-handler paths; every Python
source byte must match the reviewed checkout before rendering.

Outputs are `_build/api-reference/en/`, `_build/api-reference/ru/`, and
`_build/api-reference/zh-cn/`. `_build/docs/api-build.json` records deterministic
file digests, page counts, and runtime-import evidence. Search output, module
anchors, statically analyzed source blocks, local resources, cross-page anchors,
every inventoried public symbol anchor, and formula rendering resources are
mandatory output gates.

The reference opens in the dark palette by default, regardless of the operating
system's appearance. The header includes a light/dark toggle; the browser remembers
the reader's explicit choice. Its language selector links English, Russian and
Simplified Chinese routes and keeps the current page when switching languages.
Missing translations continue to show the explicit English fallback notice.

The header logo and PNG favicon reuse the exact approved
`static/images/1337-logo.png` artwork, copied under the locale's own
`assets/images/` path. Material bounds the header image height and retains its
natural width/aspect ratio. The source is the existing illustrated landscape art;
no separate icon, wordmark, crop or redesign is claimed. Verify legibility at
narrow widths and both palettes in the final rendered artifact. All three locale
builds include the same bytes; the theme/language controls remain available.

## Extend the reference

Add each source module to `api-coverage.toml` and its authored English page to
`content/en/api/`. Excluding a module requires a reason. Navigation derives from
the manifest in module-name order. The authored implementation owns canonical
symbol identity; package reexports are rendered without duplicating that identity.
No runtime import or dynamic discovery is permitted.

Inspect changed canonical units with:

```bash
python tools/locale_documentation.py inventory
```

Review English changes before updating the matching unit's `sourceHash` in
`docs/i18n/units.toml`. The inherited `fuzzy-doc-unit-v1` hash binds identity,
kind, signature, and source body. Path changes preserve stable page IDs.

Russian and Simplified Chinese translations begin as `missing`; generated pages
show a visible English fallback. The builder never creates translation approvals.
This initial renderer rejects any target state other than `missing`; reviewed
translation selection must be implemented before publishing draft or approved
resources. It cannot silently substitute English for an approved translation.
Approval requires the accountable editorial/technical or mathematical roles,
UTC review time, reviewer identity, and reviewed source hash defined by the
validator. Changed English invalidates approved translations as `stale`.

## Dependency and asset maintenance

Review version changes in `docs/requirements-api.txt`, then regenerate the full
transitive lock with `uv pip compile docs/requirements-api.txt -o
docs/requirements-api.lock --generate-hashes --universal`. Repeat strict builds and unit
tests before review. Product dependency metadata and `uv.lock` remain independent.

The vendored MathJax 3.2.2 SVG renderer is Apache-2.0 licensed; its upstream
license is adjacent to the bundle. It renders mathematical glyphs as SVG paths
without remote font or CDN dependencies. Preserve the license during upgrades.

## Versioned API publication and release transfer

The Pages language chooser at `/1337/api/latest/` links the current English,
Russian and Simplified Chinese renders. Release 0.4.0 also has an immutable
`/1337/api/0.4.0/{en,ru,zh-cn}/` reference. Its publication preserves every
file in `/1337/api/0.3.0/{en,ru,zh-cn}/` from the original 0.3.0 release.

On a clean committed 0.4.0 checkout, before the product tag exists, render
the current reference and a separate versioned reference from the same installed wheel:

```bash
python tools/build_api_reference.py --release-version 0.4.0
```

Latest is written to `_build/api-reference/{locale}/`. The immutable render in
`_build/api-versions/0.4.0/{locale}/` has version-specific canonical URLs, language
navigation, sitemap and source links. The builder verifies repeatability and seals
the original bytes in `_build/docs/1337-0.4.0-api-docs.tar.gz` and
`_build/docs/1337-0.4.0-api-docs.manifest.json`.

Select the verified historical pair, then compose the three channels:

```bash
python tools/compose_documentation.py --select-version-source . > _build/docs/api-selection.json
python tools/compose_documentation.py \
  --product-site _build/product-site --api-root _build/api-reference \
  --retained-api-archive _build/docs/retained-api/1337-0.3.0-api-docs.tar.gz \
  --retained-api-sha256 cb6be49340862ff2fef1319124f17962299b162fc0e83b6b2f5d480b3016ebca \
  --version-root _build/api-versions/0.4.0 \
  --output _build/pages/site --revision "$(git rev-parse HEAD)" --base-path /1337
```

After the annotated `v0.4.0` tag and both GitHub Release assets exist, the
selector returns two verified archive/digest pairs. The workflow builds latest
and supplies both pairs to the composer with repeated `--retained-api-archive`
and `--retained-api-sha256` arguments, in matching order. A missing prior tag,
missing asset, changed digest or source mismatch fails the selection. Later
checkouts retain every registered release up to their package version. To publish a
new immutable route, register its version under the policy in
[ADR 0116](../adr/0116-immutable-versioned-api-artifacts.md).

The transfer verifier checks a sealed pair against an independently selected
commit, tree and timestamp:

```bash
python tools/compose_documentation.py \
  --verify-version-archive _build/docs/1337-0.4.0-api-docs.tar.gz \
  --archive-manifest _build/docs/1337-0.4.0-api-docs.manifest.json \
  --expected-version 0.4.0 --expected-revision "$(git rev-parse HEAD)" \
  --expected-tree "$(git rev-parse 'HEAD^{tree}')" --expected-epoch "$(git show -s --format=%ct HEAD)"
```

Release delivery transfers the sealed pair from the accepted master Documentation
run's `api-docs-COMMIT-RUN_ATTEMPT` artifact into the GitHub Release.
The verifier binds the archive to the annotated tag, transfer manifest, complete
three-locale file inventory and per-file hashes. The original 0.3.0 archive
and manifest also have independently recorded published SHA-256 digests.

Each release acquisition has a 120-second deadline. Individual HTTP reads are
limited to 30 seconds, 1 MiB of metadata, 16 KiB per manifest and 128 MiB per
archive. Asset redirects are limited to three official CDN hops. Only GitHub
metadata requests can carry the API credential. The composer allows 512 MiB
of expanded tar and 20,000 regular files per archive. Both originals must pass
before the retained directory becomes available.
