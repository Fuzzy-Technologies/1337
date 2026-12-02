# 0.4.0 operator guide custody

`pages/` holds the original guide files and their local rendering assets from the
successful master Pages deployment of `v0.4.0`. The receipt records the source
revision, GitHub artifact and deployment IDs, archive and provenance digests, and
each retained file's SHA-256, byte count and original public path. The provenance
embedded in the Pages archive matched the copy uploaded as documentation evidence.
Each retained file matched both the product and final artifact inventories.
[Receipt](receipt.json) · [Deployment job](https://github.com/Fuzzy-Technologies/1337/actions/runs/46696128500/job/142819326481)

The deployed guide contained 13 English, four Russian and four Simplified
Chinese HTML pages, plus one training JSON file. The Russian and Chinese pages
link to the published English editions of chapters that had no translation. The
three local assets are two stylesheets and the theme script. The historical
stylesheet imports Google Fonts.

The snapshot is repository evidence for the version archive. Its HTML keeps the
original canonical URLs, language switches and relative links. A versioned Pages
mount needs to resolve those links from its new routes.

## Offline verification

```bash
uv run --offline --locked --extra dev pytest -o addopts='' tests/unit/test_documentation_custody.py
```
