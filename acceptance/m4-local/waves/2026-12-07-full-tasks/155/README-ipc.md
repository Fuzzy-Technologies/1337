# Owned browser QA, issue #155

The native JUnit comes from the actual installed wheel in isolated Debian 13.
The guest had no external network interface. It ran pinned Chromium through
Playwright 1.65.2 with the established Linux descendant owner.

The installed positive case reopened all four original receipts after relocating
its evidence directory. It compared eight independent fixture responses and
the browser's ten selected actions. The authorization test used the exact
invocation, scope revision, request cap and original/effective plan checksums.
The request gate suppressed the intentionally unselected local browser action
before it reached the fixture. The second boundary preserved exactly two
requests under the lower budget. Digest, required field and consent refusals
left no evidence. Separate native checks verified that retained receipts and
files omitted both known synthetic secrets and that actual observed Chromium
descendants were gone when cancellation returned. The native run inspected
`worker.json` during the live invocation, verified owner-only Unix socket
permissions and delivered one frame to the same UID. It denied a second
read, exercised an input directory path over the Unix socket path limit and
verified removal of the socket after cancellation and an unclaimed handoff.

Browser metadata records the selected Playwright-scoped forwarding boundary.
The associated fixture rows independently describe server activity. The JSON
worker input carries only the binding, effective plan and scope. The credential
was transferred over the private local channel and never persisted by the
launcher. The final review added unit-only socket lifecycle checks after the
Linux guest was launched. Its freshly built wheel and native test source are
byte-identical to the files hashed in the Linux guest. Successful test and
receipt export ended with the terminal marker `M4EXIT 0`.

The instrumented direct browser run in this package is a different check.
It reproduces the full, refused and request-budget cases against a real
owned loopback fixture to measure executed lines and branches. The native
wrapper and evidence-owner assertions were verified in the Linux guest.

Use the built wheel and its pinned browser dependencies. From a checkout
with the Python fixtures and the installed interpreter selected, run:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 FUZZY1337_RUN_BROWSER_JOURNEY_ACCEPTANCE=1 \
  python -I -m pytest -q tests/integration/test_browser_journey_acceptance.py
```

The regular unit case selection uses `tests/unit/test_browser_journey.py`,
the journey and report command unit tests, the journey contract and the
repository Python style tests. The complete EN/RU API build and locale
validation ran separately from native Chromium.
