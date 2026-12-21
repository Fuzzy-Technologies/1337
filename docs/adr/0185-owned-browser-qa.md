# ADR 0185: Owned Chromium browser QA replay

- Status: Proposed implementation
- Date: 2026-12-07
- Decision owners: Fuzzy Technologies
- Related work: #155, #153, #157

## Context

ADR 0034 defines portable finite scenario declarations and offline preparation.
ADR 0090 keeps the existing offline renderer free of JavaScript and browser
navigation. An owned QA fixture establishes how a real browser can execute
explicitly selected stateful fixture actions and produce attributable metadata.
It needs separate consent, runtime scope checks and genuine process cleanup.

## Decision

Add an Experimental `report browser-journey` operation. It verifies one selected
scenario digest and rebinds its reviewed placeholder origin to an ephemeral
literal IPv4 loopback service started by the coordinator. Exact registered
URLs and the IP are scoped to this invocation. The launch uses the existing
SAFE capability policy, prepared scope, local executor, invocation-bound
grant and Linux descendant ownership from ADR 0091.

The closed action vocabulary covers navigation, reviewed form fields, form
submission and buttons that issue fixed same-origin JavaScript requests. The
operator chooses the actions and assertions from this fixture profile. A new
in-memory Chromium context retains synthetic session state until logout or
owner cleanup. A one-use Unix socket in the private invocation directory
delivers the bounded fixture-only passphrase to a same-UID worker. The
worker configuration contains the origin, scope and scenario. The
passphrase and ephemeral cookie stay in memory. The headless browser uses the installed pinned Playwright and
Chromium pair. The owned process receives a fixed package-relative browser
location without caller-supplied launch flags.

For each browser action, admit at most one exact HTTP request shape. Check
its exact destination, method, browser resource type, declared format and
current scope before contact. Block all other request shapes. The route
forwards to the fixture with automatic redirects and retries disabled.
Service workers, new pages, WebSocket connections and downloads are refused.
The profile installs no discovery or active assessment capability. One
monotonic worker budget controls startup, actions, waits and cleanup,
alongside the executor's launch deadline and native descendant ownership.
A per-action network bound, shared request count and request-rate delay apply
through the same deadline. A successful renderer is insufficient evidence of
a completed replay.

The DOM and observed requests are kept separate from the independent HTTP
fixture log, which confirms the actual method, exact route, response status
and session state. The original sanitized browser record adds the selected
step and resource type. Match the independent records before declaring
completion. The caller can reopen these through the existing content-addressed
owner using the manifest IDs in the receipt. Always mark timeout, cancellation,
policy failure or a missing original explicitly. Native Chromium/Node cleanup
must settle before issuing a terminal result.

## Verification

Run the installed command with the closed fixture, pinned Chromium and
Playwright on Linux. Verify the unauthenticated baseline, form sign-in, real
matching browser and server records, JavaScript GET/POST around one ordinary
state change, logout and no more protected access. Exercise the refusal for an
unselected same-origin fetch, request budget, wrong source pin and missing consent.
Observe actual browser processes in the test-owned descendant tree and verify
they exit on cancellation. Move the evidence directory before rereading its
originals. The same opt-in acceptance is suitable for a local gate.

[Playwright route forwarding contract](https://playwright.dev/python/docs/api/class-route#route-fetch)
