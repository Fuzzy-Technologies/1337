# ADR 0176: Owned JMeter QA workloads

- Status: Accepted
- Date: 2026-12-03
- Decision owners: Fuzzy Technologies
- Related work: #156, #153, #157

## Context

ADR 0175 reviews a saved JMX plan. Running that profile requires an invocation
bound to its exact destinations, a pinned provider, and native result custody.
An in-process test fixture gives the initial QA profile a reproducible local
service and an independent count of completed sessions.

## Decision

Add the opt-in `1337 report jmeter-run` route for a verified JMX original and
the exact Apache JMeter 5.6.3 binary distribution. The launcher checks its
official pinned archive SHA-256 and size before extracting it into a private
directory. The JVM invocation, runtime settings and native result columns are
fixed. The installed Java runtime is supplied by the operator's PATH.

Use the finite JMX review from ADR 0175. Admit only the fixture's literal
`/catalog` and `/status` GET and HEAD routes. After validation, bind an
ephemeral IPv4 loopback service, replace the selected plan's port with the
owned socket's port, and replace original labels and comments. The generated
plan adds only a run label and the provider's built-in thread number to identify
the isolated test sessions. Original and effective bytes have separate digests.
Scope consent is explicit and applies to this invocation's fixture. The
existing policy and local executor bind the provider, plan, exact resolved
destinations, request ceiling and deadline to one short-lived launch grant.

Set a hard limit on served responses per synthetic session, including at the
maximum 200 samples. Bound the direct Java process, its captured stdout and
stderr, and fixture cleanup. Store the exact original native JTL result through
the local evidence owner before deriving facts. Completion requires admitted
fixture response counts, complete independently identified sessions, exact
provider samples and a successful native exit. Missing or incomplete output
does not establish completion. Cancellation and timeouts settle the owned
executor first and may publish truthful partial original evidence.

Two separate local acquisitions preserve the canonical adapter invocation
and exact synthetic scope with the same terminal provenance. The invocation
bytes must match the digest in the authorized grant. Receipts identify them
by their evidence records. Reaching the output limit is a failed run with a
distinct termination reason and exit status 4.

## Verification

Use the repository's ten-thread fixture with the installed command and the
verified Apache distribution. Check JTL custody, 40 successful samples, ten
complete independent fixture sessions, and actual interrupt cleanup. Test the
same production route with deterministic executor observations for refusal,
publication, partial-result and cancelled-result cases.
