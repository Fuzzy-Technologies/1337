# ADR 0168 — Run the saved-response scanner through the shared model

Accepted on 2026-11-29 for the offline demonstration of
[#53](https://github.com/Fuzzy-Technologies/1337/issues/53).

## Decision

Run a single passive scanner workflow on the bundled synthetic inputs or
one to sixteen selected, pre-redacted response observations. Admit each
bounded file and verify the distinct input digests before creating an
output root. Evaluate the saved redirect, session and cache policies using
the same predicates in both workflows. Preserve independent indications
of posture and unknown coverage.

Register each selected source digest in the shared model. Retain only the
redacted reduction for arbitrary supplied files. The demo also publishes
its exact synthetic originals. Each positive posture code gets an
informational Finding attributed to the supplied source and evidence
digest. The empty saved-input scope keeps the existing report provenance
join while providing no target, permission or consent.

Reopen the accepted model and verify the reduced evidence before using
the standard report exporters. Publish only in a new output root. On
storage or report failure the command returns a fixed failure phase.

## Acceptance

Exercise both installed CLI entry points, exact input digests, known
positive, fixed and unknown results, model and evidence reopening, and
standard JSON and HTML output. Exercise refusal before writing the
output root for invalid or duplicate selected inputs.
