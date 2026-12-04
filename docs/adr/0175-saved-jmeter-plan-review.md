# ADR 0175: Saved JMeter plan review

- Status: Accepted
- Date: 2026-12-03
- Decision owners: Fuzzy Technologies
- Related work: #156, #153

## Context

The saved result summary retains observed samples and operator declarations.
A separate static view can verify the stated shape and configured sample
budget directly against the saved plan it describes.

## Decision

Use the existing pinned original and no-clobber JSON report boundaries.
Recognize the JMeter 5.6.3 UTF-8 JMX save format with one test plan, one finite
thread group and one constant timer. Accept up to 64 KiB, 10 threads, 20
iterations, eight allowed HTTP samplers and 200 scheduled samples. Require
one through 30 seconds for ramp-up, 50 through 5000 milliseconds of constant
delay, and one through 5000 milliseconds for each connection/response timeout.
The single destination is a literal `http` loopback address and port shared by
all GET and HEAD samplers. The restricted profile requires disabled redirect
following and embedded-resource retrieval, empty arguments, literal paths and
the built-in HttpClient4 sampler implementation.

Reject unrecognized properties and components, duplicate property names,
arbitrary scripts, plugins, external references, disallowed XML declarations,
and ambiguous or unsupported values. Use standard-library XML parsing only
after a UTF-8 and declaration preflight. The result is a pure description of
the selected XML and contains aggregate facts and the original source digest.
It supplies no provider-run result, provider configuration, network traffic,
or actual-request count. The previous CSV summary schema and command stay
compatible.

## Verification

Verify a hand-authored ten-thread JMX against its configured-sample oracle.
Exercise the installed offline CLI, digest and publication failures, exact
budget thresholds, unsupported properties and closed XML parsing. Use
tripwires against native process and network access. The JMeter [test-plan
manual](https://jmeter.apache.org/usermanual/test_plan.html) documents the
component and iteration semantics used in the profile.
