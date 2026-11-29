# Saved response review

`1337 response` reviews and compares explicitly selected saved inputs.
Each operation prints one JSON result for local inspection or CI. The
output identifies the input basis and preserves unresolved observations.

## Review an original response against a retained fallback

Select two acknowledged `owned-content-response` receipts from different
paths that the operator already knows were missing. Select one candidate
receipt from a third path in the same workspace and origin with the same
recorded scope reference.

```sh
1337 response review-fallback "$WORKSPACE" \
  --missing-receipt "$MISSING_FIRST" --missing-receipt "$MISSING_SECOND" \
  --candidate-receipt "$CANDIDATE"
```

The SDK verifies all three original acquisitions and their saved model and
workspace associations. The comparison uses exact body digests and sizes
with the verified media type. A matching candidate returns
`matches-fallback`. An eligible baseline with a different candidate returns
`differs-from-fallback`, which describes a difference in the saved response.
An empty control body or inconsistent baseline returns `unassessed` and a reason.
The result identifies the three receipts and the verified revisions.

## Review supplied posture facts

Provide one pre-redacted UTF-8 JSON observation file. A valid result
reports `source_kind: operator-supplied` and the exact SHA-256 of the file.
The input limit is 512 KiB.

```sh
1337 response review-posture "$OBSERVATION_FILE"
```

### Redirect

The redirect profile requires the five fields shown below.

```json
{
  "schema_version": 1,
  "profile": "redirect",
  "source_url": "https://example.invalid/account",
  "status": 302,
  "location_values": ["/login"]
}
```

The SDK interprets HTTP status and the selected Location values for one
saved response. The result gives the number of Location fields and a fixed
classification covering absent or ambiguous values, malformed or unsupported
destinations, same-origin and cross-origin transitions, and HTTPS downgrade.
A cross-origin result describes the recorded transition. The review only reads
the selected observation. See the
[Location field definition](https://www.rfc-editor.org/rfc/rfc9110.html#name-location).

### Session cookies and credential forms

Supply pre-redacted attribute facts for up to 128 cookies selected by the
operator. Use JSON null for an unknown `secure` or `http_only` fact. Use one
of `strict`, `lax`, `none`, `omitted`, `invalid` or `unknown` for
`same_site` and one of `applicable`, `expired`, `unrelated` or `unknown` for
`applicability`. Select `unrelated` only when the operator knows that a cookie
serves another purpose, such as a public display preference. Use `unknown` when
its session role or applicability cannot be established. This example supplies
a complete redacted HTML document alongside the cookie facts.

```json
{
  "schema_version": 1,
  "profile": "session",
  "cookie_facts": [
    {"secure": true, "http_only": true, "same_site": "lax", "applicability": "applicable"}
  ],
  "document_url": "https://example.invalid/account",
  "html": "<form action=\"/account\" method=\"post\"><input name=\"password\" type=\"password\"></form>"
}
```

Use null for both `document_url` and `html` in a cookie-only observation.
The review reports a position and status for each selected cookie. Expired,
unrelated and applicability-unknown cookies produce no policy observations.
An applicable cookie with `same_site: "none"` and `secure: false` reports
both `missing-secure` and `same-site-none-without-secure`. The second code
identifies the specific attribute combination. A null `secure` leaves this
combination unresolved. The result describes the supplied attributes and
makes no claim about browser acceptance, delivery or authentication. Forms
are interpreted from the selected markup. Results cover insecure transport,
password controls in GET forms and an action declared for a different
scheme, host or effective port. A cross-origin action can be expected for
an identity provider. Ambiguous markup or behavior gives an unknown result.
See [Set-Cookie attributes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie),
the [HTML form standard](https://html.spec.whatwg.org/multipage/forms.html#the-form-element)
and the [URL origin rules](https://url.spec.whatwg.org/#origin).

### Cache policy

Supply schema version 1, profile `cache`, the explicitly selected
`sensitive` boolean and a `cache_control_values` array. Each string
represents one saved Cache-Control field value. Use an empty array for
observed absence. The review reports supported sensitive-response policy
observations and preserves ambiguous or unsupported directives as unknown.
See [HTTP caching directives](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2).

## Compare two saved observations

Select a baseline and a candidate from the same redirect, session or cache profile. For meaningful
aggregate changes, use the same selection criteria for the two observations.

```sh
1337 response compare-posture "$BASELINE" "$CANDIDATE"
```

Add `--output-html comparison.html` to write a standalone report to a new
file in an existing directory. The report shows the two sides and each
section's outcome alongside the same JSON result on stdout.

The command reassesses both original observation files and returns their
separate SHA-256 digests. It compares redirect class and count, aggregate
cookie and form observations, or supported sensitive-response cache observations. Cookie and form summaries count statuses and
observations. Reordering rows leaves the summaries equal. The comparison
describes the selected sets as a whole, with locations and identities omitted
from the result.

For cache observations, both sides must designate sensitive content and have an
assessed policy to establish a change. Each side reports the original
`sensitive` designation and its policy assessment status. An applicable side
lists its observed codes with counts of one, or an empty object when none apply.
An unknown policy or a non-sensitive selection returns `observations: null`.
The HTML shows the two observation codes separately. Reordering directives or
changing only a max-age value can leave the supported observations unchanged.
The comparison describes the supplied policy and does not test cache behavior.

Each requested comparison reports its own outcome.

| Outcome      | Meaning                                                         |
| ------------ | --------------------------------------------------------------- |
| `changed`    | Both sides are comparable and their observed summaries differ.  |
| `unchanged`  | Both sides are comparable and their observed summaries agree.   |
| `unassessed` | One or both sides lack enough supported information to compare. |

Ambiguous or malformed redirects and unknown cookie or form observations
make their respective comparisons unassessed. Two cookie-only inputs omit
the form comparison. A missing form input on only one side is reported with
a null summary for that side. The aggregate outcome is `changed` when any
comparable section changed, `unassessed` when remaining unknowns prevent an
unchanged conclusion, and `unchanged` when all requested comparisons agree.
CI can inspect the individual results when its policy requires complete coverage.

Exit 0 means that the selected operation completed. Exit 2 identifies invalid
arguments or observation data, including a missing observation file or mixed
profiles. A selected HTML destination that already exists also returns exit 2.
Exit 4 identifies unverified retained custody or a storage failure. An
interruption during HTML publication returns exit 130. A publication failure
reports `output_published`, which can be true if the complete report was
linked before the failure.

Use the [saved-response scanner workflow](SAVED_WEB_SCAN_DEMO.md) to assess
several explicit inputs and retain their redacted findings and reports.
