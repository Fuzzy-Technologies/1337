# Saved session posture

## URL parameter names

Select a saved, pre-redacted observation for offline review. Supply only
parameter names already identified in the query and path portions of each URL.

```json
{
  "schema_version": 1,
  "profile": "session-url",
  "url_facts": [
    {
      "applicability": "applicable",
      "query_parameter_names": ["session_id", "view"],
      "path_parameter_names": null
    }
  ]
}
```

```sh
1337 response review-posture session-url.json
```

The profile accepts one to 64 rows and up to 32 names of one to 64 ASCII
characters per list. Each name uses letters, digits, or `._~-`. Use `[]`
when the supplied facts establish an empty list and `null` when the
corresponding part of the URL is unknown. Use `applicable` for known relevant
session context, `expired` for expired context, `unrelated` for known
non-session context, and `unknown` when applicability is unresolved.

For applicable rows the review recognizes `sessionid`, `session_id`,
`jsessionid`, `phpsessid`, and `asp.net_sessionid` in the query, and
`jsessionid` among path parameter names. Matching is case-insensitive. The
codes `session-parameter-in-query` and `session-parameter-in-path` express
the presence of a recognized name in the supplied part of the URL. A missing
part keeps the row `unknown` and preserves an observation from the known
part. Expired, unrelated, and applicability-unknown rows carry no observations.

The response contains the original input SHA-256, one-based row positions,
statuses, and fixed observation codes. These are posture observations from
operator-supplied names, with zero requests to the source. Keep URL values
and credential data out of the selected file.

If the selected JSON is malformed, the Python review function raises a fixed
`ValueError`. Its message contains no supplied field names, and its normal
traceback has no chained decoder exception containing the source text or
bytes. The terminal command reports `invalid_configuration` and exits with
status 2.

## Static POST forms

Select a complete, pre-redacted HTML document and list the known session
context for each source form in document order. Remove credential values,
cookie contents, token values and URL secrets from the source before saving
it. This example represents one form in a document selected by the operator.

```json
{
  "schema_version": 1,
  "profile": "session-form",
  "document_url": "https://account.example.test/profile",
  "html": "<form method='post' action='/settings'><input type='hidden' name='_csrf'></form>",
  "form_contexts": ["applicable"]
}
```

```sh
1337 response review-posture session-form.json
```

Use `expired`, `unrelated` or `unknown` when applicable. Only an applicable
same-origin HTTPS POST form is eligible for the token-field check. The
review recognizes an enabled hidden input named exactly `_csrf`,
`csrf_token`, `csrfmiddlewaretoken` or `__RequestVerificationToken`. Input
values play no part. An eligible form with none of those fields produces the
informational observation `no-recognized-hidden-token-field`. Other server-side
defenses, token transport, authentication success and CSRF validation require
different evidence.

The maximum input is 512 KiB of JSON containing up to 256 KiB of UTF-8 HTML,
8,192 markup tokens, 4,096 bytes per token and 64 forms. The number of
supplied contexts must match the source forms for a supported document.
Ambiguous ownership, dynamic or incomplete markup, submission overrides and
unsupported destinations keep affected observations unknown. Review performs
zero requests and submits no forms. Session context comes from the operator;
a saved session identifier alone does not establish an authenticated state.

## Link a recorded session declaration

For an individual `session` or `session-form` review containing a concrete
document URL, select the existing workspace that holds the document's GET
request template. Supply that template's complete `request:` digest.

```sh
1337 response review-posture session-form.json \
  --session-workspace saved-workspace --request-template "$REQUEST_TEMPLATE"
```

The review reopens the existing model, matches the document origin and path
to its GET endpoint, resolves the exact recorded template and reads its
workspace-scoped session declaration. The output associates the selected
input SHA-256 with the model revision and the endpoint, template and session
digests. The field `authentication` remains `unverified`; a recorded
declaration establishes neither login success nor session freshness. A
different workspace, unmatched template or template with no session
declaration fails the selection. This profile requires a query-free concrete
document URL, and accesses no credential material. Batch scans retain their
operator-supplied source classification.

## Portable evidence

```sh
1337 response scan-saved session-report session-url.json session-form.json
1337 workspace open session-report/workspace --json
```

The workspace and reports retain the exact SHA-256 of each selected input,
its source profile, status and fixed posture counts. When no selected form,
URL or cookie context is applicable, the saved outcome is `not-applicable`.
An unresolved context stays `unknown`; a fully checked, fixed response is
`assessed` with zero observations. Operator-supplied names,
form HTML and URLs are omitted. Reopening verifies the retained redacted
findings and evidence after the original selections are removed. A new review
of source predicates requires the selected input bytes.

[Rehearse a saved form review and verify the report after handoff](SAVED_WEB_SCAN_DEMO.md#offline-session-handoff).
