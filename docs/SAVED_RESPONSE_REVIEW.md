# Saved response review

`1337 response` exposes two offline reviews. Each prints one JSON result.
Both can run in a local shell or as a CI step over explicitly selected saved
inputs. The output identifies its input basis and reports the observed
condition or an unresolved comparison.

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

A redirect input contains exactly these fields:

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

Supply pre-redacted attribute facts for the session cookies selected by the
operator. Use JSON null for an unknown `secure` or `http_only` fact. Use one
of `strict`, `lax`, `none`, `omitted`, `invalid` or `unknown` for
`same_site` and one of `applicable`, `expired` or `unknown` for
`applicability`. The following input selects a complete redacted HTML document
as well:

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
The review reports fixed policy observations and positions. Applicable
cookies, expired cookies and unknown applicability remain distinct. Forms
are interpreted from the selected markup. Relevant results concern insecure
document or submission transport and a password control in a GET form.
When static interpretation cannot establish the posture, the form result
is unknown. See [Set-Cookie attributes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
and the [HTML form standard](https://html.spec.whatwg.org/multipage/forms.html#the-form-element).

Exit 0 means that the selected review completed. Read its outcome to decide
the appropriate CI policy. Exit 2 identifies invalid arguments or observation
data. Exit 4 identifies unverified retained custody or a storage failure.
