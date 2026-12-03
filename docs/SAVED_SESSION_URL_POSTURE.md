# Saved session URL posture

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
and credential data out of the selected file. The `session-url` profile is
available for individual `review-posture` runs.
