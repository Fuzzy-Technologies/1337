# Compare two saved observations

The [seven-record demo](SAVED_WEB_SCAN_DEMO.md) includes two redirects captured under different conditions. Compare the second record with the first to see the change from an HTTPS redirect on the same origin to an HTTPS-to-HTTP downgrade.

Run this example in the directory containing the `portal-review/` created by the quickstart. Open `portal-review/reports/comparison.html` in a browser, or read the comparison as JSON from standard output.

```sh
python -m fuzzy1337 response compare-posture portal-review/inputs/02.json portal-review/inputs/01.json --output-html portal-review/reports/comparison.html --json
```

Choose a new report filename on each run. Its parent directory must already exist. Check the SHA-256 identifier for each side against the inputs in the demo's **Evidence** section. For a cache-policy comparison, use inputs `06.json` and `07.json` in that order. Both designate sensitive content.

## Interpret the result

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
Exit 4 indicates a storage failure. An
interruption during HTML publication returns exit 130. A publication failure
reports `output_published`, which can be true if the complete report was
linked before the failure.
