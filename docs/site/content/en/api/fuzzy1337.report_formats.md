# Render a saved report

Use `SerializeJson` for the whole model, `SerializeSarif` for security findings,
`RenderHtml` for a standalone page and `SerializeJunit` for test results. Each
function takes a [ReportSnapshot](fuzzy1337.reporting.md) and returns bytes.

After the [saved-response walkthrough](/1337/guide/en/saved-web/), run this
example next to `portal-review/`. It verifies the evidence referenced by the
model, then renders the checked snapshot in memory.

```python
from pathlib import Path

from fuzzy1337.model import LocalModelStore
from fuzzy1337.report_formats import RenderHtml
from fuzzy1337.reporting import ReportSnapshot, VerifyReportEvidence

workspace = Path("portal-review/workspace")
snapshot = ReportSnapshot(LocalModelStore(workspace).Open())
checked = VerifyReportEvidence(snapshot, workspace)
html_bytes = RenderHtml(checked)
```

For file output and an export receipt with the size and SHA-256, use the
[report export command](/1337/guide/en/reports/).

::: fuzzy1337.report_formats
