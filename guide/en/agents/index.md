---
layout: guide
lang: en
translations: "/agents/"
title: Review saved evidence with an AI assistant
---

# Review saved evidence with an AI assistant

Run the [offline quickstart](../quickstart/) and give the assistant read access to a copy of `portal-review/`. Use the same files you would give to a colleague.

> Read `scan-summary.json`, `reports/model.json` and the matching file under `inputs/`. Pick one informational finding. Give its input position, SHA-256 and the recorded observation that supports it. Explain why input 5 remains unknown. Work from these files only.

Open `reports/overview.html` and find the same row under **Findings**. Check the cited digest against the input listed under **Evidence**. The report distinguishes a successful assessment with zero observations from an input that could not be assessed. Preserve that distinction when you share the answer.

If the assistant is reviewing a workspace from another machine, [reopen it and verify its evidence](../workspaces/) before exporting a new report.
