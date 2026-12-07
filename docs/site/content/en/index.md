<a id="1337-python-api-reference"></a>

# 1337 API reference { #1337-api-reference }

![1337 Security Workbench by Fuzzy Technologies](assets/images/1337-logo.png)

Use the Community Python interfaces to reopen a saved workspace, trace Findings
to retained evidence, and export an offline report for a colleague or a CI job.

## Create and reopen a workspace { #create-and-reopen-a-workspace }

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

with TemporaryDirectory(prefix="1337-demo-") as directory:
    store = LocalWorkspaceStore(Path(directory) / "workspace")
    initial = store.Create(WorkspaceConfiguration("Synthetic demo"), "synthetic-demo")
    store.Save(initial)
    print(store.Open().revision)
```

This prints `1` and cleans up the temporary workspace.

## Choose an interface { #choose-an-interface }

| Task                               | Common Python imports                                                                                                                                                                                             |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Open a saved workspace             | [`LocalWorkspaceStore`](api/fuzzy1337.workspace.md#fuzzy1337.workspace.LocalWorkspaceStore.Open) from `fuzzy1337.workspace`.                                                                                      |
| Read an evidence manifest          | [`LocalEvidenceStore.ReadManifest`](api/fuzzy1337.evidence.md#fuzzy1337.evidence.LocalEvidenceStore.ReadManifest) from `fuzzy1337.evidence`.                                                                      |
| Verify evidence linked to a report | [`ReportSnapshot`](api/fuzzy1337.reporting.md#fuzzy1337.reporting.ReportSnapshot) and [`VerifyReportEvidence`](api/fuzzy1337.reporting.md#fuzzy1337.reporting.VerifyReportEvidence) from `fuzzy1337.reporting`.   |
| Review findings                    | [`LocalModelStore`](api/fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open) from `fuzzy1337.model` and [`Findings`](api/fuzzy1337.findings.md#fuzzy1337.findings.Findings) from `fuzzy1337.findings`.        |
| Export offline reports             | [`RenderHtml`](api/fuzzy1337.report_formats.md#fuzzy1337.report_formats.RenderHtml) or [`SerializeJson`](api/fuzzy1337.report_formats.md#fuzzy1337.report_formats.SerializeJson) from `fuzzy1337.report_formats`. |

These interfaces are Experimental. Before building an extension, check the
[compatibility policy](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md)
for the interface you plan to use. Checks that contact a target require the
execution authority defined by the [scope API](api/fuzzy1337.scope.md) and policy contracts.

<a id="start-with-a-saved-report"></a>

## Open your first offline report { #try-the-release }

Use the installation section of the [operator quickstart](https://fuzzy-technologies.com/1337/guide/en/quickstart/)
to install the reviewed Community wheel in a clean CPython 3.13 or newer
environment. Activate that environment to run the commands as shown. To use
the quickstart's interpreter directly, replace `python` in each command with
`.venv-demo/bin/python` on Linux or macOS, or `.\.venv-demo\Scripts\python.exe` in PowerShell.
Run from a directory where the `portal-review` name is available.

```sh
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Open `portal-review/reports/overview.html` in your browser. The demo reads seven
bundled synthetic inputs. Six are assessed, input 5 remains unknown, and the
overview lists seven informational Findings. In **Findings**, note the input
number for one result. In **Evidence**, expand **Technical evidence** and
locate that input under **Saved input SHA-256**. Compare the number and digest
with `portal-review/scan-summary.json`.
The [saved web demo guide](/1337/guide/en/saved-web/){ #saved-web-demo-guide }
walks through the inputs.

To hand off the result, share the complete `portal-review/` directory. From its
parent directory, reopen the workspace with its evidence and export the saved
model to a new JSON file.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

<a id="interpret-a-source-score-in-python"></a>

## Compare source scores and observations { #next-development-assessment }

The [five-level source severity API](api/fuzzy1337.assessments.md) records
original CVSS scores separately from linguistic memberships and target risk.
The [guided assessment](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/)
walks through the Finding, the candidate Intel association, and the offline HTML
report.

For a development wheel, retain the exact reviewed Git commit and wheel file.
Multiple development wheels can share a package version.

## Coverage rule { #coverage-rule }

The reference derives its generated API entries from static analysis of a
clean-installed wheel. The Russian pages label English fallback wherever a
current translation awaits approval.

The API coverage manifest classifies each first-party module as an authored
reference surface or a documented exclusion. Search indexes every documented
module. The build checks the locally hosted MathJax renderer using inline
math $x$ and this block formula.

$$
x^2
$$

<a id="language-and-edition"></a>

## Product site and language routes { #product-site-and-language-routes }

- [Product overview](/1337/)
- [Documentation versions](/1337/versions/en/)
- [English API reference](/1337/api/latest/en/)
- [Russian API reference](/1337/api/latest/ru/)
