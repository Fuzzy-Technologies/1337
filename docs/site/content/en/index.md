<a id="1337-python-api-reference"></a>

# 1337 API reference { #1337-api-reference }

![1337 Security Workbench by Fuzzy Technologies](assets/images/1337-logo.png)

Use the Community Python interfaces to reopen a saved workspace, trace Findings
to retained evidence, and export an offline report for a colleague or a CI job.
Before building an extension, check the [compatibility policy](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md)
for the stability of the specific interface you plan to use.

The reference derives its generated API entries from static analysis of a
clean-installed wheel. The Russian and Simplified Chinese pages label English
fallback wherever a current translation awaits approval.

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
The [saved web demo guide](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md)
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

## Choose an interface { #choose-an-interface }

See the [workspace API](api/fuzzy1337.workspace.md), [scope API](api/fuzzy1337.scope.md),
[model API](api/fuzzy1337.model.md), and [evidence API](api/fuzzy1337.evidence.md).
These interfaces are Experimental. Execution requires the authority defined by
the scope and policy contracts.

### Create and reopen a workspace { #create-and-reopen-a-workspace }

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

## Coverage rule { #coverage-rule }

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
- [English API reference](/1337/api/latest/en/)
- [Russian API reference](/1337/api/latest/ru/)
- [Simplified Chinese API reference](/1337/api/latest/zh-cn/)
