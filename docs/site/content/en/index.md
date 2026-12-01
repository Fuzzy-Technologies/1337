# 1337 API reference { #1337-api-reference }

![1337 Security Workbench by Fuzzy Technologies](assets/images/1337-logo.png)

This reference covers the Community Python interfaces. Before building an
extension, check the [compatibility policy](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md)
for the stability of the specific interface you plan to use.

The reference derives its generated API entries from static analysis of a
clean-installed wheel. The Russian and Simplified Chinese pages label English
fallback wherever a current translation awaits approval.

## Open your first offline report { #try-the-release }

Install the reviewed Community wheel in a clean CPython 3.13 or newer
environment. The [operator quickstart](https://fuzzy-technologies.com/1337/guide/en/quickstart/)
covers interpreter setup and installation. Record the version and choose an
unused output directory.

```sh
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Open `portal-review/reports/overview.html` in your browser. The demo reads seven
bundled synthetic inputs. Six are assessed, input 5 remains unknown, and the
overview lists seven informational Findings. In **Findings**, choose one result
and match its input number and SHA-256 digest to `portal-review/scan-summary.json`.
The [saved web demo guide](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md)
walks through the inputs.

Keep the complete `portal-review/` directory so you can reopen the model with
its evidence. Choose a new output file when exporting it again.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

## Compare source scores and observations { #next-development-assessment }

The [five-level source severity API](api/fuzzy1337.assessments.md) records
original CVSS scores separately from linguistic memberships and target risk.
The [guided assessment](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/)
walks through the Finding, the candidate Intel association, and the offline HTML
report.

For a development wheel, retain the exact reviewed Git commit and wheel file.
Multiple development wheels can share a package version.

## Create and reopen a workspace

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

This prints `1` and cleans up the temporary workspace. See the
[workspace API](api/fuzzy1337.workspace.md), [scope API](api/fuzzy1337.scope.md),
[model API](api/fuzzy1337.model.md), and [evidence API](api/fuzzy1337.evidence.md).
These interfaces are Experimental. Execution requires the authority defined by
the scope and policy contracts.

## Coverage rule { #coverage-rule }

The API coverage manifest classifies each first-party module as an authored
reference surface or a documented exclusion. Search indexes every documented
module. The build checks the locally hosted MathJax renderer using inline
math $x$ and this block formula.

$$
x^2
$$

## Product site and language routes { #product-site-and-language-routes }

- [Product overview](/1337/)
- [English API reference](/1337/api/latest/en/)
- [Russian API reference](/1337/api/latest/ru/)
- [Simplified Chinese API reference](/1337/api/latest/zh-cn/)
