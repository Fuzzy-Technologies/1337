# 1337 API reference

![1337 Security Workbench by Fuzzy Technologies](assets/images/1337-logo.png)

This reference documents the 0.3.0 Community Python interfaces. Symbol visibility
is not a stability promise: consult the repository compatibility policy before
building an extension against a specific contract.

API pages are authored in English and rendered through static analysis of the
clean-installed wheel. The build never imports the security runtime.
Russian and Simplified Chinese routes currently show explicit English fallback
content. No translation has been marked approved.

Version 0.3.0 includes commands, workspace/scope, Security Object Model, evidence,
adapter and executor interfaces. The installed core supports an owned local demo,
selected first-party checks with attributable Findings, durable reopen and offline
reports. Optional Nmap, Nuclei and Trivy providers have their own explicit
prerequisites and approvals. Search covers every documented module.

## Install the release

Community 0.3.0 supports CPython 3.11 and newer. Create an isolated environment
and call its interpreter directly.

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install 1337==0.3.0
.\.venv\Scripts\python.exe -m fuzzy1337 --version
```

**Linux and macOS**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 1337==0.3.0
.venv/bin/python -m fuzzy1337 --version
```

The version line should read `1337 0.3.0`. Use the interpreter from this
environment to run the Python example below.

## Use saved workspaces

The [operator quickstart](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/quickstart/)
walks through opening a saved model and exporting HTML. The [operator handbook](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/) covers
workspace storage and report formats. Quickstarts are also available in
[Russian](https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/quickstart/) and [Simplified Chinese](https://fuzzy-technologies.com/manuals/1337/0.3.0/zh-cn/quickstart/).
The [AI agent guide](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/agents/) explains how to cite the original
evidence. The [CI guide](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/ci/) covers keeping a workspace with
its build.

## Create and reopen a workspace in Python

Run this example with the interpreter selected above.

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

This prints `1` and removes its own temporary workspace. It contacts no target.
See the [workspace API](api/fuzzy1337.workspace.md), [scope API](api/fuzzy1337.scope.md),
[model API](api/fuzzy1337.model.md), [evidence API](api/fuzzy1337.evidence.md), and
[Nmap API](api/fuzzy1337.adapters.nmap.md). These surfaces are Experimental;
offline scope membership does not grant execution authority.

## Coverage rule

For each first-party module, the manifest declares an authored reference surface
or a documented exclusion. A new module requires a manifest decision before the
strict build succeeds. The representative inline formula $x$ and block formula
below verify the locally hosted MathJax SVG renderer:

$$
x^2
$$

## Product site and language routes

- [Product overview](/1337/)
- [English API reference](/1337/api/latest/en/)
- [Russian route with explicit English fallback](/1337/api/latest/ru/)
- [Simplified Chinese route with explicit English fallback](/1337/api/latest/zh-cn/)
