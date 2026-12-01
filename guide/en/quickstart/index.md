---
layout: guide
lang: en
title: Quickstart
translations: "/quickstart/"
---

# Quickstart

Use CPython 3.13 or newer. In PyCharm, open the project terminal in the directory where you want to keep the example.

Install [1337 0.4.0 from PyPI](https://pypi.org/project/1337/0.4.0/) in a new virtual environment. For an older installation, use the [0.3.0 quickstart](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/quickstart/).

## Install a reviewed wheel

**Windows (PowerShell or the PyCharm terminal)**

Check that `python --version` in the terminal shows 3.13 or newer. If you use uv to select the interpreter, run `uv venv --seed --python 3.13 .venv-demo` instead of the first command.

```powershell
python -m venv .venv-demo
.\.venv-demo\Scripts\python.exe -m pip install 1337==0.4.0
.\.venv-demo\Scripts\python.exe -m fuzzy1337 --version
```

**Linux or macOS**

```sh
python3.13 -m venv .venv-demo
.venv-demo/bin/python -m pip install 1337==0.4.0
.venv-demo/bin/python -m fuzzy1337 --version
```

In PyCharm, select the newly created Python executable as the project interpreter.

The version line should read `1337 0.4.0`. For a local wheel, obtain the expected SHA-256 independently. Download the wheel and `SHA256SUMS` from the [release files](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0). Compare the wheel's SHA-256 with the expected value, then repeat the pip install command above using `./1337-0.4.0-py3-none-any.whl` in place of `1337==0.4.0`.

1337 brings security assessment and investigation into a shared workflow for security engineers, AI agents and CI/CD pipelines. Each finding points back to the evidence behind it. Share the saved workspace so a colleague can verify the original records and reproduce the report offline.

## Open your first report

In a directory where `portal-review` does not yet exist, run the bundled example.

**Windows**

```powershell
.\.venv-demo\Scripts\python.exe -m fuzzy1337 demo saved-web portal-review --json
```

**Linux / macOS**

```sh
.venv-demo/bin/python -m fuzzy1337 demo saved-web portal-review --json
```

Open **`portal-review/reports/overview.html`** in a browser. The demo reads seven saved inputs. Six can be assessed. Input 5 leaves the cookie's applicability unknown. Select a finding and match its input number and SHA-256 to `scan-summary.json`.

## Hand off the result

Keep the terminal in the project directory containing `.venv-demo`. The commands below copy the entire review to a new `handed-off-review` directory and verify the copy. Choose an unused destination name.

**Windows**

```powershell
Copy-Item -Recurse .\portal-review .\handed-off-review
.\.venv-demo\Scripts\python.exe -m fuzzy1337 workspace open handed-off-review/workspace --json
```

**Linux / macOS**

```sh
cp -R portal-review handed-off-review
.venv-demo/bin/python -m fuzzy1337 workspace open handed-off-review/workspace --json
```

[Walk through the seven examples](../saved-web/) or [export a fresh report](../reports/).
