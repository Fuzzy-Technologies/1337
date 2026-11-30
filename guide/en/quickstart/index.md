---
layout: guide
lang: en
title: Quickstart
translations: "/quickstart/"
---

# Quickstart

Use CPython 3.13 or newer. In PyCharm, open the project terminal in the directory where you want to keep the example.

## Install a reviewed wheel

**Windows (PowerShell or the PyCharm terminal)**

```powershell
py -3.13 -m venv .venv-demo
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

The version line should read `1337 0.4.0`. To install a local wheel, download it and `SHA256SUMS` from the [release files](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0), compare the wheel's SHA-256 with that entry, then repeat the pip install command above using `./1337-0.4.0-py3-none-any.whl` in place of `1337==0.4.0`.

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

Copy the entire `portal-review` directory. From its new parent, check the workspace and evidence.

**Windows**

```powershell
.\.venv-demo\Scripts\python.exe -m fuzzy1337 workspace open portal-review/workspace --json
```

**Linux / macOS**

```sh
.venv-demo/bin/python -m fuzzy1337 workspace open portal-review/workspace --json
```

[Walk through the seven examples](../saved-web/) or [export a fresh report](../reports/).
