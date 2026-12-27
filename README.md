# 1337 Security Workbench

**English** · [Русский](docs/README.ru.md)

![1337 Security Workbench by Fuzzy Technologies](docs/site/content/en/assets/images/1337-logo.png)

> Models reason. 1337 keeps state, governs execution, and preserves evidence.

[Product site](https://fuzzy-technologies.com/1337/) · [Quickstart](https://fuzzy-technologies.com/1337/guide/en/quickstart/) · [Operator guide](https://fuzzy-technologies.com/1337/guide/en/) · [Latest Python API reference](https://fuzzy-technologies.com/1337/api/latest/en/) · [Documentation versions](#documentation-versions) · [Latest release notes and downloads](https://github.com/Fuzzy-Technologies/1337/releases/latest)

1337 gives security engineers, AI agents and CI/CD pipelines a local workbench for assessment and investigation. Start from saved findings and trace them back to the original evidence. Share the complete review folder so a colleague can verify the records and reproduce the report offline.

## Open your first report

Use a fresh virtual environment with **CPython 3.13 or newer** and choose a directory where `portal-review` does not yet exist. The version command should print `1337 0.4.0`. After installation, the demo runs offline using bundled records. [Windows, PyCharm and Linux/macOS setup](https://fuzzy-technologies.com/1337/guide/en/quickstart/) · [PyPI](https://pypi.org/project/1337/0.4.0/)

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Open **`portal-review/reports/overview.html`**. The seven bundled portal records contain redirects, sign-in forms, cookies and cache settings. Six can be assessed. Input 5 leaves the cookie's applicability unknown. Follow any of the **seven informational findings** back to its input number and SHA-256 digest. [Walk through the seven records](https://fuzzy-technologies.com/1337/guide/en/saved-web/)

## GitHub Actions

[1337 Code Pulse](https://github.com/Fuzzy-Technologies/1337-action/blob/v1.1.0/README.md)
checks Python syntax, Ruff rules and McCabe complexity (default limit 10).
It also flags duplicate functions, possible embedded secrets, misaligned
Markdown tables and license mismatches. These checks do not assess vulnerabilities.
Save this workflow as `.github/workflows/1337-quality.yml` and choose your
allowed SPDX identifier. [Example run](https://github.com/Fuzzy-Technologies/1337-action/actions/runs/52166303437)

```yaml
name: 1337 Code Pulse
on: [pull_request, workflow_dispatch]

permissions:
  contents: read

jobs:
  quality:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: Fuzzy-Technologies/1337-action@v1
        id: quality
        with:
          allowed-license: 'Apache-2.0'
```

Open **Actions → Summary → Open HTML report**. The ZIP also includes SARIF
and JSON. Findings are advisory unless you set `fail-on-findings: true`.
Tool errors fail the run. [Code Scanning upload](https://github.com/Fuzzy-Technologies/1337-action/blob/v1.1.0/README.md#inputs)
is opt-in. Use `@v1.1.0` for this exact release. Remove the old
`version: '0.4.164'` input to enable all checks with the default quality
source `0.4.166`. This selects source code independently of the PyPI package.

## Workflows for a reviewed source build

| Task                             | Current interface                                                                | What you keep                                                                            |
| -------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| First local run                  | [`1337 demo local`](docs/DEMO.md)                                                | Owned loopback target, live events, saved model, three acquisitions, JSON/SARIF          |
| Discover selected HTTP endpoints | [`1337 scan quick`](docs/QUICK_SCAN.md)                                          | Status-only Host/Port/Service/Endpoint objects; explicit scope and SAFE approval         |
| Discover selected TCP ports      | [`1337 scan ports`](docs/PORT_SCAN.md)                                           | Governed optional Nmap TCP-connect output and original XML; exact STANDARD confirmation  |
| Check an owned web endpoint      | [`1337 scan web`](docs/OWNED_GIT_HEAD_RECIPE.md)                                 | Selected first-party checks, attributable Findings and evidence; exact plan confirmation |
| Scan an owned image archive      | [`1337 scan image --profile native`](docs/NATIVE_IMAGE_WORKFLOW.md)              | Optional offline Trivy inventory/Findings with explicit material, scope and policy       |
| Export an owned local image      | [`1337 image export-local`](docs/LOCAL_IMAGE_REFERENCE.md)                       | Immutable Docker-save archive and config identity; separate approval for a later scan    |
| Check selected configuration     | [`1337 scan config --profile native`](docs/NATIVE_CONFIGURATION.md)              | Trivy Findings linked to the selected Dockerfile or already-rendered Kubernetes source   |
| Inspect saved image inventory    | [`1337 sbom image`](docs/IMAGE_SBOM_VIEW.md)                                     | Verified nested packages, license declarations and supplied Docker-use associations      |
| Use finite native Nmap arguments | [`1337 raw plan\|run\|replay`](docs/RAW_CLI.md)                                  | Original argument order, streams, status and a replayable evidence receipt               |
| Inspect and report offline       | [`workspace open`](docs/WORKSPACES.md), [`report export`](docs/REPORT_EXPORT.md) | Verified saved evidence; JSON, SARIF, HTML and JUnit from one model snapshot             |
| Gate a selected source           | [`1337 ci scan`](docs/CI_SCAN.md)                                                | Explicit finding predicate and separate execution/report outcomes                        |

Checks are bounded and selected; 1337 does not infer permission from a reachable
service. Discovery creates no vulnerability Finding merely because a port is open
or an endpoint responds. `scan_completeness: not-assessed` remains explicit.

The interactive `1337 shell` offers command discovery, history, model inspection
and lens context over the same state. The complete split-pane TUI, general MCP
service, autonomous target discovery, broad workflow lenses and M4 attack-path
showcase remain roadmap work. Experimental interfaces and compatibility classes
are documented in [Compatibility](docs/COMPATIBILITY.md).

## Work from a reviewed development revision

New development builds require CPython 3.13 or newer and pinned FuzzyRoutines
2.1.0. Build the wheel from one reviewed source revision in a fresh output
directory.

```bash
git clone https://github.com/Fuzzy-Technologies/1337.git
cd 1337
git checkout YOUR_REVIEWED_COMMIT
git rev-parse HEAD
python -m pip install uv==0.11.33
uv build --wheel --out-dir dist
python -m venv .venv-demo
.venv-demo/bin/python -m pip install dist/1337-*.whl
.venv-demo/bin/1337 --version
.venv-demo/bin/1337 doctor
```

On Windows use `.venv-demo\Scripts\python.exe` and
`.venv-demo\Scripts\1337.exe`. Build one selected revision in a fresh output
directory; select its exact wheel if other files are present. Version metadata
alone does not identify a development source revision.

Activate the environment (`source .venv-demo/bin/activate`, or
`.venv-demo\Scripts\Activate.ps1` in PowerShell), then preview the demo:

```bash
mkdir artifacts
1337 demo local artifacts/first-run --json
```

Expected: exit **3**, `failure: approval_required`, and no `first-run` directory.
Review the printed plan: three anonymous status-only GETs to the command's own
`127.0.0.1` service; no external target, browser, Docker, model API or scanner needed.
If you approve that plan, execute it and inspect its durable result:

```bash
1337 demo local artifacts/first-run --approve-safe-http --json
1337 workspace open artifacts/first-run/workspace --json
1337 report export artifacts/first-run/workspace \
  --format html --output artifacts/first-run.html --json
```

Expected: exit **0** for each command, confirmed target teardown, model revision
**3**, one Host, one Port, one Service, three Endpoints, zero Findings and three
verified evidence records. Open `artifacts/first-run.html`; retain the whole
`first-run/` bundle. Reopen/export run offline after the owned target stops.
Every output must be new: an existing destination is refused, preserving its bytes.

## Choose your operator path

- **Human:** [Quickstart](docs/QUICKSTART.md) — installation, first result, shell inspection and next recipes.
- **AI agent:** [Agent quickstart](docs/AGENT_QUICKSTART.md) — copyable EN prompt, RU draft prompt, explicit operator approval and evidence-linked JSON.
- **CI:** [CI quickstart](docs/CI_QUICKSTART.md) — Docker wheel install, GitHub Actions/GitLab templates, predeclared local-demo approval and retained diagnostics.

Built-in checks and connected tools enrich the same Security Object Model with
observations and findings linked to their original evidence. CI can retain a
workspace as a build artifact. An AI agent can help explain those results, and
an engineer can reopen the same model offline to review the evidence.

All three follow the same scope and approval policy.
No mandatory check calls a paid LLM or grades model output.

For the source revision's evidence and reporting workflows, see
[guided assessment](docs/GUIDED_ASSESSMENT.md), [readable HTML](docs/REPORTING.md)
and [five-level source severity](docs/FUZZY_ASSESSMENTS.md). See
[release delivery](docs/RELEASE_WORKFLOW.md) for artifact provenance.

## Produce a real Finding with the core

The [owned Git HEAD recipe](docs/OWNED_GIT_HEAD_RECIPE.md) copies a standalone
stdlib fixture, creates explicit scope/policy, reviews and confirms two exact
plans, then produces one LOW Git metadata exposure Finding and no false Finding
for its fixed control. Reopen and export JSON/HTML/SARIF after the fixture stops.
It runs against the installed core without optional scanner or browser packages.

## Next hands-on workflows

Use [the owned HTTP recipe](docs/QUICK_SCAN.md#run-an-owned-localhost-example)
for your own explicitly selected local endpoint. For optional tools and checks,
start with [prerequisites and bounded recipes](docs/QUICKSTART.md#choose-the-next-recipe):
Nmap needs an operator-supplied executable and STANDARD policy; native web checks
need an exact approved plan; native Trivy needs Linux ownership support, a selected
local archive and pre-provisioned offline database. None is installed implicitly.

Configuration scanning reads a selected small UTF-8 file; render Helm/Kustomize
manifests yourself before selection. 1337 supplies no configuration renderer.
The image inventory view does not decide license compliance or runtime reachability;
broader SBOM semantics and live runtime correlation continue in M4.

## Documentation versions

- **0.4.0** · [Operator guide](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/guide/en/index.md) · [Python API reference](https://fuzzy-technologies.com/1337/api/0.4.0/en/) · [Tag-pinned documentation](https://github.com/Fuzzy-Technologies/1337/tree/v0.4.0/docs)
- **0.3.0** · [Operator handbook](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/) · [Python API reference](https://fuzzy-technologies.com/1337/api/0.3.0/en/) · [Tag-pinned documentation](https://github.com/Fuzzy-Technologies/1337/tree/v0.3.0/docs) · [Release card](docs/releases/v0.3.0.md)

[Published documentation](https://fuzzy-technologies.github.io/1337/) follows `master`.
For development builds, use the `docs/` directory from the same source revision.
The [v0.2.1 documentation](https://github.com/Fuzzy-Technologies/1337/tree/v0.2.1/docs)
remains available for [the v0.2.1 release](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.2.1).
English is canonical and the default. The Russian API reference identifies pages
that use English fallback.

## Direction

1337 organizes security work around the Security Object Model: tools contribute
observations and evidence; operators inspect relationships, Findings and reports.
The intended lenses are Pentest, DFIR, DevSecOps and Purple Team. A lens changes
focus over shared state and never grants execution permission.

| Milestone                                                                                                                  | Focus                                                                               |
| -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| [M0](https://github.com/Fuzzy-Technologies/1337/milestone/1), [M1](https://github.com/Fuzzy-Technologies/1337/milestone/2) | Completed foundation, Community Core and Shell                                      |
| [M2](https://github.com/Fuzzy-Technologies/1337/milestone/3)                                                               | Community scanner: governed execution, discovery, saved model, evidence and reports |
| [M3](https://github.com/Fuzzy-Technologies/1337/milestone/4)                                                               | Evidence, Intelligence and Mapping                                                  |
| [M4](https://github.com/Fuzzy-Technologies/1337/milestone/5)                                                               | Advanced Discovery and Attack Paths                                                 |
| M5–M9                                                                                                                      | Analytical UX, integrations/AI, validation, DFIR and enterprise contracts           |

Detailed scope and acceptance live in GitHub issues. See [Vision](docs/VISION.md),
[architecture decisions](docs/adr/), [Development protocol](DEVELOPMENT_PROTOCOL.md)
and [Security policy](SECURITY.md) before contributing or reporting a vulnerability.
