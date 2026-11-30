# 1337 Security Workbench

**English** · [Русский](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/README.ru.md) · [简体中文](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/README.zh-cn.md)

![1337 Security Workbench by Fuzzy Technologies](https://fuzzy-technologies.com/1337/static/images/1337-logo.png)

**1337 Security Workbench by Fuzzy Technologies** keeps security findings and
the evidence behind them in a local workspace. An engineer can follow a finding
back to its source, an AI assistant can cite the same record, and CI can keep
the workspace with the build. You can reopen it after the target goes offline.

> Models reason. 1337 keeps state, governs execution, and preserves evidence.

[Community 0.4.0 release notes](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/releases/v0.4.0.md) ·
[Product site](https://fuzzy-technologies.com/1337/) · [Operator guide](https://fuzzy-technologies.com/1337/guide/en/) · [Python API reference](https://fuzzy-technologies.com/1337/api/latest/en/) ·
[Apache 2.0 license](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/LICENSE)

## Try a saved assessment

Use a fresh virtual environment with **CPython 3.13 or newer**. Check that [PyPI](https://pypi.org/project/1337/) lists 0.4.0, then install it. For 0.3.0, use the [published quickstart](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/quickstart/).

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
```

Expect `1337 0.4.0`. The wheel requires FuzzyRoutines 2.1.0. For a manual
install, use the [GitHub release files](https://github.com/Fuzzy-Technologies/1337/releases)
and [verify and install the downloaded wheel](https://fuzzy-technologies.com/1337/guide/en/quickstart/#install-a-reviewed-wheel).

Run the demo in a directory where you can create a new `portal-review` folder.

```sh
python -m fuzzy1337 demo saved-web portal-review --json
```

Open **`portal-review/reports/overview.html`** in your browser. The demo reads
seven bundled, redacted examples of redirects, sign-in forms, cookies and cache
settings. It assesses six and leaves one unknown because the saved record does
not establish whether a cookie applies. The seven informational findings link
back to their inputs. The demo makes no requests to the portal.

## What to look at next

- **Compare two results.** One saved redirect stays on HTTPS. Another drops to
  HTTP. Put them side by side in HTML or let CI read the two input digests and
  the change from JSON. [Comparison walkthrough](https://fuzzy-technologies.com/1337/guide/en/saved-web/#show-how-ci-can-compare-two-observations)
- **Read a source score in context.** In the guided example the detector assigns
  LOW severity to a Git metadata exposure. A separate fictional training CVE
  supplies a CVSS score of 8.1/10. The report shows the source score and its
  five-level FuzzyRoutines interpretation alongside the detector finding. You
  can inspect selected CVE, CWE, CISA KEV and EPSS records with their source
  and catalog version. [Guided assessment](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [Intelligence sources](https://fuzzy-technologies.com/1337/guide/en/intelligence/)
- **Review files you already have.** Inspect supported records in a CycloneDX
  1.6 inventory, a SARIF 2.1.0 report or an RFC 5424 syslog export. Each
  importer keeps the original for later verification. [CycloneDX](https://fuzzy-technologies.com/1337/guide/en/cyclonedx/) · [SARIF](https://fuzzy-technologies.com/1337/guide/en/sarif/) · [Syslog](https://fuzzy-technologies.com/1337/guide/en/syslog/)
- **Hand off a review.** Copy the entire `portal-review/` directory to keep the
  inputs, reports and workspace together. Run the command below on the copy to
  verify its saved evidence offline. [Saved-response demo](https://fuzzy-technologies.com/1337/guide/en/saved-web/) · [Report formats](https://fuzzy-technologies.com/1337/guide/en/reports/)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
```

## Choose your guide

[Engineers](https://fuzzy-technologies.com/1337/guide/en/quickstart/) can review findings in a browser or the
interactive shell. [AI agents](https://fuzzy-technologies.com/1337/guide/en/agents/) use the same CLI and
can cite an input digest in their answer. [CI](https://fuzzy-technologies.com/1337/guide/en/ci/) can retain
the reports and apply the team's rules to saved results. Running a check on a
system requires an explicit scope and approval.

## Where the project is going

The **Security Object Model** connects assets, services, endpoints, findings and
evidence. Pentest, DFIR, DevSecOps and Purple Team are planned views of the same
model. Current work on evidence, intelligence and mapping leads toward broader
discovery, interactive analysis and incident investigation.

[Project vision](https://fuzzy-technologies.com/1337/guide/en/vision/) · [Public roadmap](https://github.com/Fuzzy-Technologies/1337/milestones) · [Architecture decisions](https://github.com/Fuzzy-Technologies/1337/tree/v0.4.0/docs/adr/) · [Compatibility](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/COMPATIBILITY.md)

For an older installation, use its [0.3.0 operator handbook](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/)
or [v0.2.1 guide](https://github.com/Fuzzy-Technologies/1337/tree/v0.2.1/docs).
[Development protocol](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/DEVELOPMENT_PROTOCOL.md) · [Release delivery](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/RELEASE_WORKFLOW.md) · [Security policy](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/SECURITY.md)
