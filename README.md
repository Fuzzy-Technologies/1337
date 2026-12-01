# 1337 Security Workbench

**English** · [Русский](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/README.ru.md) · [简体中文](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/README.zh-cn.md)

![1337 Security Workbench by Fuzzy Technologies](https://fuzzy-technologies.com/1337/static/images/1337-logo.png)

1337 is a local security workbench for engineers, AI assistants and CI. A finding links to what was observed, the object it concerns and the evidence behind it. Give a colleague the workspace and they can check those records offline.

[Product site](https://fuzzy-technologies.com/1337/) · [Operator guide](https://fuzzy-technologies.com/1337/guide/en/) · [Python API 0.4.0](https://fuzzy-technologies.com/1337/api/0.4.0/en/) · [Release notes and downloads](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0)

## Open your first report

Use a fresh virtual environment with **CPython 3.13 or newer** and choose a directory where `portal-review` does not yet exist. The version command should print `1337 0.4.0`. [Windows, PyCharm and Linux/macOS setup](https://fuzzy-technologies.com/1337/guide/en/quickstart/) · [PyPI](https://pypi.org/project/1337/0.4.0/)

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Open **`portal-review/reports/overview.html`**. The seven bundled portal records contain redirects, sign-in forms, cookies and cache settings. Six can be assessed. Input 5 leaves the cookie's applicability unknown. Follow any of the **seven informational findings** back to its input number and SHA-256 digest. [Walk through the seven records](https://fuzzy-technologies.com/1337/guide/en/saved-web/)

## What you can do with the result

- **Compare two observations.** Examine an HTTPS redirect beside a downgrade to HTTP. The HTML comparison and its JSON output identify both input files by digest. [Compare saved responses](https://fuzzy-technologies.com/1337/guide/en/saved-responses/)
- **Interpret a source score.** Import a separate fictional CVE and inspect its **CVSS 3.1 Base score of 8.1**. The seven findings keep their original severity. You can also trace selected CVE, CWE, CISA KEV and EPSS records to their publisher and version. [Try the training CVE](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [Intelligence guide](https://fuzzy-technologies.com/1337/guide/en/intelligence/)
- **Track one finding across observations.** Detections concerning the same subject, check and location can share one finding and retain each source. Versioned framework mappings record rationale and review status. [Finding identity and evidence](https://fuzzy-technologies.com/1337/guide/en/findings/) · [Standards mappings](https://fuzzy-technologies.com/1337/guide/en/standards/)
- **Share the review.** Copy the entire `portal-review/` folder to take the inputs, reports and workspace together. Reopen the copy or export the same model to HTML, JSON, SARIF or JUnit. Use a new filename for each export. [Report formats](https://fuzzy-technologies.com/1337/guide/en/reports/)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

[Review with an AI assistant](https://fuzzy-technologies.com/1337/guide/en/agents/) · [Use saved results in CI](https://fuzzy-technologies.com/1337/guide/en/ci/) · [Explore the project vision](https://fuzzy-technologies.com/1337/guide/en/vision/) · [Public roadmap](https://github.com/Fuzzy-Technologies/1337/milestones)

For older installations, see the [0.3.0 handbook](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/) and [v0.3.0 release](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0). [Compatibility](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/COMPATIBILITY.md) · [Security policy](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/SECURITY.md) · [Apache 2.0 license](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/LICENSE)
