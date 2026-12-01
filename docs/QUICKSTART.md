# Community 0.4.0 quickstart

Install 1337 in a fresh virtual environment with CPython 3.13 or newer. The operator guide includes interpreter setup for Windows, PyCharm, Linux and macOS. [English](https://fuzzy-technologies.com/1337/guide/en/quickstart/) · [Русский](https://fuzzy-technologies.com/1337/guide/ru/quickstart/) · [简体中文](https://fuzzy-technologies.com/1337/guide/zh-cn/quickstart/)

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

The version line should print `1337 0.4.0`. Choose an unused `portal-review` directory. Open `portal-review/reports/overview.html` in your browser. The demo reads seven bundled records. Six can be assessed, and input 5 remains unknown. Select one of the seven informational findings and match its input number and SHA-256 to those in `scan-summary.json`.

Keep the complete `portal-review/` directory, including its inputs and reports. After moving it, verify the workspace and export the same model again. Choose a new output file.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

[Walk through the seven records](https://fuzzy-technologies.com/1337/guide/en/saved-web/) · [Compare a source score with the observations](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [0.3.0 quickstart](https://fuzzy-technologies.com/manuals/1337/0.3.0/en/quickstart/)
