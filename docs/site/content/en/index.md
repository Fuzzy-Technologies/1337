# 1337 Python API reference

![1337 Security Workbench by Fuzzy Technologies](assets/images/1337-logo.png)

Use the Community SDK to open a saved workspace, trace findings to their
original evidence and export the same model for a colleague or a CI job.
This edition documents the **0.4.0** wheel for Python 3.13 or newer. It uses
FuzzyRoutines 2.1.0. Check your installation with
`python -m fuzzy1337 --version`.

## Start with a saved report

Follow the [installation quickstart](/1337/guide/en/quickstart/), then run
the demo in a directory where `portal-review` does not yet exist.

```sh
python -m fuzzy1337 demo saved-web portal-review --json
python -m fuzzy1337 workspace open portal-review/workspace --json
```

Open `portal-review/reports/overview.html`. The demo reads seven bundled
observations offline. Six inputs can be assessed, and the fifth has too
little information to decide. Select a finding and follow its input number
and SHA-256 digest back to the saved file. The
[saved-response walkthrough](/1337/guide/en/saved-web/) explains each case.

## Choose an interface

| To do this                                                                        | Open                                                                                                                                |
| --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Open a workspace or save a revision                                               | [Workspace storage](api/fuzzy1337.workspace.md) and [the object model](api/fuzzy1337.model.md)                                      |
| Trace a finding to a recorded input                                               | [Findings](api/fuzzy1337.findings.md) and [the evidence store](api/fuzzy1337.evidence.md)                                           |
| Export JSON, SARIF, HTML or JUnit from a saved model                              | [Report serializers](api/fuzzy1337.report_formats.md) and [report export guide](/1337/guide/en/reports/)                            |
| Check a published CVSS 3.1 Base score against the vector in a retained CVE record | [Retained score comparison](api/fuzzy1337.intelligence_cvss31_comparison.md) and [intelligence guide](/1337/guide/en/intelligence/) |

These interfaces are Experimental. The [operator handbook](/1337/guide/en/)
also has entry points for [AI assistants](/1337/guide/en/agents/) and
[CI jobs](/1337/guide/en/ci/).

## Interpret a source score in Python

The [guided assessment](/1337/guide/en/guided-assessment/) contains a fictional
CVE with an asserted CVSS Base score of $8.1$. The
[assessment API](api/fuzzy1337.assessments.md) retains that score and gives
FuzzyRoutines the following normalized input.

$$
8.1 / 10 = 0.81
$$

```python
from fuzzy1337.assessments import InterpretSeverity

assessment = InterpretSeverity(8.1)
print(assessment.input_value, round(assessment.normalized_value, 2))
```

This prints `8.1 0.81`. The result also contains the five membership grades.
The finding keeps its detector severity and the operator's triage decision.

## Language and edition

The operator handbook is available in [English](/1337/guide/en/),
[Russian](/1337/guide/ru/) and [Simplified Chinese](/1337/guide/zh-cn/).
The API uses English source documentation. The language selector changes the
interface and marks pages that fall back to English. For an older installation,
open the [archived 0.3.0 API](/1337/api/0.3.0/en/).
