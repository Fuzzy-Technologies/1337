# Trace a finding and an independent source score

The [illustrated walkthrough](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) imports the [fictional training record](examples/guided-assessment.cve.json) into the workspace created by the saved portal demo. It includes a cross-platform Python example and the SHA-256 of the fixture.

## Open the finding report

From a clean environment with 1337 0.4.0 installed, run the following command in a directory where `portal-review/` is new.

```sh
python -m fuzzy1337 demo saved-web portal-review --json
```

Open `portal-review/reports/overview.html` in a browser. Select any of the **seven informational findings**. Use its input number and SHA-256 to trace the observation to the source file under `portal-review/inputs/`. Six of the seven records can be assessed. Record 5 supplies too little information to determine whether its cookie applies.

## Inspect the training source

Use the [guided example](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) to import the training record, then inspect `CVE-1900-9999` using the returned snapshot and receipt IDs. The source asserts a **CVSS 3.1 Base score of 8.1**. The first output line reads `CVE-1900-9999 8.1 not-evaluated`. The final field means target applicability has not been evaluated. The second line gives the hash of the source as verified in the workspace.

You can independently recalculate the score for the vector printed in the saved CVE:

```python
from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
assert CalculateCvss31Base(vector).DisplayScore() == "8.1"
```

The example keeps all seven findings informational. The CVE score describes the conditions recorded by the training source. To attach an attributed interpretation to a finding, follow the explicit preview and apply steps in [Local intelligence commands](INTELLIGENCE_CLI.md).

## Hand off the review

Copy the complete `portal-review/` folder to a second directory. Reopen its `workspace/` to verify the retained evidence and export a new copy of the model. [Moving a workspace](https://fuzzy-technologies.com/1337/guide/en/workspaces/) · [Report formats](https://fuzzy-technologies.com/1337/guide/en/reports/)
