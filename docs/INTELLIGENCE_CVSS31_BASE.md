# Calculate a CVSS 3.1 Base score

Supply a full `CVSS:3.1` Base vector to the Experimental Python SDK
calculation. For example, the following calculation returns 98 tenths.

```python
from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

result = CalculateCvss31Base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
assert result.ToDict()["base_score_tenths"] == 98
assert result.DisplayScore() == "9.8"
```

Provide each of AV, AC, PR, UI, S, C, I and A exactly once. Metric order is
flexible on input. The returned vector uses the published Base order.
Duplicate, missing, foreign-version and additional metric tokens are invalid.
The function uses the selected v3.1 Base weights and Scope-dependent impact
formula. It applies the final Base rounding after the cap.

The result is a derived assessment for the supplied vector. Source scores,
asset applicability, and project prioritization are separate Workbench facts.
See [ADR 0160](adr/0160-cvss31-base-calculations.md) and the
[FIRST CVSS 3.1 specification](https://www.first.org/cvss/v3.1/specification-document).

## Compare scores from a retained CVE source

Supply a saved intelligence snapshot's evidence manifest ID, the independently
selected SHA-256 of its original CVE bytes, and the exact CVE identifier.

```python
from fuzzy1337.intelligence_cvss31_comparison import CompareRetainedCvss31Base

comparison = CompareRetainedCvss31Base(
    workspace_root, snapshot_record_reference, original_sha256, cve_id,
)
```

The comparison verifies the retained snapshot and reparses its original bytes
through the existing acquisition owner. Each row preserves its assessor,
original vector and asserted Base score. The calculated value uses the eight
Base metrics, even when the source vector also contains Temporal or
Environmental metrics. The `agrees` field compares the source-asserted score
with the calculated Base result. Multiple assessments retain separate rows.
A verified CVE with no v3.1 assessments has an empty comparison list.

The returned source and record references identify the original facts, including
after workspace relocation. Comparison is read-only.
See [ADR 0163](adr/0163-retained-cve-cvss31-comparison.md).
