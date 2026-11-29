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
