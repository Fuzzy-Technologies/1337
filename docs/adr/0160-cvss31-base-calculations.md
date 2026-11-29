# ADR 0160: Calculate CVSS 3.1 Base scores from explicit vectors

- Status: Accepted for the Experimental Base calculation.
- Date: 2026-11-29
- Related work: #47, ADR 0107 and ADR 0122

## Decision

Provide a pure calculate function for a caller-selected v3.1 vector with
exactly the eight Base metrics. Validate their grammar and choices before
calculating. Return the canonical vector, versioned algorithm identity and
integer tenths in the 0 to 100 range. Keep the derived result separate from
retained publisher statements, target applicability and Workbench risk.

Use the Scope-sensitive Base equations and coefficients in sections 7.1 and
7.4 of the [FIRST v3.1 specification](https://www.first.org/cvss/v3.1/specification-document).
Evaluate the Base expression exactly, including the zero-impact case, the
Scope-dependent privilege weight and the maximum score. Use final upward
rounding to one decimal. An independently written decimal oracle compares
the exact rounding rule and Appendix A's scaled-integer recipe for all
2,592 valid Base inputs. The two methods agree across that finite profile.

## Acceptance

Verify published FIRST examples for both Scope values, zero impact, the
rounding boundary, and canonical ordering. Verify refusal of a wrong version,
missing and duplicate metrics, unsupported values and extra metric groups.
Exercise the installed SDK and compare the complete finite Base domain
against the independent calculation.
