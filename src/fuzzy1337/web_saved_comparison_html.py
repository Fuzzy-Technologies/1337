# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Render a redacted saved-response posture comparison as an offline report."""

import re
from html import escape
from typing import cast

from fuzzy1337.html_report_theme import REPORT_BRAND_LINK, REPORT_THEME_CSS, REPORT_THEME_TOGGLE
from fuzzy1337.web_posture_comparison import PostureCheck

__all__ = ["RenderSavedWebComparisonHtml"]

_TITLE = "Saved-response posture comparison"
_PROFILES = {"redirect": "Redirect", "session": "Session", "cache": "Cache"}
_OUTCOMES = {"changed": "Changed", "unchanged": "Unchanged", "unassessed": "Unassessed"}
_SECTIONS = {"redirect": "Redirect posture", "cookies": "Cookie posture", "forms": "Form posture",
             "cache": "Cache posture"}
_REDIRECT_CLASSIFICATIONS = {
    "not_redirect": "Non-redirect response",
    "absent": "Missing Location header",
    "ambiguous": "Ambiguous Location headers",
    "same_origin": "Same-origin redirect",
    "cross_origin": "Cross-origin redirect",
    "https_downgrade": "HTTPS downgrade",
    "malformed_or_unsupported": "Malformed or unsupported redirect",
}
_DOCUMENT_STATUSES = {"assessed": "Assessed", "unknown": "Unknown"}
_REDIRECT_ROWS = ("Classification", "Location header count")
_CACHE_ROWS = ("Designated sensitive", "Policy assessment", "Missing no-store",
               "Explicit shared cache")
_COUNT_ROWS = {
    "cookies": (
        ("assessed", "Assessed cookies"), ("expired", "Expired cookies"),
        ("unrelated", "Unrelated cookies"),
        ("unknown", "Unknown cookie status"), ("missing-secure", "Missing Secure"),
        ("missing-http-only", "Missing HttpOnly"),
        ("missing-explicit-same-site", "Missing explicit SameSite"),
        ("invalid-same-site", "Invalid SameSite"),
        ("same-site-none-without-secure", "SameSite=None without Secure"),
    ),
    "forms": (
        ("assessed", "Assessed forms"), ("unknown", "Unknown form status"),
        ("http-document", "HTTP document"), ("http-submit", "HTTP submission"),
        ("password-in-get", "Password field in GET form"),
        ("cross-origin-submit", "Cross-origin submission"),
    ),
}

_STYLE = """
* { box-sizing: border-box; }
body { margin: 0; background: var(--report-bg); color: var(--report-text);
       font: 1rem/1.55 system-ui, sans-serif; }
.wrap { width: min(100% - 2rem, 60rem); margin-inline: auto; }
header { border-bottom: 1px solid var(--report-border); }
.masthead { display: flex; flex-wrap: wrap; align-items: center;
            justify-content: space-between; gap: .75rem; padding-block: .85rem; }
.brand { display: flex; flex-wrap: wrap; align-items: center; gap: .6rem; font-weight: 650; }
.brand-mark { padding: .12rem .42rem; border: 1px solid var(--report-border);
              border-radius: .3rem; color: var(--report-cyan);
              font: 700 1rem/1.5 ui-monospace, monospace; }
:focus-visible { outline: 2px solid var(--report-cyan); outline-offset: .2rem; }
.skip { position: absolute; top: .5rem; left: .5rem; padding: .5rem;
        color: var(--report-cyan); background: var(--report-bg); }
.skip:not(:focus) { clip-path: inset(50%); }
main { padding-block: clamp(1.5rem, 5vw, 3rem); }
h1, h2, p, dl { margin: 0; }
h1, h2 { color: var(--report-text-strong); line-height: 1.15; }
h1 { font-size: clamp(2rem, 6vw, 3.65rem); letter-spacing: -.045em; }
h2 { font-size: clamp(1.18rem, 3vw, 1.55rem); }
.context { max-width: 65ch; margin-top: .75rem; color: var(--report-muted); }
.metadata { display: flex; flex-wrap: wrap; gap: .8rem 2rem; margin-top: 1.3rem; }
dt { color: var(--report-muted); font-size: .9rem; }
dd { margin: .1rem 0 0; }
.metadata dd, .outcome { font-weight: 700; }
.outcome { color: var(--report-text); }
.changed { color: var(--report-cyan); }
.unassessed { color: var(--ufs-med); }
.section { margin-top: 1.6rem; border: 1px solid var(--report-border);
           border-radius: .55rem; background: var(--report-panel); overflow: hidden; }
.section-heading { display: flex; flex-wrap: wrap; align-items: baseline;
                   justify-content: space-between; gap: .35rem 1rem; padding: .85rem .9rem; }
table { width: 100%; border-collapse: collapse; table-layout: fixed;
        text-align: left; font-variant-numeric: tabular-nums; }
th, td { padding: .48rem .9rem; border-top: 1px solid var(--report-border);
         overflow-wrap: anywhere; vertical-align: top; }
thead { background: var(--report-panel-strong); color: var(--report-text-strong); }
thead th:first-child { width: 38%; }
tbody th { font-weight: 550; }
details { margin-top: 1.6rem; padding-top: .8rem; border-top: 1px solid var(--report-border); }
summary { cursor: pointer; color: var(--report-text-strong); font-weight: 650; }
details dl { margin-top: .7rem; }
details dd { margin-bottom: .55rem; overflow-wrap: anywhere; }
code { font: .9rem/1.4 ui-monospace, monospace; }
footer { margin-bottom: 1.75rem; color: var(--report-muted); font-size: .9rem; }
@media (max-width: 36rem) {
  .wrap { width: calc(100% - 1.25rem); }
  th, td { padding: .45rem .4rem; }
}
"""


def RenderOutcome(outcome: str, section: str) -> str:
    """Render an allowlisted outcome with visible text and a stable element ID.

    Args:
        outcome: The completed comparison outcome code.
        section: The fixed report section identifier or ``overall``.

    Returns:
        A labeled status element with a stable element ID.
    """

    label = _OUTCOMES[outcome]

    return f'<span id="{section}-outcome" class="outcome {outcome}">{label}</span>'


def SideValues(
    section: str, summary: dict[str, object] | None, rowCount: int,
) -> tuple[str, ...]:
    """Project the fixed table values for one side, with explicit absent evidence.

    Args:
        section: The fixed report section identifier.
        summary: One redacted section summary, or None for absent form observations.
        rowCount: The number of rendered table measures for the section.

    Returns:
        One display value per measure, in table order.
    """

    if summary is None:
        return ("Not supplied",) + ("—",) * (rowCount - 1)

    if section == "redirect":
        classification = _REDIRECT_CLASSIFICATIONS[cast(str, summary["classification"])]

        return (classification, f'{summary["location_count"]:d}')

    if section == "cache":
        sensitive = summary["sensitive"]
        designation = "Yes" if sensitive is True else "No"
        status = _DOCUMENT_STATUSES[cast(str, summary["status"])]
        counts = cast(dict[str, int] | None, summary["observations"])

        if counts is None:
            absent = "Not applicable" if sensitive is False else "Unknown"

            return (designation, status, absent, absent)

        missing = "Yes" if "sensitive-cache-missing-no-store" in counts else "No"
        shared = "Yes" if "sensitive-cache-explicit-shared" in counts else "No"

        return (designation, status, missing, shared)

    statuses = cast(dict[str, int], summary["status_counts"])
    observations = cast(dict[str, int], summary["observation_counts"])
    counts = statuses | observations
    # Earlier schema-one comparison results did not count these two cookie facts.
    values = []

    for key, _ in _COUNT_ROWS[section]:
        if key in {"unrelated", "same-site-none-without-secure"} and key not in counts:
            values.append("Not recorded")

        else:
            values.append(f"{counts[key]:d}")

    if section == "forms":
        return (_DOCUMENT_STATUSES[cast(str, summary["status"])], *values)

    return tuple(values)


def RenderSection(section: str, check: PostureCheck) -> str:
    """Build one named comparison table for two independent posture summaries.

    Args:
        section: The fixed report section identifier.
        check: The redacted summaries and comparison outcome for that section.

    Returns:
        HTML with a section heading, outcome, and side-by-side table.
    """

    labels: tuple[str, ...]

    if section == "redirect":
        labels = _REDIRECT_ROWS

    elif section == "cache":
        labels = _CACHE_ROWS

    else:
        labels = tuple(label for _, label in _COUNT_ROWS[section])

        if section == "forms":
            labels = ("Document assessment", *labels)

    baseline = SideValues(section, check["baseline"], len(labels))
    candidate = SideValues(section, check["candidate"], len(labels))
    rows = "".join(
        f'<tr><th scope="row">{label}</th><td>{escape(previous)}</td>'
        f'<td>{escape(current)}</td></tr>'
        for label, previous, current in zip(labels, baseline, candidate, strict=True)
    )

    return (
        f'<section class="section" id="{section}" aria-labelledby="{section}-title">'
        f'<div class="section-heading"><h2 id="{section}-title">{_SECTIONS[section]}</h2>'
        f'{RenderOutcome(check["outcome"], section)}</div>'
        f'<table aria-labelledby="{section}-title"><thead><tr><th scope="col">Measure</th>'
        '<th scope="col">Baseline</th><th scope="col">Candidate</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></section>'
    )


def RenderEvidence(comparison: dict[str, object]) -> str:
    """Render only the two exact-byte SHA-256 digests from the producer envelope.

    Args:
        comparison: The completed redacted comparison envelope.

    Returns:
        Collapsed evidence with both input digests.

    Raises:
        ValueError: An input digest is outside the supported SHA-256 format.
    """

    baseline = comparison["baseline_sha256"]
    candidate = comparison["candidate_sha256"]

    if any(type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest)
           for digest in (baseline, candidate)):
        raise ValueError("response comparison contains an invalid input digest")

    return (
        '<details id="evidence"><summary>Input SHA-256</summary><dl>'
        f'<dt>Baseline</dt><dd><code>{escape(cast(str, baseline))}</code></dd>'
        f'<dt>Candidate</dt><dd><code>{escape(cast(str, candidate))}</code></dd>'
        '</dl></details>'
    )


def RenderSavedWebComparisonHtml(comparison: dict[str, object]) -> bytes:
    """Render a completed saved-response comparison as deterministic UTF-8 HTML.

    Args:
        comparison: The completed schema-version 1 envelope from
            ``CompareSuppliedResponsePosture``, with redacted facts and both input digests.

    Returns:
        A self-contained, script-free report with side-by-side posture summaries.
        The Fuzzy Technologies link opens the company site when followed.

    Raises:
        ValueError: An input digest is outside the supported SHA-256 format.
    """

    profile = cast(str, comparison["profile"])
    result = cast(dict[str, object], comparison["result"])
    outcome = cast(str, result["outcome"])
    checks = cast(dict[str, PostureCheck], result["checks"])
    sections = "".join(RenderSection(section, checks[section]) for section in _SECTIONS
                       if section in checks)

    if profile == "session" and "forms" not in checks:
        sections += '<p class="context">Form observations are absent from both inputs.</p>'

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="dark">'
        '<meta name="referrer" content="no-referrer">'
        '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; '
        'style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">'
        f'<title>{_TITLE} · 1337 Security Workbench</title>'
        f'<style>{REPORT_THEME_CSS}{_STYLE}</style>'
        '</head><body><a class="skip" href="#report">Skip to report</a>'
        '<header><div class="wrap masthead"><div class="brand">'
        f'<span class="brand-mark">1337</span>{REPORT_BRAND_LINK}</div>'
        f'{REPORT_THEME_TOGGLE}</div></header>'
        f'<main id="report" class="wrap" tabindex="-1"><h1>{_TITLE}</h1>'
        '<p class="context">Compare aggregate facts from two operator-supplied saved observations. '
        'An unassessed section has incomplete or unsupported evidence.</p>'
        f'<dl class="metadata"><div><dt>Profile</dt><dd>{_PROFILES[profile]}</dd></div>'
        f'<div><dt>Overall outcome</dt><dd>{RenderOutcome(outcome, "overall")}</dd></div></dl>'
        f'{sections}{RenderEvidence(comparison)}</main>'
        f'<footer class="wrap">1337 Security Workbench · {REPORT_BRAND_LINK}</footer>'
        '</body></html>'
    ).encode("utf-8")
