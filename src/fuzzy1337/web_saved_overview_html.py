# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Render the verified saved-web overview as a self-contained human report."""

from html import escape
from typing import cast

from fuzzy1337.html_report_theme import REPORT_BRAND_LINK, REPORT_THEME_CSS, REPORT_THEME_TOGGLE

_OUTCOMES = {
    "flagged": "Assessed, flagged",
    "no-observation": "Assessed, no observation",
    "unknown": "Unknown",
    "not-applicable": "Not applicable",
}
_SOURCES = {
    "demo": "Bundled synthetic observations",
    "supplied": "Operator-supplied saved observations",
}
_METRICS = (
    ("inputs", "Saved inputs"),
    ("assessed", "Assessed"),
    ("unknown", "Unknown"),
    ("not-applicable", "Not applicable"),
    ("findings", "Findings"),
    ("observations", "Policy observations"),
)
_FLOW = (
    ("Saved observations", "Read the selected pre-redacted response facts."),
    ("Posture checks", "Evaluate the facts within each input's review profile."),
    ("Canonical model", "Save derived evidence and informational findings."),
    ("Verified reports", "Reopen the saved model and export its results."),
)
_STYLE = """
:root {
  --base: var(--report-bg);
  --panel: var(--report-panel);
  --text: var(--report-text);
  --muted: var(--report-muted);
  --border: var(--report-border);
  --cyan: var(--report-cyan);
  --green: var(--report-green);
  --pink: var(--report-pink);
  --amber: var(--ufs-med);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--base);
  color: var(--text);
  font: 1rem/1.6 system-ui, sans-serif;
}
.wrap { width: min(100% - 3rem, 72rem); margin-inline: auto; }
a { color: var(--cyan); text-underline-offset: .2em; }
a:hover { color: var(--text); }
:focus-visible { outline: .15rem solid var(--cyan); outline-offset: .2rem; }
.skip { position: absolute; top: .5rem; left: .5rem; padding: .5rem; background: var(--base); }
.skip:not(:focus) { clip-path: inset(50%); }
.masthead { border-bottom: 1px solid var(--border); }
.masthead-inner, nav, .brand { display: flex; align-items: center; flex-wrap: wrap; }
.masthead-inner { gap: .7rem 1.25rem; padding-block: .9rem; }
.masthead nav { margin-left: auto; }
.brand { gap: .7rem; font-weight: 650; }
.brand-mark {
  padding: .1rem .45rem; border: 1px solid var(--border); border-radius: .3rem;
  color: var(--cyan); font: 700 1rem/1.5 ui-monospace, monospace;
}
nav { gap: .35rem 1.25rem; }
nav a { color: var(--muted); font-size: .9rem; text-decoration: none; }
nav a:hover, nav a:focus-visible { text-decoration: underline; }
section { margin-block: 3.25rem; scroll-margin-top: 1rem; }
h1, h2, h3, p, ul, ol, dl { margin-block: 0; }
h1, h2, h3 { line-height: 1.15; }
h1 { font-size: clamp(2.6rem, 7vw, 5rem); letter-spacing: -.055em; }
h2 { font-size: clamp(1.5rem, 3vw, 2.1rem); letter-spacing: -.025em; }
h3 { font-size: 1.12rem; }
.intro { display: grid; grid-template-columns: 1.45fr 1fr; align-items: start; gap: 2rem; }
.scope {
  padding: 1.5rem;
  background: var(--panel);
  border: 1px solid var(--border);
  border-top: .2rem solid var(--cyan);
  border-radius: .65rem;
  overflow-wrap: anywhere;
}
.scope h2 { font-size: 1.22rem; }
.scope p + p, .scope ul { margin-top: .4rem; }
.scope .source { color: var(--cyan); margin-top: .65rem; font-weight: 650; }
.scope ul { padding-left: 1.18rem; }
.scope li::marker { color: var(--cyan); }
.eyebrow {
  margin-bottom: .5rem; color: var(--cyan);
  font-size: .85rem; font-weight: 700; letter-spacing: .075em;
}
.lead { max-width: 42rem; margin-top: .8rem; font-size: clamp(1.1rem, 2vw, 1.3rem); }
.context, .explanation, .role { color: var(--muted); }
.context { margin-top: .6rem; }
.explanation { margin-top: .55rem; max-width: 65ch; }
.metrics {
  display: grid; grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: .7rem; margin-top: 1.5rem;
}
.metrics div {
  display: flex; flex-direction: column; justify-content: space-between;
  padding: .85rem 1rem; border: 1px solid var(--border); border-radius: .55rem;
  background: var(--panel);
}
.metrics dt { color: var(--muted); font-size: .9rem; }
.metrics dd {
  margin: .2rem 0 0; color: var(--cyan); font-size: 1.8rem;
  line-height: 1.25; font-weight: 700; font-variant-numeric: tabular-nums;
}
.flow {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1.2rem;
  margin-top: .9rem; padding: 0; list-style: none;
}
.flow li { position: relative; padding-top: .65rem; border-top: 1px solid var(--border); }
.flow li:not(:last-child)::after {
  content: ""; position: absolute; inset: -.25rem -.55rem auto auto;
  width: .4rem; height: .4rem; border: solid var(--cyan); border-width: 1px 1px 0 0;
  transform: rotate(45deg);
}
.flow strong, .flow span { display: block; }
.flow span { color: var(--muted); font-size: .92rem; }
.method { margin-top: 1.9rem; }
.bar { display: flex; width: 100%; height: .65rem; margin-top: 1rem; }
.bar span { min-width: 0; flex-basis: 0; background: currentColor; }
.flagged { color: var(--pink); }
.no-observation { color: var(--green); }
.unknown { color: var(--amber); }
.not-applicable { color: var(--muted); }
.legend {
  display: flex; flex-wrap: wrap; gap: .45rem 1.5rem; margin-top: .65rem;
  padding: 0; list-style: none;
}
.legend li { display: flex; align-items: center; gap: .45rem; }
.swatch { width: .65rem; height: .65rem; border-radius: .15rem; background: currentColor; }
.profile-heading { margin-top: 1.35rem; }
.scroll { max-width: 100%; overflow-x: auto; margin-top: .9rem; }
table { width: 100%; min-width: 32rem; border-collapse: collapse; text-align: left; }
th, td { padding: .65rem .75rem; border-bottom: 1px solid var(--border); vertical-align: top; }
thead th { background: var(--panel); color: var(--muted); font-size: .9rem; }
th[scope="row"] { font-weight: 650; }
tbody tr:target { background: var(--panel); outline: 1px solid var(--cyan); outline-offset: -1px; }
.scenario { min-width: 40rem; }
.scenario .outcome { display: block; font-weight: 650; }
.scenario ul { padding-left: 1.1rem; margin-top: .25rem; }
.scenario .detail { display: block; color: var(--muted); font-size: .92rem; margin-top: .2rem; }
.findings {
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .7rem;
  margin-top: .9rem; padding: 0; list-style: none;
}
.findings li {
  padding: .9rem 1.05rem; background: var(--panel);
  border: 1px solid var(--border); border-radius: .55rem;
}
.findings p { margin-top: .35rem; }
.finding-sources { color: var(--muted); font-size: .9rem; overflow-wrap: anywhere; }
details { border-top: 1px solid var(--border); padding-block: .85rem; }
summary { cursor: pointer; font-size: 1.1rem; font-weight: 650; }
details dl { margin-top: .75rem; }
details dt { color: var(--muted); }
details dd { margin: .1rem 0 .65rem; overflow-wrap: anywhere; }
.digests { padding-left: 1.15rem; overflow-wrap: anywhere; }
code { font-family: ui-monospace, monospace; font-size: .85rem; }
footer { margin-bottom: 2.5rem; color: var(--muted); font-size: .9rem; }
@media (max-width: 48rem) {
  .intro { grid-template-columns: 1fr; gap: 1.2rem; }
  .scope { padding: 1rem; }
  .flow { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .flow li:nth-child(2)::after { content: none; }
  section { margin-block: 2.5rem; }
}
@media (max-width: 32rem) {
  .wrap { width: calc(100% - 1.5rem); }
  .masthead nav { order: 1; width: 100%; margin-left: 0; }
  .masthead .report-theme { margin-left: auto; }
  .metrics { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .45rem; }
  .metrics div { padding: .55rem .45rem; }
  .findings { grid-template-columns: 1fr; }
  nav { gap: .4rem .8rem; }
}
@media print {
  .wrap { width: 100%; }
  nav, .skip { display: none; }
  section { margin-block: 1.4rem; }
  h1 { font-size: 2.5rem; }
  h2, h3 { break-after: avoid; }
  .intro, .metrics, .flow, tr, .findings li { break-inside: avoid; }
  .scroll { overflow: visible; }
  table, .scenario { min-width: 0; }
  .bar, .swatch { print-color-adjust: exact; }
}
"""


def EscapeHtml(value: object) -> str:
    """Escape a display value for an HTML text or attribute context.

    Args:
        value: Scalar from the verified overview projection.

    Returns:
        Text with HTML delimiters and quotes escaped.
    """

    return escape(str(value), quote=True)


def RenderScope(context: dict[str, object], metrics: dict[str, object]) -> str:
    """Render scope, report purpose, measured totals, and workflow stages.

    Args:
        context: Verified source basis and optional known target roles.
        metrics: Verified counts for inputs, assessment and retained findings.

    Returns:
        Scope section with the headline and the measured overview.
    """

    hosts = cast(list[dict[str, object]], context["hosts"])
    hostList = "".join(
        f'<li><strong>{EscapeHtml(host["name"])}</strong> '
        f'<span class="role">· {EscapeHtml(host["role"])}</span></li>'
        for host in hosts
    )
    targets = f"<ul>{hostList}</ul>" if hostList else (
        '<p class="context">Target scope follows the selected saved inputs.</p>'
    )
    counts = "".join(
        f"<div><dt>{label}</dt><dd>{EscapeHtml(metrics[key])}</dd></div>"
        for key, label in _METRICS if key in metrics
    )
    flow = "".join(
        f"<li><strong>{heading}</strong><span>{description}</span></li>"
        for heading, description in _FLOW
    )

    return (
        '<section id="scope" aria-labelledby="report-title">'
        '<div class="intro"><div><p class="eyebrow">Saved-response posture report</p>'
        '<h1 id="report-title">Web Scanner NG</h1>'
        '<p class="lead">Review redirect, session-cookie, credential-form, and sensitive-cache '
        'posture from saved web responses.</p>'
        '<p class="context">Offline analysis of pre-redacted evidence.</p></div>'
        '<div class="scope"><h2>Scope and source</h2>'
        f'<p class="source">{_SOURCES[cast(str, context["kind"])]}</p>'
        f'<p><strong>{EscapeHtml(context["title"])}</strong></p>'
        f'<p class="context">{EscapeHtml(context["description"])}</p>'
        f'{targets}</div></div><dl class="metrics">{counts}</dl>'
        '<div class="method"><h2>From evidence to report</h2>'
        f'<ol class="flow" role="list">{flow}</ol></div></section>'
    )


def RenderOutcomes(
    distribution: list[dict[str, object]], profiles: list[dict[str, object]],
) -> str:
    """Render mutually exclusive input outcomes and measured counts by profile.

    Args:
        distribution: Verified distribution across assessed and unknown outcome buckets.
        profiles: Observed profile labels and their measured input and finding counts.

    Returns:
        An outcome section with a visual distribution, textual counts, and a profile table.
    """

    segments: list[str] = []
    legend: list[str] = []

    for item in distribution:
        status = cast(str, item["status"])
        label = _OUTCOMES[status]
        count = cast(int, item["count"])
        segments.append(f'<span class="{EscapeHtml(status)}" style="flex-grow:{count:d}"></span>')
        legend.append(
            f'<li><span class="swatch {EscapeHtml(status)}" aria-hidden="true"></span>'
            f'{label} <strong>{count:d}</strong></li>'
        )

    columns = [("inputs", "Inputs"), ("assessed", "Assessed"), ("unknown", "Unknown")]

    if any("not-applicable" in profile for profile in profiles):
        columns.append(("not-applicable", "Not applicable"))

    columns.append(("findings", "Findings"))
    headings = "".join(f'<th scope="col">{label}</th>' for _, label in columns)
    rows = "".join(
        f'<tr><th scope="row">{EscapeHtml(profile["name"])}</th>'
        + "".join(f'<td>{EscapeHtml(profile.get(key, 0))}</td>' for key, _ in columns)
        + "</tr>" for profile in profiles
    )

    return (
        '<section id="outcomes" aria-labelledby="outcomes-title">'
        '<h2 id="outcomes-title">Assessment outcomes</h2>'
        '<p class="explanation">Unknown indicates incomplete evidence and can still include '
        'recorded observations. An assessed input covers only the checks in its profile.</p>'
        f'<div class="bar" aria-hidden="true">{"".join(segments)}</div>'
        f'<ul class="legend" aria-label="Input outcomes" role="list">{"".join(legend)}</ul>'
        '<h3 class="profile-heading" id="profiles-title">Results by profile</h3>'
        '<div class="scroll" tabindex="0" role="region" aria-labelledby="profiles-title">'
        '<table aria-labelledby="profiles-title"><thead><tr><th scope="col">Profile</th>'
        f'{headings}</tr></thead><tbody>{rows}</tbody></table></div></section>'
    )


def RenderScenarios(rows: list[dict[str, object]]) -> str:
    """Render the verified outcome and observation titles for each saved input.

    Args:
        rows: One verified scenario row per selected input in original input order.

    Returns:
        The input result table, with stable anchors for findings and evidence.
    """

    renderedRows: list[str] = []

    for row in rows:
        position = cast(int, row["position"])
        status = cast(str, row["outcome"])
        observations = cast(list[dict[str, object]], row["observations"])
        items = "".join(
            f'<li>{EscapeHtml(item["title"])} <span class="role">×{EscapeHtml(item["occurrences"])}'
            '</span></li>'
            for item in observations
        )
        observed = f"<ul>{items}</ul>" if items else ""
        detail = (
            f'<span class="detail">{EscapeHtml(row["detail"])}</span>' if row["detail"] else ""
        )
        renderedRows.append(
            f'<tr id="input-{position:d}"><th scope="row">Input {position:d}</th>'
            f'<td><strong>{EscapeHtml(row["label"])}</strong>{detail}</td>'
            f'<td>{EscapeHtml(row["profile"])}</td>'
            f'<td><span class="outcome {EscapeHtml(status)}">{_OUTCOMES[status]}</span>'
            f'{observed}</td></tr>'
        )

    return (
        '<section id="scenarios" aria-labelledby="scenarios-title">'
        '<h2 id="scenarios-title">Scenario results</h2>'
        '<div class="scroll" tabindex="0" role="region" aria-labelledby="scenarios-title">'
        '<table class="scenario" aria-labelledby="scenarios-title"><thead><tr>'
        '<th scope="col">Input</th><th scope="col">Scenario</th><th scope="col">Profile</th>'
        '<th scope="col">Outcome and observations</th></tr></thead>'
        f'<tbody>{"".join(renderedRows)}</tbody></table></div></section>'
    )


def RenderFindings(findings: list[dict[str, object]]) -> str:
    """Render informational findings grouped by human-readable observation type.

    Args:
        findings: Verified finding groups with occurrence counts and linked input positions.

    Returns:
        A findings section tracing every group to its corresponding input rows.
    """

    groups: list[str] = []

    for finding in findings:
        positions = cast(list[int], finding["positions"])
        links = ", ".join(f'<a href="#input-{p:d}">Input {p:d}</a>' for p in positions)
        count = cast(int, finding["occurrences"])
        unit = "occurrence" if count == 1 else "occurrences"
        groups.append(
            f'<li><h3>{EscapeHtml(finding["title"])}</h3><p>{EscapeHtml(finding["detail"])}</p>'
            f'<p class="finding-sources">{count:d} {unit} · {links}</p></li>'
        )

    content = (
        '<p class="explanation">Informational findings are grouped by observation type. '
        'Follow an input to see the recorded scenario and its assessment outcome.</p>'
        f'<ul class="findings" role="list">{"".join(groups)}</ul>'
        if groups else '<p class="explanation">No findings were retained for these inputs.</p>'
    )

    return (
        '<section id="findings" aria-labelledby="findings-title">'
        f'<h2 id="findings-title">Findings</h2>{content}</section>'
    )


def RenderEvidence(evidence: dict[str, object], rows: list[dict[str, object]]) -> str:
    """Render optional technical provenance without source response contents.

    Args:
        evidence: Verified receipt identifier and saved workspace and model revisions.
        rows: Verified input positions and exact-byte SHA-256 digests.

    Returns:
        A collapsed section for matching the overview to the underlying artifacts.
    """

    digests = "".join(
        f'<li><a href="#input-{cast(int, row["position"]):d}">'
        f'Input {EscapeHtml(row["position"])}</a> · <code>{EscapeHtml(row["digest"])}</code></li>'
        for row in rows
    )

    return (
        '<section id="evidence" aria-labelledby="evidence-title">'
        '<h2 id="evidence-title">Evidence</h2>'
        '<p class="explanation">Match the overview to the verified receipt and saved inputs.</p>'
        '<details><summary>Technical evidence</summary><dl>'
        f'<dt>Receipt SHA-256</dt><dd><code>{EscapeHtml(evidence["record_id"])}</code></dd>'
        f'<dt>Workspace revision</dt><dd>{EscapeHtml(evidence["workspace_revision"])}</dd>'
        f'<dt>Canonical model revision</dt><dd>{EscapeHtml(evidence["model_revision"])}</dd>'
        '</dl><h3>Saved input SHA-256</h3>'
        f'<ul class="digests">{digests}</ul></details></section>'
    )


def RenderSavedWebOverview(view: dict[str, object]) -> bytes:
    """Render a verified saved-response projection as deterministic offline HTML.

    Args:
        view: The verified context, metrics, profile totals, outcomes, scenario rows,
            grouped findings, and safe evidence identifiers from the overview producer.

    Returns:
        A self-contained UTF-8 Web Scanner NG report. It links only to named
        sections and scenario anchors within the document and requires no scripts
        or remote assets.
    """

    context = cast(dict[str, object], view["context"])
    metrics = cast(dict[str, object], view["metrics"])
    distribution = cast(list[dict[str, object]], view["distribution"])
    profiles = cast(list[dict[str, object]], view["profiles"])
    rows = cast(list[dict[str, object]], view["rows"])
    findings = cast(list[dict[str, object]], view["findings"])
    evidence = cast(dict[str, object], view["evidence"])

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="dark">'
        '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; '
        'style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">'
        f'<title>Web Scanner NG · Saved-response posture report</title>'
        f'<style>{REPORT_THEME_CSS}{_STYLE}</style>'
        '</head><body><a class="skip" href="#report">Skip to report</a>'
        '<header class="masthead"><div class="wrap masthead-inner">'
        f'<div class="brand"><span class="brand-mark">1337</span>{REPORT_BRAND_LINK}</div>'
        '<nav aria-label="Report sections"><a href="#scope">Scope</a>'
        '<a href="#outcomes">Outcomes</a><a href="#scenarios">Scenarios</a>'
        '<a href="#findings">Findings</a><a href="#evidence">Evidence</a></nav>'
        f'{REPORT_THEME_TOGGLE}</div></header>'
        '<main id="report" class="wrap" tabindex="-1">'
        f'{RenderScope(context, metrics)}{RenderOutcomes(distribution, profiles)}'
        f'{RenderScenarios(rows)}{RenderFindings(findings)}{RenderEvidence(evidence, rows)}'
        f'</main><footer class="wrap">1337 Security Workbench · {REPORT_BRAND_LINK}</footer>'
        '</body></html>'
    ).encode("utf-8")
