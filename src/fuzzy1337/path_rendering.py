# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Internal offline presentation of the owning command's verified selected-path outcome."""

from __future__ import annotations

import base64
import hashlib
from collections import deque
from html import escape
from typing import Any, cast

from fuzzy1337.html_report_theme import (
    DARK_REPORT_PALETTE,
    LIGHT_REPORT_PALETTE,
    REPORT_BRAND_LINK,
    REPORT_THEME_CSS,
    REPORT_THEME_TOOLBAR,
)
from fuzzy1337.model import CanonicalModelJson, ModelState

__all__: tuple[str, ...] = ()

MAX_HTML_BYTES = 4 * 1024 * 1024
MAX_RENDER_NODES = 64
MAX_RENDER_TRANSITIONS = 128

SCRIPT = '''"use strict";
const graph = document.getElementById("path-graph");
const initial = graph.getAttribute("viewBox").split(" ").map(Number);
const panOffset = {
    ArrowLeft: [-0.1, 0], ArrowRight: [0.1, 0],
    ArrowUp: [0, -0.1], ArrowDown: [0, 0.1],
};
let view = initial.slice();
let drag = null;
function Apply() {
    graph.setAttribute("viewBox", view.join(" "));
}
function Zoom(factor) {
    const width = Math.min(initial[2] * 4,
            Math.max(Math.min(initial[2] / 4, 600), view[2] * factor));
    const bounds = graph.getBoundingClientRect();
    const height = width * bounds.height / bounds.width;
    view = [view[0] + (view[2] - width) / 2, view[1] + (view[3] - height) / 2,
            width, height];
    Apply();
}
document.getElementById("zoom-in").addEventListener("click", () => Zoom(0.8));
document.getElementById("zoom-out").addEventListener("click", () => Zoom(1.25));
document.getElementById("reset-view").addEventListener("click", () => {
    view = initial.slice();
    Apply();
});
graph.setAttribute("tabindex", "0");
graph.setAttribute("aria-describedby", "path-graph-controls-help");
graph.setAttribute("aria-keyshortcuts", "ArrowLeft ArrowRight ArrowUp ArrowDown");
graph.addEventListener("keydown", event => {
    if (event.target !== graph || event.altKey || event.ctrlKey || event.metaKey ||
            event.shiftKey || !Object.hasOwn(panOffset, event.key)) return;
    const [x, y] = panOffset[event.key];
    event.preventDefault();
    view[0] += x * view[2];
    view[1] += y * view[3];
    Apply();
});
graph.addEventListener("focusin", event => {
    const link = event.target.closest("a.inspect");
    if (!link || !link.matches(":focus-visible")) return;
    const marker = link.querySelector(link.classList.contains("edge") ? "text" : "rect");
    const viewport = graph.getBoundingClientRect();
    const item = marker.getBoundingClientRect();
    const margin = 6;
    const clippedX = item.left < viewport.left + margin || item.right > viewport.right - margin;
    const clippedY = item.top < viewport.top + margin || item.bottom > viewport.bottom - margin;
    if (!clippedX && !clippedY) return;
    const bounds = marker.getBBox();
    if (clippedX) view[0] = bounds.x + (bounds.width - view[2]) / 2;
    if (clippedY) view[1] = bounds.y + (bounds.height - view[3]) / 2;
    Apply();
});
graph.addEventListener("wheel", event => {
    event.preventDefault();
    Zoom(event.deltaY < 0 ? 0.8 : 1.25);
}, {passive: false});
graph.addEventListener("pointerdown", event => {
    if (event.target.closest("a")) return;
    drag = [event.clientX, event.clientY, view[0], view[1]];
    graph.setPointerCapture(event.pointerId);
});
graph.addEventListener("pointermove", event => {
    if (!drag) return;
    const bounds = graph.getBoundingClientRect();
    view[0] = drag[2] - (event.clientX - drag[0]) * view[2] / bounds.width;
    view[1] = drag[3] - (event.clientY - drag[1]) * view[3] / bounds.height;
    Apply();
});
graph.addEventListener("pointerup", () => { drag = null; });
graph.addEventListener("pointercancel", () => { drag = null; });
const groupControls = document.getElementById("path-kind-controls");
if (groupControls) {
    const buttons = Array.from(groupControls.querySelectorAll("button"));
    const links = Array.from(graph.querySelectorAll("a[href]"));
    for (const button of buttons) {
        button.addEventListener("click", () => {
            const collapse = button.getAttribute("aria-expanded") === "true";
            button.setAttribute("aria-expanded", String(!collapse));
            button.querySelector("span").textContent = collapse ? "Show" : "Hide";
            const hidden = new Set(buttons
                .filter(item => item.getAttribute("aria-expanded") === "false")
                .flatMap(item => item.dataset.groupLinks.split(" ")));
            for (const link of links) {
                link.classList.toggle("group-hidden", hidden.has(link.getAttribute("href")));
            }
        });
    }
    groupControls.hidden = false;
}
'''

SVG_STYLE = (
    f'#path-graph:root{{{DARK_REPORT_PALETTE}background:var(--report-panel)}}\n'
    f'@media (prefers-color-scheme:light){{#path-graph:root{{{LIGHT_REPORT_PALETTE}}}}}\n'
    f'@media print{{#path-graph:root{{{LIGHT_REPORT_PALETTE}}}}}\n'
    '''#path-graph text{font:13px system-ui,sans-serif;fill:var(--report-text)}
.disconnected-component,.node-kind-group{pointer-events:none}
.disconnected-component rect{fill:var(--report-panel);stroke:var(--report-border);
stroke-width:2;stroke-dasharray:6 4}
.node-kind-group rect{fill:var(--report-bg);stroke:var(--report-border);stroke-width:2}
.node rect{fill:var(--report-panel-strong);stroke:var(--report-muted);stroke-width:2}
.node.cut rect{stroke-width:5}.edge path{fill:none;stroke-width:3}
.edge text{paint-order:stroke;stroke:var(--report-panel);stroke-width:5px;stroke-linejoin:round}
#path-graph #arrow path{fill:var(--report-muted)}
.CONFIRMED path{stroke:var(--ufs-max)}.LIKELY path{stroke:var(--ufs-low);stroke-dasharray:14 5}
.POTENTIAL path{stroke:var(--ufs-med);stroke-dasharray:10 4 2 4}
.BLOCKED path{stroke:var(--ufs-high);stroke-dasharray:4 4}
.UNKNOWN path{stroke:var(--report-muted);stroke-dasharray:1 6}
a:focus rect,a:focus path{stroke:var(--report-pink);stroke-width:6}
'''
)

STYLE = '''body{font:16px system-ui,sans-serif;color:var(--report-text);background:var(--report-bg);
margin:0 auto;max-width:1180px;padding:24px;line-height:1.5}
h1,h2,h3{line-height:1.2}a{color:var(--report-cyan)}button,a.download{font:inherit;padding:8px 12px;
margin:4px;border:1px solid var(--report-border);border-radius:6px;background:var(--report-panel);
color:var(--report-text)}
.panel,details{background:var(--report-panel);border:1px solid var(--report-border);
border-radius:8px;padding:14px;
margin:12px 0}#path-graph{display:block;width:100%;height:520px;touch-action:none;
border:1px solid var(--report-border);background:var(--report-panel);cursor:grab}
summary{cursor:pointer;font-weight:600}pre,code{overflow-wrap:anywhere;white-space:pre-wrap;
font-size:13px}pre{max-height:440px;overflow:auto}li{margin:6px 0}
.legend{display:flex;flex-wrap:wrap;gap:12px;padding:0;list-style:none}
.legend span{border-bottom:3px solid var(--ufs-max);padding:4px}
.legend .unknown{border-bottom:3px dotted var(--report-muted)}
.legend .likely{border-bottom:3px dashed var(--ufs-low)}
.legend .blocked{border-bottom:3px dashed var(--ufs-high)}
.legend .potential{border-bottom:3px double var(--ufs-med)}
.analysis-navigation{display:flex;flex-wrap:wrap;gap:6px 16px;margin:12px 0}
#path-kind-controls{min-inline-size:0}
#path-graph .group-hidden{display:none}
:target,:focus-visible{outline:3px solid var(--report-pink);outline-offset:2px}
noscript{display:block;padding:12px;background:var(--report-panel-strong)}
'''


def Anchor(reference: str) -> str:
    """Make a fixed local identifier without embedding caller-controlled attribute syntax.

    Args:
        reference: Original model reference retained separately in the visible explanation.

    Returns:
        ASCII presentation anchor; it creates no new model identity.
    """

    return "detail-" + hashlib.sha256(reference.encode("utf-8")).hexdigest()


def Download(raw: bytes, media_type: str, filename: str, label: str) -> str:
    """Build a local download for bytes already owned by this same standalone artifact.

    Args:
        raw: Exact canonical JSON or rendered static SVG bytes.
        media_type: Fixed first-party media type, never supplied by a source declaration.
        filename: Fixed plain basename without an input-derived path.
        label: Fixed visible English description.

    Returns:
        Escaped anchor containing a base64 data URI and no external resource reference.
    """

    encoded = base64.b64encode(raw).decode("ascii")

    return (f'<a class="download" download="{escape(filename, quote=True)}" '
            f'href="data:{escape(media_type, quote=True)};base64,{encoded}">{escape(label)}</a>')


def DisconnectedComponents(references: tuple[str, ...], transitions: list[dict[str, Any]],
                           source: str) -> tuple[tuple[str, ...], ...]:
    """Group displayed objects that share no drawn connection with the source component.

    Args:
        references: Displayed object references in presentation order.
        transitions: Displayed transitions between those references.
        source: Reference of the source object.

    Returns:
        Ordered groups of references outside the source component.
    """

    neighbors: dict[str, list[str]] = {reference: [] for reference in references}

    for transition in transitions:
        start, end = transition["source_reference"], transition["target_reference"]
        neighbors[start].append(end)
        neighbors[end].append(start)

    order = {reference: index for index, reference in enumerate(references)}
    remaining = set(references)
    detached = []

    for start in (source, *references):
        if start not in remaining:
            continue

        pending = deque((start,))
        remaining.remove(start)
        members = []

        while pending:
            current = pending.popleft()
            members.append(current)

            for neighbor in neighbors[current]:
                if neighbor in remaining:
                    remaining.remove(neighbor)
                    pending.append(neighbor)

        if start != source:
            detached.append(tuple(sorted(members, key=order.__getitem__)))

    return tuple(detached)


def Layout(references: tuple[str, ...], transitions: list[dict[str, Any]],
           source: str, detached: tuple[tuple[str, ...], ...] = ()
           ) -> tuple[dict[str, tuple[int, int]], int, int]:
    """Place every selected original node using bounded deterministic breadth-first ranks.

    Args:
        references: Sorted original selected endpoints, with no omitted source or target.
        transitions: Original directed selected transitions, including blocked and unknown ones.
        source: Exact explicit query source; rank is presentation only, never reachability.
        detached: Ordered original-object groups with no drawn connection to the source.

    Returns:
        Original-reference coordinates and finite SVG width/height, preserving cycles and islands.
    """

    successors: dict[str, list[str]] = {reference: [] for reference in references}

    for transition in transitions:
        successors[transition["source_reference"]].append(transition["target_reference"])

    ranks = {source: 0}
    pending = deque((source,))

    while pending:
        current = pending.popleft()

        for following in sorted(successors[current]):
            if following not in ranks:
                ranks[following] = ranks[current] + 1
                pending.append(following)

    finalRank = max(ranks.values()) + 1
    rows: dict[int, int] = {}
    positions = {}
    detachedReferences = {reference for members in detached for reference in members}

    for reference in references:
        if reference in detachedReferences:
            continue

        rank = ranks.get(reference, finalRank)
        row = rows.get(rank, 0)
        positions[reference] = (320 + rank * 260, 120 + row * 140)
        rows[rank] = row + 1

    if detached:
        # Leave room for vertical curves and state labels on both sides of the column.
        x = max(point[0] for point in positions.values()) + 500
        y = 120

        for members in detached:
            for reference in members:
                positions[reference] = (x, y)
                y += 140

            y += 24

    # Keep cubic control points, self-loops and complete state labels inside the static export.
    # The rightmost vertical curve extends 200 pixels; its state label is centered at +180.
    width = max(point[0] for point in positions.values()) + 300
    height = max(point[1] for point in positions.values()) + 100

    return positions, width, height


def EdgeGeometry(source: tuple[int, int], target: tuple[int, int]) -> tuple[str, int, int]:
    """Separate forward, reverse, vertical and self transitions without changing their direction.

    Args:
        source: Original source node's presentation coordinates.
        target: Original target node's presentation coordinates.

    Returns:
        Cubic SVG path and its deterministic state-label position.
    """

    x1, y1 = source
    x2, y2 = target

    if source == target:
        return (f'M {x1 - 45} {y1 - 30} C {x1 - 100} {y1 - 95}, '
                f'{x1 + 100} {y1 - 95}, {x1 + 45} {y1 - 30}', x1, y1 - 64)

    if x1 == x2:
        side = 1 if y2 > y1 else -1
        start, finish = x1 + side * 100, x2 + side * 100

        return (f'M {start} {y1} C {start + side * 100} {y1}, '
                f'{finish + side * 100} {y2}, {finish} {y2}',
                x1 + side * 180, (y1 + y2) // 2)

    direction = 1 if x2 > x1 else -1
    start, finish = x1 + direction * 100, x2 - direction * 100
    offset = -50 * direction

    return (f'M {start} {y1} C {start + direction * 65} {y1 + offset}, '
            f'{finish - direction * 65} {y2 + offset}, {finish} {y2}',
            (start + finish) // 2, (y1 + y2) // 2 + offset)


def BasisHtml(basis: dict[str, Any]) -> str:
    """Show exact observation and support manifest identities for one supplied basis.

    Args:
        basis: Owner-projected original claim or control proof without source bodies.

    Returns:
        Escaped text with the original distinction between declared and retained references.
    """

    label = "Retained observation" if basis["retained_observation_reference"] is not None else (
        "Declared observation")
    observation = escape(basis["observation_reference"])
    manifests = "".join(f'<li>Support manifest <code>{escape(identity)}</code></li>'
                        for identity in basis["manifest_ids"])

    return f'<p>{label} <code>{observation}</code></p>' + (
        f'<ul>{manifests}</ul>' if manifests else "")


def TransitionDetails(transition: dict[str, Any], kind: str, label: str,
                      kinds: dict[str, str]) -> str:
    """Explain one selected edge with typed endpoints and the original proof identities.

    Args:
        transition: Completed owner DTO for the exact saved relation.
        kind: Type from that relation in the pinned model.
        label: First-party state word and optional verified structural cut indicator.
        kinds: Saved object kinds for the two original endpoint links.

    Returns:
        One native details panel with plain text evidence references and no extra source reads.
    """

    reference = transition["relation_reference"]
    anchor = Anchor(reference)
    parts = [f'<details open><summary id="{anchor}-label">{escape(label + " · " + kind)}</summary>'
             f'<div id="{anchor}" tabindex="-1" role="group" aria-labelledby="{anchor}-label">'
             f'<p>Relation <code>{escape(reference)}</code></p><dl>']

    for role, name in (("Source", "source_reference"), ("Target", "target_reference")):
        endpoint = transition[name]
        parts.append(f'<dt>{role}</dt><dd><a href="#{Anchor(endpoint)}">'
                     f'{escape(kinds[endpoint])} <code>{escape(endpoint)}</code></a></dd>')

    parts.append('</dl>')
    reasons = ", ".join(transition["reasons"])

    if reasons:
        parts.append(f'<p>Reasons <code>{escape(reasons)}</code></p>')

    claims = transition["claims"]
    parts.append(f'<h3>Original claims ({len(claims)})</h3>')

    if claims:
        parts.append('<ol>')

        for claim in claims:
            parts.append(f'<li><p><strong>{escape(claim["state"])}</strong> '
                         f'<code>{escape(claim["claim_reference"])}</code></p>'
                         f'<p>Declared confidence <code>{escape(str(claim["confidence"]))}'
                         '</code></p>'
                         '<p>Assessment manifest '
                         f'<code>{escape(claim["assessment_manifest_id"])}</code></p>')
            rule = claim["inference_rule"]

            if rule is not None:
                parts.append(f'<p>Inference rule <code>{escape(rule)}</code></p>')

            claimReasons = ", ".join(claim["reasons"])

            if claimReasons:
                parts.append(f'<p>Claim reasons <code>{escape(claimReasons)}</code></p>')

            parts.extend(BasisHtml(proof) for proof in claim["basis"])

            for control in claim["blocking_controls"]:
                parts.append('<p>Blocking control '
                             f'<code>{escape(control["control_reference"])}</code></p>')
                parts.append(BasisHtml(control["basis"]))

            parts.append('</li>')

        parts.append('</ol>')

    parts.append('</div></details>')

    return "".join(parts)


def GraphSvg(document: dict[str, Any], model: ModelState) -> tuple[str, str]:
    """Render only the owning outcome's selected graph and original typed-node explanations.

    Args:
        document: Completed command outcome after original proof admission and final basis reread.
        model: Same exact immutable owner-read model used by the analysis.

    Returns:
        Static standalone SVG and accessible node/edge explanation HTML with original attribution.

    Raises:
        ValueError: Graph exceeds the finite presentation profile or has inconsistent owner refs.
    """

    svg, details, _ = _GraphParts(document, model)

    return svg, details


def _GraphParts(document: dict[str, Any], model: ModelState) -> tuple[str, str, str]:
    """Build the static graph, original explanations and HTML-only group controls together."""

    analysis = document["analysis"]
    transitions = analysis["transitions"]
    search = analysis["search"]
    references = {search["source_reference"], search["target_reference"]}

    for transition in transitions:
        references.update((transition["source_reference"], transition["target_reference"]))

    if len(references) > MAX_RENDER_NODES or len(transitions) > MAX_RENDER_TRANSITIONS:
        raise ValueError("selected graph exceeds offline presentation profile")

    kinds = {item.Reference(): item.identity.kind.value for item in model.objects}

    if not references <= kinds.keys():
        raise ValueError("selected graph has foreign model endpoints")

    ordered = tuple(sorted(references, key=lambda reference: (kinds[reference], reference)))
    detached = DisconnectedComponents(ordered, transitions, search["source_reference"])
    positions, width, height = Layout(ordered, transitions, search["source_reference"], detached)
    cuts = {item["reference"] for item in analysis["cuts"]["verified"]}
    relations = {item.Reference(): item for item in model.relations}
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" id="path-graph" '
           f'viewBox="0 0 {width} {height}" role="group" aria-labelledby="graph-title graph-desc">',
           '<title id="graph-title">Selected original transition graph</title>',
           '<desc id="graph-desc">Directed selected transitions. Full state words and line '
           'patterns distinguish attestations. CUT means a verified structural cut in this '
           'selected nonblocked graph. Disconnected panels use displayed edges in either '
           'direction and include all states. Repeated kinds share a labelled layout group '
           'within their component and column. Each object and edge links to its original '
           'explanation.</desc>',
           '<style>' + SVG_STYLE + '</style>',
           '<defs><marker id="arrow" markerWidth="9" markerHeight="9" refX="8" refY="4.5" '
           'orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0 L9 4.5 L0 9"/>'
           '</marker></defs>']
    details = []
    componentByReference = {}
    rowsByKind: dict[tuple[int, int, str], dict[str, int]] = {}

    for index, members in enumerate(detached, start=1):
        x, firstY = positions[members[0]]
        lastY = positions[members[-1]][1]
        top = firstY - 106
        panelHeight = lastY + 46 - top
        label = f"Disconnected component {index}"
        svg.append(f'<g class="disconnected-component" role="group" aria-label="{label}">'
                   f'<rect x="{x - 246}" y="{top}" width="492" height="{panelHeight}" rx="14"/>'
                   f'<text x="{x - 232}" y="{top + 20}">{label}</text></g>')
        componentByReference.update(dict.fromkeys(members, index))

    for reference, (x, y) in positions.items():
        component = componentByReference.get(reference, 0)
        rowsByKind.setdefault((component, x, kinds[reference]), {})[reference] = y

    repeated = [(key, rows) for key, rows in sorted(rowsByKind.items()) if len(rows) > 1]

    for (_, x, kind), rows in repeated:
        top = min(rows.values()) - 56
        groupHeight = max(rows.values()) + 42 - top
        svg.append(f'<g class="node-kind-group" aria-hidden="true">'
                   f'<rect x="{x - 110}" y="{top}" width="220" height="{groupHeight}" rx="12"/>'
                   f'<text x="{x - 100}" y="{top + 18}">{escape(kind)} ({len(rows)})</text></g>')

    for transition in transitions:
        reference = transition["relation_reference"]
        state = transition["state"]
        source, target = transition["source_reference"], transition["target_reference"]
        relation = relations.get(reference)

        if state not in {"CONFIRMED", "LIKELY", "POTENTIAL", "BLOCKED", "UNKNOWN"}:
            raise ValueError("selected transition has an unsupported state")

        if relation is None or (relation.source_reference, relation.target_reference) != (
            source, target
        ):
            raise ValueError("selected transition does not match an original model relation")

        kind = relation.kind.value
        path, labelX, labelY = EdgeGeometry(positions[source], positions[target])
        label = state + (" · CUT" if reference in cuts else "")
        title = label + " · " + kind
        svg.append(f'<a class="edge inspect {state}" href="#{Anchor(reference)}" '
            f'aria-label="{escape(title + " " + reference, quote=True)}">'
            f'<title>{escape(title)}</title>'
            f'<path d="{path}" marker-end="url(#arrow)"/>'
            f'<text x="{labelX}" y="{labelY}" '
            f'text-anchor="middle" textLength="{len(label) * 8}" '
            f'lengthAdjust="spacingAndGlyphs">{escape(label)}</text></a>')
        details.append(TransitionDetails(transition, kind, label, kinds))

    groups: dict[str, list[str]] = {}
    principalDetails = []
    companionDetails: dict[str, list[str]] = {}

    for reference in sorted(references):
        anchor = Anchor(reference)
        x, y = positions[reference]
        role = "SOURCE" if reference == search["source_reference"] else (
            "TARGET" if reference == search["target_reference"] else "")
        kind = kinds[reference]
        cut = reference in cuts
        suffix = (" · " + role if role else "") + (" · CUT" if cut else "")
        label = kind + suffix
        svg.append(f'<a class="node inspect{" cut" if cut else ""}" '
            f'href="#{anchor}" '
            f'aria-label="{escape(label + " " + reference, quote=True)}">'
            f'<rect x="{x - 100}" y="{y - 30}" width="200" height="60" rx="9"/>'
            f'<text x="{x}" y="{y - 6}" text-anchor="middle" '
            f'textLength="{len(label) * 7}" lengthAdjust="spacingAndGlyphs">'
            f'{escape(label)}</text>'
            f'<text x="{x}" y="{y + 16}" text-anchor="middle" textLength="140" '
            f'lengthAdjust="spacingAndGlyphs">'
            f'{escape(reference[:19] + "…")}</text></a>')
        groups.setdefault(kind, []).append(f'<li><a href="#{anchor}">'
            f'<code>{escape(reference)}</code></a>{escape(suffix)}</li>')
        detail = (
            f'<details open><summary id="{anchor}-label">{escape(label)}</summary>'
            f'<div id="{anchor}" tabindex="-1" role="group" aria-labelledby="{anchor}-label">'
            f'<p><code>{escape(reference)}</code></p><p>'
            'Object kind and reference come from the exact saved model. Attributes, raw evidence '
            'and inferred attack semantics are not rendered.</p></div></details>'
        )

        if role or cut:
            principalDetails.append(detail)

        else:
            companionDetails.setdefault(kind, []).append(detail)

    details.append('<nav id="selected-objects" tabindex="-1" aria-label="Selected objects by kind">'
                   '<h3>Selected objects by kind</h3>')

    for kind, indexLinks in sorted(groups.items()):
        details.append(f'<details><summary>{escape(kind)} ({len(indexLinks)})</summary><ul>'
                       + "".join(indexLinks) + '</ul></details>')

    details.append('</nav>')
    details.extend(principalDetails)

    for kind, cards in sorted(companionDetails.items()):
        if len(cards) == 1:
            details.extend(cards)

        else:
            details.append(f'<details class="node-explanations" open>'
                           f'<summary>{escape(kind)} explanations ({len(cards)})</summary>'
                           + "".join(cards) + '</details>')

    svg.append('</svg>')
    groupButtons = []
    columns = {x: rank for rank, x in enumerate(sorted({x for x, _ in positions.values()}), 1)}

    for (component, x, kind), rows in repeated:
        incident = (transition["relation_reference"] for transition in transitions
                    if transition["source_reference"] in rows
                    or transition["target_reference"] in rows)
        links = " ".join(f"#{Anchor(reference)}" for reference in (*rows, *incident))
        location = f"disconnected component {component}" if component else "source component"
        groupButtons.append('<button type="button" aria-expanded="true" '
                            f'aria-controls="path-graph" data-group-links="{links}">'
                            f'<span>Hide</span> {escape(kind)} ({len(rows)}) · '
                            f'{location} · column {columns[x]}</button>')

    controls = ""

    if groupButtons:
        controls = ('<fieldset class="panel" id="path-kind-controls" hidden>'
                    '<legend>Graph groups</legend><p>Hide a group to remove its nodes and their '
                    'incident transitions from the view. Use the object index and explanations '
                    'below to inspect the originals.</p>' + "".join(groupButtons) + '</fieldset>')

    return "".join(svg), "".join(details), controls


def RenderPathHtml(outcome: dict[str, object], model: ModelState) -> str:
    """Present one completed original path outcome without any I/O or inference.

    Args:
        outcome: Exact successful bounded schema-one command outcome, not a replacement analysis.
        model: Same complete immutable owner-read saved model that produced the verified outcome.

    Returns:
        Deterministic self-contained UTF-8 HTML with exact JSON and standalone SVG downloads.

    Raises:
        ValueError: Outcome is not completed or the graph/artifact exceeds presentation bounds.
    """

    if outcome.get("status") != "completed" or not isinstance(outcome.get("analysis"), dict):
        raise ValueError("offline presentation requires a completed owning analysis")

    document = cast(dict[str, Any], outcome)
    svg, details, groupControls = _GraphParts(document, model)
    analysis = document["analysis"]
    raw = CanonicalModelJson(outcome) + b"\n"
    embedded = raw.decode("utf-8").replace("&", "\\u0026").replace("<", "\\u003c").replace(
        ">", "\\u003e").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    scriptHash = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode("ascii")
    csp = ("default-src 'none'; script-src 'sha256-" + scriptHash + "'; "
           "style-src 'unsafe-inline'; "
           "base-uri 'none'; form-action 'none'; frame-src 'none'; object-src 'none'")
    summary = {key: value for key, value in document.items() if key != "analysis"}
    html = '<!doctype html><html lang="en"><head><meta charset="utf-8">' + (
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="dark">'
        f'<meta http-equiv="Content-Security-Policy" content="{escape(csp, quote=True)}">'
        '<title>1337 selected-path analysis</title><style>' + REPORT_THEME_CSS + STYLE +
        '</style></head><body>' + REPORT_THEME_TOOLBAR + REPORT_BRAND_LINK +
        '<main><h1>Selected-path analysis</h1>'
        '<p>Original hop attestations and structural cuts only. '
        'Physical access, global completeness and remediation efficacy remain unassessed.</p>'
        '<nav class="analysis-navigation" aria-label="Path analysis sections">'
        '<a href="#selected-objects">Browse selected objects by kind</a>'
        '<a href="#path-proof-summary">Path evidence</a>'
        '<a href="#path-downloads">Downloads</a></nav>'
        '<section class="panel"><h2>Analysis bounds</h2><p>Returned candidate paths: '
        f'{len(analysis["search"]["paths"])}; enumeration complete: '
        f'{str(analysis["search"]["complete"]).lower()}; verified structural cuts: '
        f'{len(analysis["cuts"]["verified"])}; cut checks complete: '
        f'{str(analysis["cuts"]["complete"]).lower()}.</p>'
        '<p>UNKNOWN transitions remain possible selected candidates; this does not establish '
        'access. Search and independent cut checks have separate completeness and budgets.</p>'
        '<ul class="legend" aria-label="Transition state legend">'
        '<li><span>CONFIRMED</span></li><li><span class="likely">LIKELY</span></li>'
        '<li><span class="potential">POTENTIAL</span></li>'
        '<li><span class="blocked">BLOCKED</span></li>'
        '<li><span class="unknown">UNKNOWN</span></li></ul></section>' + groupControls +
        '<div aria-label="Graph view controls"><button id="zoom-in" type="button">Zoom in</button>'
        '<button id="zoom-out" type="button">Zoom out</button>'
        '<button id="reset-view" type="button">Reset view</button></div>'
        '<p id="path-graph-controls-help">Drag the graph background or focus the graph and use '
        'the arrow keys to pan. Scroll or use the buttons to zoom. Tab brings a focused node or '
        'edge label into view. Select a node or edge to '
        'inspect original references and attribution below. All explanations are also '
        'available as ordinary expandable text.</p><noscript>Interactive controls are disabled. '
        'The original static graph, explanations and downloads remain available.</noscript>' + svg +
        '<h2 id="path-downloads" tabindex="-1">Downloads</h2><p>' +
        Download(raw, "application/json", "path-analysis.json", "Download exact JSON") +
        Download(svg.encode(), "image/svg+xml", "path-analysis.svg", "Download static SVG") + '</p>'
        '<h2>Original selected nodes and transitions</h2>' + details +
        '<details open><summary id="path-proof-summary">'
        'Paths, independent cuts, coverage and original reasons</summary>'
        '<pre role="region" aria-labelledby="path-proof-summary" tabindex="0">' +
        escape(CanonicalModelJson(analysis).decode("utf-8")) + '</pre></details>'
        '<details><summary>Exact saved basis and attribution</summary><pre>' +
        escape(CanonicalModelJson(summary).decode("utf-8")) + '</pre></details></main>'
        '<script id="analysis-json" type="application/json">' + embedded + '</script>'
        '<script id="path-controls">' + SCRIPT + '</script></body></html>\n')

    if len(html.encode("utf-8")) > MAX_HTML_BYTES:
        raise ValueError("offline artifact exceeds presentation byte limit")

    return html
