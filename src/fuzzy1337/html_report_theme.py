# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Shared offline appearance for the Workbench HTML reports."""

# Brand dark colors follow the Fuzzy Technologies site. The five scale hues
# follow the FuzzyRoutines Universal Fuzzy Scale figure in the same order.
DARK_REPORT_PALETTE = """
--report-bg:#07090d;--report-panel:#0b1117;--report-panel-strong:#101820;
--report-text:#b9dce8;--report-text-strong:#edf7fa;--report-muted:#7f9da8;
--report-cyan:#55e7ff;--report-pink:#ff5bd8;--report-green:#5dff8d;
--report-border:#00eaff4d;
--ufs-min:#a99aff;--ufs-low:#4dd8d0;--ufs-med:#ffd166;--ufs-high:#ff8c9d;--ufs-max:#8cdb91;
"""

# Light equivalents preserve the source hues with darker foreground colors.
LIGHT_REPORT_PALETTE = """
--report-bg:#f4f8fa;--report-panel:#fff;--report-panel-strong:#e9f2f6;
--report-text:#18323d;--report-text-strong:#102a34;--report-muted:#4d6570;
--report-cyan:#006674;--report-pink:#9b227a;--report-green:#136835;
--report-border:#a1bbc5;
--ufs-min:#6553ae;--ufs-low:#08736e;--ufs-med:#795300;--ufs-high:#a03550;--ufs-max:#2e6d34;
"""

REPORT_THEME_CSS = f"""
:root {{color-scheme:dark;{DARK_REPORT_PALETTE}}}
.report-brand {{
  display:inline-block;padding:.3rem .65rem;border:1px solid var(--report-border);
  border-radius:.5rem;background:var(--report-panel-strong);color:var(--report-cyan);
  box-shadow:0 0 .85rem color-mix(in srgb,var(--report-cyan) 14%,transparent);
  font:700 .875rem/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  text-decoration:none;
}}
.report-brand:hover,.report-brand:focus-visible {{
  border-color:var(--report-pink);color:var(--report-pink);text-decoration:underline;
  text-underline-offset:.2em;
}}
.report-brand:focus-visible {{outline:2px solid var(--report-cyan);outline-offset:2px}}
.report-theme {{display:none}}
.report-toolbar {{display:flex;justify-content:flex-end}}
@supports selector(html:has(*)) {{
  @media screen {{
    html:has(.report-theme input:checked) {{color-scheme:light;{LIGHT_REPORT_PALETTE}}}
  }}
  .report-theme {{
    position:relative;display:inline-grid;place-items:center;flex:none;
    width:2rem;height:2rem;box-sizing:border-box;border:1px solid var(--report-border);
    border-radius:.375rem;background:var(--report-panel);color:var(--report-cyan);
    font:1.125rem/1 system-ui,sans-serif;
  }}
  .report-theme:hover {{background:var(--report-panel-strong)}}
  .report-theme:focus-within {{outline:2px solid var(--report-cyan);outline-offset:2px}}
  .report-theme input {{
    position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer;
  }}
  .report-theme .theme-sun,.report-theme input:checked ~ .theme-moon {{display:none}}
  .report-theme input:checked ~ .theme-sun {{display:inline}}
}}
@media print {{
  :root {{color-scheme:light;{LIGHT_REPORT_PALETTE}--report-bg:#fff}}
  .report-brand {{box-shadow:none}}
  .report-theme {{display:none}}
}}
"""

REPORT_BRAND_LINK = (
    '<a class="report-brand" href="https://fuzzy-technologies.com/">Fuzzy Technologies</a>'
)
REPORT_THEME_TOGGLE = (
    '<label class="report-theme"><input type="checkbox" aria-label="Light theme" '
    'autocomplete="off">'
    '<span class="theme-moon" aria-hidden="true">&#9790;</span>'
    '<span class="theme-sun" aria-hidden="true">&#9728;&#65038;</span></label>'
)
REPORT_THEME_TOOLBAR = '<div class="report-toolbar">' + REPORT_THEME_TOGGLE + "</div>"
