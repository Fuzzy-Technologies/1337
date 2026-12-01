---
layout: default
lang: en
utility_label: API reference and appearance
light_label: Light theme
title: 1337 Security Workbench
description: An open, local-first security workbench from Fuzzy Technologies. Share findings, source evidence and reproducible reports with engineers, CI and AI assistants.
---

<header class="site-header">
<h1 class="site-title">1337 Security Workbench</h1>
<nav class="top-actions" aria-label="Site navigation">
<div class="language-switch" aria-label="Language">
<a class="lang-button active" href="{{ '/' | relative_url }}" aria-current="page">EN</a>
<a class="lang-button" href="{{ '/ru/' | relative_url }}">RU</a>
<a class="lang-button" href="{{ '/zh-cn/' | relative_url }}">简中</a>
</div>
<a class="brand-button" href="https://fuzzy-technologies.com/">Fuzzy Technologies ↗</a>
</nav>
</header>

<section class="hero hero-grid" aria-labelledby="intro">
<div class="hero-secondary">
<p class="eyebrow">Open security workbench</p>
<h2 class="hero-hook" id="intro">Trace every finding.<br><strong>Keep the evidence.</strong></h2>
<p>1337 gives security engineers a shared workspace for assessments and investigations. An engineer can trace a finding to the original evidence, ask an AI assistant to review the same record, and hand the workspace to a colleague with the report.</p>
<div class="links hero-actions">
<a class="primary-action" href="#get-started">Try the offline demo</a>
<a href="#roadmap">See the roadmap</a>
</div>
</div>
<figure class="hero-primary">
<img class="hero-image" src="{{ '/static/images/1337-logo.png' | relative_url }}" alt="Maria at the 1337 Security Workbench, project artwork" width="1774" height="887" decoding="async" fetchpriority="high" />
</figure>
</section>

<section class="content-section">
<h2 id="ai-agents">One model for engineers, CI, and AI agents</h2>
<div class="model-panel">
<div class="model-summary">
<h3>Security Object Model</h3>
<p>The Security Object Model connects assets, services and endpoints to observations, findings and their original evidence. A reviewer can follow those links even after the underlying system goes offline.</p>
</div>
<div class="grid model-roles">
<article class="card">
<h3>Engineer</h3>
<p>Chooses the evidence to review and checks each conclusion against its source.</p>
</article>
<article class="card">
<h3>CI</h3>
<p>Verifies saved workspaces, exports reports and keeps the evidence alongside a build.</p>
</article>
<article class="card">
<h3>AI agent</h3>
<p>Uses the CLI or Python SDK to compare observations and cite original records in its answers.</p>
</article>
</div>
<p class="model-handoff">If a CI check blocks a release, an AI agent can show which finding matched the rule. An engineer can then open the same model offline, review the original evidence, and decide what to do.</p>
<p><a href="#saved-web-demo">Follow a finding through the offline demo →</a></p>
</div>
</section>

<section class="content-section">
<h2 id="workflow">From evidence to a report</h2>
<div class="grid">
<article class="card">
<h3>Bring the original records</h3>
<p>Start with the seven saved portal records or a selected vulnerability intelligence file. The workspace keeps the source and its SHA-256 digest so another reviewer can check it.</p>
</article>
<article class="card">
<h3>Build a model</h3>
<p>The Security Object Model connects assets, services, endpoints, and findings to the observations and evidence that support them.</p>
</article>
<article class="card">
<h3>Review offline</h3>
<p>Open the saved workspace, follow a finding to its source, and export a report without contacting the target again.</p>
</article>
</div>
</section>

<section class="content-section">
<h2 id="community">Community v0.4.0</h2>
<p>Follow a finding from a saved response to the original input. The demo shows seven informational findings. In the guided example, a separate fictional CVE carries a CVSS Base score of 8.1. You can trace the score to its source and verify it independently with the Python SDK.</p>
<p>Trace selected CVE, CWE, CISA KEV and EPSS records to their publisher and catalog version. Repeated observations of the same subject, check and location can share one finding while retaining their separate evidence. Framework mappings carry their own version, rationale and review history.</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0">Release notes and downloads</a>
<a href="{{ '/guide/en/guided-assessment/' | relative_url }}">See how the scores are attributed</a>
<a href="{{ '/guide/en/findings/' | relative_url }}">How findings keep their evidence</a>
<a href="{{ '/guide/en/standards/' | relative_url }}">Explore standards mappings</a>
</div>
</section>

<section class="content-section" id="development">
<h2 id="saved-web-demo">Review seven saved portal responses</h2>
<p>With 1337 installed, run <code>python -m fuzzy1337 demo saved-web portal-review --json</code> in a directory where <code>portal-review</code> is new. The demo reads bundled examples of redirects, sign-in forms, cookies and caching entirely offline.</p>
<p>Open <code>portal-review/reports/overview.html</code> to follow any of the seven informational findings back to its input. Six inputs could be assessed. One cookie result stays unknown because the record does not establish whether the cookie applies. CI can read the same counts from <code>scan-summary.json</code>.</p>
<p>The bundled demo creates the overview and model reports. To compare the redirect that stays on HTTPS with the one that drops to HTTP, run the command below. It writes <code>portal-review/reports/comparison.html</code>. Give a colleague the whole <code>portal-review/</code> folder so the two inputs travel with the report.</p>
<pre><code>python -m fuzzy1337 response compare-posture portal-review/inputs/02.json portal-review/inputs/01.json --output-html portal-review/reports/comparison.html --json</code></pre>
<div class="links">
<a href="{{ '/guide/en/saved-web/' | relative_url }}">Run the saved-response demo</a>
<a href="{{ '/guide/en/saved-web/' | relative_url }}#show-how-ci-can-compare-two-observations">Compare the two redirects</a>
</div>
</section>

<section class="content-section">
<h2 id="use-cases">Where 1337 fits</h2>
<div class="grid">
<article class="card">
<h3>AppSec and pentesting</h3>
<p>Share the original inputs and evidence a developer needs to review a reported security issue.</p>
</article>
<article class="card">
<h3>DevSecOps</h3>
<p>Keep reports from CI and review the exact results used to make a release decision.</p>
</article>
<article class="card">
<h3>Incident investigation</h3>
<p>Review saved artifacts and keep their source data with the workspace for another analyst.</p>
</article>
</div>
</section>

<section class="content-section">
<h2 id="roadmap">What we’re building next</h2>
<div class="architecture-grid">
<article class="architecture-card">
<h3>Web Scanner NG and exposure mapping</h3>
<p>Web Scanner NG and active checks are in development for later releases. The roadmap also covers relationships between assets and evidence.</p>
</article>
<article class="architecture-card">
<h3>Interactive analysis</h3>
<p>A split-pane terminal workbench and a web interface for exploring findings, comparing assessments, and explaining risk priorities.</p>
</article>
<article class="architecture-card">
<h3>Incident response and Purple Team</h3>
<p>Investigation timelines and focused views for analysts and defenders to connect observations, detections, and evidence in one workspace.</p>
</article>
<article class="architecture-card">
<h3>Integrations and AI</h3>
<p>Extend the Python SDK and CI integrations, and add policy-controlled MCP access for the operator’s choice of AI model or provider.</p>
</article>
</div>
<p><a href="https://github.com/Fuzzy-Technologies/1337/milestones">Track the public roadmap →</a></p>
</section>

<section class="content-section">
<h2 id="get-started">Try 1337 on your machine</h2>
<p>Install <a href="https://pypi.org/project/1337/0.4.0/">1337 0.4.0</a> with CPython 3.13 or newer. For an existing 0.3.0 installation, use the <a href="https://fuzzy-technologies.com/manuals/1337/0.3.0/en/">0.3.0 operator handbook</a>.</p>
<div class="links">
<a class="primary-action" href="{{ '/guide/en/quickstart/' | relative_url }}">Quickstart</a>
<a href="{{ '/guide/en/agents/' | relative_url }}">AI agent guide</a>
<a href="{{ '/guide/en/ci/' | relative_url }}">CI guide</a>
<a href="{{ '/guide/en/' | relative_url }}">Operator guide</a>
<a href="{{ '/api/latest/en/' | relative_url }}">Python API</a>
</div>
</section>

<section class="content-section">
<h2 id="project">Open Community core</h2>
<p><a href="https://fuzzy-technologies.com/">Fuzzy Technologies</a> develops 1337 in the open. The Community core is available under Apache 2.0.</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337">Source on GitHub</a>
<a href="{{ '/guide/en/vision/' | relative_url }}">Project vision</a>
<a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0">Previous release · v0.3.0</a>
</div>
</section>

<footer class="site-footer">
<strong>1337 Security Workbench by <a href="https://fuzzy-technologies.com/">Fuzzy Technologies</a></strong>
</footer>
