---
layout: default
lang: zh-CN
utility_label: API 参考和外观
light_label: 浅色主题
title: 1337 Security Workbench
description: Fuzzy Technologies 打造的开源、本地优先安全工作台。执行经过授权的检查，保留原始证据，并离线复核结果。
---

<header class="site-header">
<h1 class="site-title">1337 Security Workbench</h1>
<nav class="top-actions" aria-label="站点导航">
<div class="language-switch" aria-label="语言">
<a class="lang-button" href="{{ '/' | relative_url }}">EN</a>
<a class="lang-button" href="{{ '/ru/' | relative_url }}">RU</a>
<a class="lang-button active" href="{{ '/zh-cn/' | relative_url }}" aria-current="page">简中</a>
</div>
<a class="brand-button" href="https://fuzzy-technologies.com/zh-cn/">Fuzzy Technologies ↗</a>
</nav>
</header>

<section class="hero hero-grid" aria-labelledby="intro">
<div class="hero-secondary">
<p class="eyebrow">开源安全工作台</p>
<h2 class="hero-hook" id="intro">执行安全检查。<br><strong>保留原始证据。</strong></h2>
<p>1337 为安全工程师提供了一个用于渗透测试和事件调查的开源工作台。工程师可以从一项发现追溯到原始证据，让 AI 助手复核同一条记录，再把工作空间和报告一起交给同事。</p>
<div class="links hero-actions">
<a class="primary-action" href="#get-started">试用离线演示</a>
<a href="#roadmap">查看路线图</a>
</div>
</div>
<figure class="hero-primary">
<img class="hero-image" src="{{ '/static/images/1337-logo.png' | relative_url }}" alt="插画中的 Maria 坐在 1337 安全工作台前" width="1774" height="887" decoding="async" fetchpriority="high" />
</figure>
</section>

<section class="content-section">
<h2 id="ai-agents">工程师、CI 和 AI 智能体共用一个模型</h2>
<div class="model-panel">
<div class="model-summary">
<h3>安全对象模型</h3>
<p>内置检查梳理资产、服务和端点。后续检查和接入的工具会把新的观测结果和发现项补充到模型中。1337 将发现项与受影响的对象及原始证据关联起来。</p>
</div>
<div class="grid model-roles">
<article class="card">
<h3>工程师</h3>
<p>确定检查范围，批准执行计划，并根据证据复核结论。</p>
</article>
<article class="card">
<h3>CI</h3>
<p>运行已获批准的检查，按预设规则判断结果，并将工作空间保存为构建产物。</p>
</article>
<article class="card">
<h3>AI 智能体</h3>
<p>通过同一个命令行接口提出检查建议，协助解读已保存工作空间中的发现项。</p>
</article>
</div>
<p class="model-handoff">如果 CI 检查阻止了发布，AI 智能体可以指出哪一项发现触发了规则。工程师可以离线打开同一个模型，核对原始证据后决定如何处理。</p>
<p><a href="#saved-web-demo">在离线演示中追溯一项发现的来源 →</a></p>
</div>
</section>

<section class="content-section">
<h2 id="workflow">从安全检查到报告</h2>
<div class="grid">
<article class="card">
<h3>设定检查范围</h3>
<p>选择已获授权的系统和检查项。执行策略规定哪些操作可以执行、哪些需要确认。</p>
</article>
<article class="card">
<h3>构建系统模型</h3>
<p>安全对象模型将资产、服务、端点和发现项与对应的原始观测结果及证据关联起来。</p>
</article>
<article class="card">
<h3>离线复核</h3>
<p>打开保存的工作空间，追溯发现项的原始依据，并导出报告，无需再次访问目标系统。</p>
</article>
</div>
</section>

<section class="content-section">
<h2 id="community">社区版 v0.4.0</h2>
<p>同一项发现可以有多个信息来源。在教学示例中，检测器将 Git 元数据暴露的严重性定为低（LOW）。CVSS 8.1/10 来自另一条虚构的 CVE 教学记录。离线报告列出每个评分的来源，并用 FuzzyRoutines 的五级尺度解读这条记录中的分数。</p>
<p>你可以核对选定的 CVE、CWE、CISA KEV 和 EPSS 记录的来源和数据版本，也可以复核 CycloneDX 1.6 软件物料清单、SARIF 2.1.0 报告或 RFC 5424 syslog 日志中受支持的记录。导入时会保留原文件，以便日后校验。</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337/releases">GitHub 版本与下载</a>
<a href="{{ '/guide/en/guided-assessment/' | relative_url }}">了解两项评分的来源（英文）</a>
</div>
</section>

<section class="content-section" id="development">
<h2 id="saved-web-demo">复核七份已保存的门户网站响应</h2>
<p>安装 1337 后，在尚无 <code>portal-review</code> 文件夹的目录中运行 <code>python -m fuzzy1337 demo saved-web portal-review --json</code>。演示离线读取随程序提供的模拟记录，涵盖重定向、登录表单、Cookie 和缓存设置。</p>
<p>打开 <code>portal-review/reports/overview.html</code>，即可从七项提示性发现中的任意一项追溯到输入记录。七份记录中有六份可以评估。另一份记录无法确定 Cookie 是否适用，因此结果保留为未知。CI 可以从 <code>scan-summary.json</code> 读取相同的统计结果。</p>
<p>演示会生成概览和模型报告。要比较两条重定向，请运行下面的命令：一条始终使用 HTTPS，另一条降级为 HTTP。对比命令会生成 <code>portal-review/reports/comparison.html</code>。将整个 <code>portal-review/</code> 目录交给同事，他们就能在阅读报告时核对两份原始记录。</p>
<pre><code>python -m fuzzy1337 response compare-posture portal-review/inputs/02.json portal-review/inputs/01.json --output-html portal-review/reports/comparison.html --json</code></pre>
<div class="links">
<a href="{{ '/guide/en/saved-web/' | relative_url }}">运行离线演示（英文）</a>
<a href="{{ '/guide/en/saved-web/' | relative_url }}#show-how-ci-can-compare-two-observations">比较两条重定向记录（英文）</a>
</div>
</section>

<section class="content-section">
<h2 id="use-cases">适用场景</h2>
<div class="grid">
<article class="card">
<h3>应用安全与渗透测试</h3>
<p>评估获准测试的服务，将开发人员复核问题所需的证据交给他们。</p>
</article>
<article class="card">
<h3>DevSecOps</h3>
<p>保留 CI 报告，随时查阅作出发布决策时依据的检查结果。</p>
</article>
<article class="card">
<h3>事件调查</h3>
<p>复核已保存的资料，将原始数据随工作空间一起交给其他分析人员。</p>
</article>
</div>
</section>

<section class="content-section">
<h2 id="roadmap">接下来的开发方向</h2>
<div class="architecture-grid">
<article class="architecture-card">
<h3>Web Scanner NG 与可达性分析</h3>
<p>扩展内置的 Web 应用和 API 检查，用图谱展示资产之间的可达性与潜在攻击路径，并追溯对应证据。</p>
</article>
<article class="architecture-card">
<h3>交互式分析</h3>
<p>提供多面板终端和 Web 界面，方便查看发现项、比较评估结果，并理解风险排序的依据。</p>
</article>
<article class="architecture-card">
<h3>事件调查与紫队协作</h3>
<p>在同一个工作空间中梳理事件时间线，并为分析人员和防御团队提供关联观测、检测结果与证据的视图。</p>
</article>
<article class="architecture-card">
<h3>工具集成与 AI</h3>
<p>继续扩展现有的 Python SDK 和 CI 集成，并计划通过 MCP 提供受策略控制的访问，让团队可以选择 AI 模型和服务商。</p>
</article>
</div>
<p><a href="https://github.com/Fuzzy-Technologies/1337/milestones">查看公开开发路线图 →</a></p>
</section>

<section class="content-section">
<h2 id="get-started">在本机试用 1337</h2>
<p>0.4.0 示例需要 CPython 3.13 或更高版本。安装前请在 <a href="https://pypi.org/project/1337/">PyPI</a> 上确认可用版本。如果已安装 0.3.0，请参阅<a href="https://fuzzy-technologies.com/manuals/1337/0.3.0/zh-cn/">0.3.0 使用手册</a>。</p>
<div class="links">
<a class="primary-action" href="{{ '/guide/zh-cn/quickstart/' | relative_url }}">中文快速入门</a>
<a href="{{ '/guide/en/agents/' | relative_url }}">AI 智能体指南（英文）</a>
<a href="{{ '/guide/en/ci/' | relative_url }}">CI 指南（英文）</a>
<a href="{{ '/guide/zh-cn/' | relative_url }}">使用手册</a>
<a href="{{ '/api/latest/zh-cn/' | relative_url }}">Python API 参考</a>
</div>
</section>

<section class="content-section">
<h2 id="project">开源社区核心</h2>
<p><a href="https://fuzzy-technologies.com/zh-cn/">Fuzzy Technologies</a> 公开开发 1337。社区版核心采用 Apache 2.0 许可。</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337">GitHub 源代码</a>
<a href="{{ '/guide/en/vision/' | relative_url }}">项目愿景（英文）</a>
<a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0">上一版本 · v0.3.0</a>
</div>
</section>

<footer class="site-footer">
<strong>1337 Security Workbench by <a href="https://fuzzy-technologies.com/">Fuzzy Technologies</a></strong>
</footer>
