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
<p>1337 将经过授权的检查、发现项和原始证据保存在同一个本地工作空间。即使目标系统已离线，你也可以重新打开结果、核对每项发现的依据，并与同事分享报告。</p>
<div class="links hero-actions">
<a class="primary-action" href="{{ '/guide/0.4.0/zh-cn/quickstart/' | relative_url }}">试用离线演示</a>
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
<p>打开离线 HTML 报告，复核已保存的评估结果。你可以从发现项追溯到原始证据，核对 CVSS 评分的来源，并将保存好的工作空间交给同事复核。同一份结果可导出为 HTML、JSON、SARIF 或 JUnit 格式。</p>
<p><a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0">发布说明与下载 →</a></p>
</section>

<section class="content-section">
<h2 id="development">开发进展</h2>
<p>开发分支扩展了内置 Web 检查，能够离线导入 CycloneDX 软件物料清单（SBOM）、SARIF 报告和 syslog 日志，并可基于已保存的工作空间分析选定路径、比较其状态。</p>
<p><a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/CHANGELOG.md">查看 develop 分支更新记录 →</a></p>
<h3 id="saved-web-demo">复核已保存的门户响应</h3>
<p>0.4.0 的演示读取七份模拟数据，涵盖重定向、登录表单、Cookie 和缓存设置。打开 <code>reports/overview.html</code> 即可从一项发现追溯到对应的输入记录。其中一项 Cookie 检查的结果为未知，因为现有记录不足以判断该 Cookie 是否适用。AI 助手可以在 JSON 报告中引用同一条记录，CI 则可以核对 <code>scan-summary.json</code> 中的统计数据。</p>
<p>比较示例中的基准记录始终使用 HTTPS，待比较的记录则从 HTTPS 重定向到 HTTP。打开 <code>reports/comparison.html</code> 即可并排查看两条记录。CI 可以从 JSON 中读取相同的比较结果和两个输入文件的摘要。</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md">运行已保存响应的演示（develop 分支，英文）</a>
<a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md#show-how-ci-can-compare-two-observations">比较两条重定向记录（develop 分支，英文）</a>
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
<p>提供 API、SDK、CI 集成和受策略约束的 MCP 接入，支持自主选择 AI 模型及服务提供商。</p>
</article>
</div>
<p><a href="https://github.com/Fuzzy-Technologies/1337/milestones">查看公开开发路线图 →</a></p>
</section>

<section class="content-section">
<h2 id="get-started">在本机试用 1337</h2>
<p>按 0.4.0 快速入门指南运行离线演示，打开第一份报告，并将保存好的工作空间交给同事。</p>
<div class="links">
<a class="primary-action" href="{{ '/guide/0.4.0/zh-cn/quickstart/' | relative_url }}">快速入门</a>
<a href="{{ '/guide/0.4.0/zh-cn/' | relative_url }}">使用指南</a>
<a href="{{ '/guide/0.4.0/zh-cn/agents/' | relative_url }}">AI 智能体指南</a>
<a href="{{ '/guide/0.4.0/zh-cn/ci/' | relative_url }}">CI 指南</a>
<a href="{{ '/api/latest/zh-cn/' | relative_url }}">最新 Python API 参考（英文内容）</a>
<a href="{{ '/versions/zh-cn/' | relative_url }}">文档版本</a>
</div>
<p>如果已安装 0.3.0，请查阅 <a href="https://fuzzy-technologies.com/manuals/1337/0.3.0/zh-cn/">0.3.0 使用手册</a>或 <a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0">0.3.0 发布说明</a>。</p>
</section>

<section class="content-section">
<h2 id="project">开源社区核心</h2>
<p><a href="https://fuzzy-technologies.com/zh-cn/">Fuzzy Technologies</a> 公开开发 1337。社区版核心采用 Apache 2.0 许可。</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337">GitHub 源代码</a>
<a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/VISION.md">项目愿景</a>
</div>
</section>

<footer class="site-footer">
<strong>1337 Security Workbench by <a href="https://fuzzy-technologies.com/">Fuzzy Technologies</a></strong>
</footer>
