---
layout: default
lang: ru
utility_label: Справочник API и оформление
light_label: Светлая тема
title: 1337 Security Workbench
description: Открытая рабочая среда для задач информационной безопасности от Fuzzy Technologies. Запускайте согласованные проверки, сохраняйте доказательства и разбирайте результаты офлайн.
---

<header class="site-header">
<h1 class="site-title">1337 Security Workbench</h1>
<nav class="top-actions" aria-label="Навигация по сайту">
<div class="language-switch" aria-label="Язык">
<a class="lang-button" href="{{ '/' | relative_url }}">EN</a>
<a class="lang-button active" href="{{ '/ru/' | relative_url }}" aria-current="page">RU</a>
<a class="lang-button" href="{{ '/zh-cn/' | relative_url }}">简中</a>
</div>
<a class="brand-button" href="https://fuzzy-technologies.com/ru/">Fuzzy Technologies ↗</a>
</nav>
</header>

<section class="hero hero-grid" aria-labelledby="intro">
<div class="hero-secondary">
<p class="eyebrow">Открытая рабочая среда для ИБ</p>
<h2 class="hero-hook" id="intro">Проверяйте системы.<br><strong>Сохраняйте доказательства.</strong></h2>
<p>1337 собирает согласованные проверки, их результаты и исходные доказательства в одном локальном рабочем пространстве. К результатам можно вернуться, проверить, на чём основан каждый вывод, и передать отчёт коллегам, даже если проверенная система уже недоступна.</p>
<div class="links hero-actions">
<a class="primary-action" href="{{ '/guide/0.4.0/ru/quickstart/' | relative_url }}">Попробовать офлайн-демо</a>
<a href="#roadmap">Планы развития</a>
</div>
</div>
<figure class="hero-primary">
<img class="hero-image" src="{{ '/static/images/1337-logo.png' | relative_url }}" alt="Мария за рабочим столом 1337, иллюстрация проекта" width="1774" height="887" decoding="async" fetchpriority="high" />
</figure>
</section>

<section class="content-section">
<h2 id="ai-agents">Одна модель для инженера, CI и ИИ-агента</h2>
<div class="model-panel">
<div class="model-summary">
<h3>Модель объектов ИБ</h3>
<p>Встроенные проверки строят карту активов, сервисов и конечных точек. Последующие проверки и подключаемые инструменты обогащают модель наблюдениями и находками. 1337 связывает каждую находку с затронутыми объектами и исходными доказательствами.</p>
</div>
<div class="grid model-roles">
<article class="card">
<h3>Инженер</h3>
<p>Задаёт область проверки, утверждает план и сверяет выводы с доказательствами.</p>
</article>
<article class="card">
<h3>CI</h3>
<p>Запускает согласованные проверки, оценивает результаты по заданным правилам и сохраняет рабочее пространство как артефакт сборки.</p>
</article>
<article class="card">
<h3>ИИ-агент</h3>
<p>Через тот же CLI предлагает проверки и помогает разобраться с находками в сохранённом рабочем пространстве.</p>
</article>
</div>
<p class="model-handoff">Если проверка в CI блокирует выпуск, ИИ-агент может показать, из-за какой находки сработало правило. Инженер открывает ту же модель офлайн, проверяет первоисточник и решает, что делать дальше.</p>
<p><a href="#saved-web-demo">Проследить находку до источника в офлайн-демо →</a></p>
</div>
</section>

<section class="content-section">
<h2 id="workflow">От проверки к отчёту</h2>
<div class="grid">
<article class="card">
<h3>Задайте область проверки</h3>
<p>Выберите системы и проверки, на которые у вас есть разрешение. Политика определяет допустимые действия и где нужно подтверждение.</p>
</article>
<article class="card">
<h3>Соберите картину системы</h3>
<p>Модель объектов ИБ связывает активы, сервисы, конечные точки и обнаруженные проблемы с исходными наблюдениями и доказательствами.</p>
</article>
<article class="card">
<h3>Разберите результаты офлайн</h3>
<p>Откройте сохранённое рабочее пространство, проследите вывод до первоисточника и выгрузите отчёт без повторного обращения к системе.</p>
</article>
</div>
</section>

<section class="content-section">
<h2 id="community">Community v0.4.0</h2>
<p>Разбирайте результаты сохранённых оценок в HTML-отчёте офлайн. Проследите находку до исходных доказательств, проверьте источник оценки CVSS и передайте сохранённое рабочее пространство коллеге. Те же результаты можно выгрузить в HTML, JSON, SARIF или JUnit.</p>
<p><a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0">Описание выпуска и файлы для скачивания →</a></p>
</section>

<section class="content-section">
<h2 id="development">Что нового в ветке develop</h2>
<p>В сборках из ветки develop расширены встроенные веб-проверки и добавлен офлайн-импорт перечней компонентов в формате CycloneDX (SBOM), отчётов SARIF и журналов syslog. Первые инструменты анализа графа позволяют исследовать отдельные пути и сравнивать их состояние по сохранённым данным.</p>
<p><a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/CHANGELOG.md">История изменений develop →</a></p>
<h3 id="saved-web-demo">Разбор сохранённых ответов портала</h3>
<p>Демо из 0.4.0 разбирает семь синтетических примеров с перенаправлениями, формами входа, cookie и настройками кеширования. Откройте <code>reports/overview.html</code> и проследите находку до исходной записи. В одном случае данных недостаточно, чтобы определить, применима ли cookie, поэтому результат проверки остаётся неизвестным. ИИ-помощник может сослаться на ту же запись в JSON-отчёте, а CI — сверить число результатов в <code>scan-summary.json</code>.</p>
<p>В примере сравнения исходное перенаправление сохраняет HTTPS, а новое ведёт на HTTP. Откройте <code>reports/comparison.html</code>, чтобы увидеть оба варианта рядом. CI может прочитать тот же результат и контрольные суммы входных файлов в формате JSON.</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md">Как запустить демо (ветка develop, на английском)</a>
<a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md#show-how-ci-can-compare-two-observations">Сравнить два перенаправления (ветка develop, на английском)</a>
</div>
</section>

<section class="content-section">
<h2 id="use-cases">Для каких задач нужен 1337</h2>
<div class="grid">
<article class="card">
<h3>AppSec и пентест</h3>
<p>Проверьте согласованный сервис и передайте разработчикам доказательства по обнаруженной проблеме.</p>
</article>
<article class="card">
<h3>DevSecOps</h3>
<p>Сохраняйте отчёты из CI и возвращайтесь к результатам, на которых основано решение о выпуске.</p>
</article>
<article class="card">
<h3>Расследование инцидентов</h3>
<p>Разбирайте сохранённые артефакты и передавайте их вместе с первоисточниками другому аналитику.</p>
</article>
</div>
</section>

<section class="content-section">
<h2 id="roadmap">Что строим дальше</h2>
<div class="architecture-grid">
<article class="architecture-card">
<h3>Web Scanner NG и граф достижимости</h3>
<p>Расширяем собственные проверки веб-приложений и API. В графе можно будет увидеть, какие активы достижимы, какие пути атаки возможны и на каких данных основаны выводы.</p>
</article>
<article class="architecture-card">
<h3>Интерактивный анализ</h3>
<p>Многопанельный терминальный интерфейс и веб-интерфейс для разбора находок, сравнения результатов проверок и объяснения приоритетов риска.</p>
</article>
<article class="architecture-card">
<h3>Расследования и Purple Team</h3>
<p>Хронология инцидентов и рабочие представления для аналитиков и команд защиты, в которых видна связь наблюдений, срабатываний и доказательств.</p>
</article>
<article class="architecture-card">
<h3>Интеграции и ИИ</h3>
<p>API, SDK, интеграции с CI и доступ к 1337 через MCP с контролем по политикам и свободой выбора ИИ-модели и поставщика.</p>
</article>
</div>
<p><a href="https://github.com/Fuzzy-Technologies/1337/milestones">Открытый план разработки →</a></p>
</section>

<section class="content-section">
<h2 id="get-started">Попробуйте 1337 на своём компьютере</h2>
<p>Быстрый старт для 0.4.0 поможет запустить офлайн-демо, открыть первый отчёт и передать коллеге сохранённое рабочее пространство.</p>
<div class="links">
<a class="primary-action" href="{{ '/guide/0.4.0/ru/quickstart/' | relative_url }}">Быстрый старт</a>
<a href="{{ '/guide/0.4.0/ru/' | relative_url }}">Руководство по эксплуатации</a>
<a href="{{ '/guide/0.4.0/ru/agents/' | relative_url }}">Для ИИ-агентов</a>
<a href="{{ '/guide/0.4.0/ru/ci/' | relative_url }}">Для CI</a>
<a href="{{ '/api/latest/ru/' | relative_url }}">Актуальный справочник по Python API (содержимое на английском)</a>
<a href="{{ '/versions/ru/' | relative_url }}">Версии документации</a>
</div>
<p>Если у вас установлена версия 0.3.0, обратитесь к <a href="https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/">руководству по эксплуатации 0.3.0</a> или <a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0">описанию выпуска 0.3.0</a>.</p>
</section>

<section class="content-section">
<h2 id="project">Открытое ядро Community</h2>
<p><a href="https://fuzzy-technologies.com/ru/">Fuzzy Technologies</a> разрабатывает 1337 открыто. Ядро Community распространяется по лицензии Apache 2.0.</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337">Код на GitHub</a>
<a href="https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/VISION.md">Видение проекта</a>
</div>
</section>

<footer class="site-footer">
<strong>1337 Security Workbench by <a href="https://fuzzy-technologies.com/">Fuzzy Technologies</a></strong>
</footer>
