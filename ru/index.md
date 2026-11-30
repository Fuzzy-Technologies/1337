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
<p>1337 — открытая рабочая среда для пентеста и расследования инцидентов. Инженер может проследить находку до исходных данных, поручить ИИ-помощнику разобрать ту же запись и передать коллеге отчёт вместе с доказательствами.</p>
<div class="links hero-actions">
<a class="primary-action" href="#get-started">Попробовать офлайн-демо</a>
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
<p>У одной находки может быть несколько источников сведений. В учебном примере детектор присваивает находке об открытых метаданных Git низкую серьёзность (LOW). Балл CVSS 8.1/10 взят из отдельной вымышленной записи CVE. Офлайн-отчёт показывает источник каждой оценки и интерпретацию балла по пятиуровневой шкале FuzzyRoutines.</p>
<p>Для выбранных записей CVE, CWE, CISA KEV и EPSS можно сверить источник и версию каталога. Можно также разобрать поддерживаемые записи из перечня компонентов CycloneDX 1.6, отчёта SARIF 2.1.0 или журнала syslog в формате RFC 5424. При импорте сохраняется исходный файл для последующей сверки.</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337/releases">Выпуски и файлы на GitHub</a>
<a href="{{ '/guide/en/guided-assessment/' | relative_url }}">Откуда взялись две оценки (EN)</a>
</div>
</section>

<section class="content-section" id="development">
<h2 id="saved-web-demo">Разберите семь сохранённых ответов портала</h2>
<p>После установки 1337 выполните <code>python -m fuzzy1337 demo saved-web portal-review --json</code> в каталоге, где ещё нет папки <code>portal-review</code>. Демо читает подготовленные примеры с перенаправлениями, формами входа, cookie и настройками кеширования. Всё работает офлайн.</p>
<p>Откройте <code>portal-review/reports/overview.html</code>, чтобы проследить любую из семи информационных находок до исходной записи. Шесть примеров удалось оценить. В одном случае данных недостаточно, чтобы определить, применима ли cookie, и результат помечен как неизвестный. CI может сверить те же числа в <code>scan-summary.json</code>.</p>
<p>Демо создаёт обзор и отчёт по модели. Чтобы сопоставить два перенаправления, выполните команду ниже: в одном ответе сохраняется HTTPS, другой переводит на HTTP. Команда запишет <code>portal-review/reports/comparison.html</code>. Передайте коллеге папку <code>portal-review/</code> целиком, чтобы вместе с отчётом у него были исходные записи.</p>
<pre><code>python -m fuzzy1337 response compare-posture portal-review/inputs/02.json portal-review/inputs/01.json --output-html portal-review/reports/comparison.html --json</code></pre>
<div class="links">
<a href="{{ '/guide/en/saved-web/' | relative_url }}">Запустить офлайн-демо (EN)</a>
<a href="{{ '/guide/en/saved-web/' | relative_url }}#show-how-ci-can-compare-two-observations">Сравнить перенаправления (EN)</a>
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
<p>Расширяем Python SDK и интеграции с CI. В планах — доступ через MCP с контролем разрешений и возможностью выбрать ИИ-модель и её поставщика.</p>
</article>
</div>
<p><a href="https://github.com/Fuzzy-Technologies/1337/milestones">Открытый план разработки →</a></p>
</section>

<section class="content-section">
<h2 id="get-started">Попробуйте 1337 на своём компьютере</h2>
<p>Для примеров 0.4.0 нужен CPython 3.13 или новее. Перед установкой сверьте номер версии на <a href="https://pypi.org/project/1337/">PyPI</a>. Если у вас установлена 0.3.0, откройте <a href="https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/">руководство для 0.3.0</a>.</p>
<div class="links">
<a class="primary-action" href="{{ '/guide/ru/quickstart/' | relative_url }}">Быстрый старт на русском</a>
<a href="{{ '/guide/en/agents/' | relative_url }}">Для ИИ-агентов (EN)</a>
<a href="{{ '/guide/en/ci/' | relative_url }}">Для CI (EN)</a>
<a href="{{ '/guide/ru/' | relative_url }}">Руководство по эксплуатации</a>
<a href="{{ '/api/latest/ru/' | relative_url }}">Справочник Python API</a>
</div>
</section>

<section class="content-section">
<h2 id="project">Открытое ядро Community</h2>
<p><a href="https://fuzzy-technologies.com/ru/">Fuzzy Technologies</a> разрабатывает 1337 открыто. Ядро Community распространяется по лицензии Apache 2.0.</p>
<div class="links">
<a href="https://github.com/Fuzzy-Technologies/1337">Код на GitHub</a>
<a href="{{ '/guide/en/vision/' | relative_url }}">Видение проекта (EN)</a>
<a href="https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0">Предыдущий выпуск · v0.3.0</a>
</div>
</section>

<footer class="site-footer">
<strong>1337 Security Workbench by <a href="https://fuzzy-technologies.com/">Fuzzy Technologies</a></strong>
</footer>
