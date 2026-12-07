# 1337 M4 · проверка документации #598

Кандидат `da6418adb6f33e017a6db02e6807c32fe706d849` основан на `fd0472a3280de5865f5af71f4b1076beb60f2428`. Английские исходники, подписи API и правила утверждения сохранены. 10 страниц и 185 описаний подготовлены к редакционной и технической вычитке. В архиве находятся параллельные тексты `review-en-ru.html`, сверка исходников `source-pairs.json` и патч для указанной базы. [Архив первой сборки](m4-598-documentation-review.zip) · [Итоговый кандидат](README-combined-ru.md)

## Проверенный результат

- Штатная сборка установила свежий wheel. Два запуска строгого MkDocs дали совпадающие байты. В каждом языке 213 HTML-страниц и 260 файлов. Импорт `fuzzy1337` при построении справочника исключён. [Квитанция сборки](build-receipt.json)
- Страница продукта собрана GitHub Pages Gem 232 из официального OCI-образа действия `jekyll-build-pages` с Ruby 3.3.4. Компоновщик проверил обе локали и оба оригинальных архива. В общем дереве 1 338 HTML и 250 359 внутренних ссылок. Проверены контрольные суммы всех файлов двух сохранённых API-версий.
- В реальном Chromium 158.0.8127.107 открылись 18 важных локальных маршрутов с правильным атрибутом языка. Поиск по `LocalWorkspaceStore.Open` нашёл ожидаемый модуль в обеих локалях. В русской версии есть явные пометки об английском содержимом, ожидающем вычитки. Chromium построил по два MathJax SVG на каждой главной странице. В архиве есть `browser.json` и `formula.json`.
- В примере `LocalWorkspaceStore` из обеих локалей точный установленный wheel вывел `1`. Офлайн-пример обработал семь сохранённых источников согласно руководству, сохранил неизвестный статус записи 5 и семь наблюдений, затем открыл перенесённое рабочее пространство и экспортировал совпадающий с квитанцией JSON. Перехватчик вызовов сокетов исключал сетевой доступ. В архиве есть квитанция `installed-doc-smoke.json`.
- 608 тестов прошли сразу. 16 проверок требовали отдельный lock документации и прошли в повторном прогоне после его установки. В архиве сохранены оба JUnit, `first-tests.xml` и `remaining-tests.xml`.

## Воспроизведение

```sh
python3.13 tools/locale_documentation.py validate
python3.13 tools/build_api_reference.py --release-locales
uv sync --locked --extra dev
uv pip install --python .venv/bin/python --require-hashes -r docs/requirements-api.lock
.venv/bin/python -m pytest -q -n 2 --dist loadscope --no-cov tests/unit/test_locale_documentation.py tests/unit/test_api_reference.py tests/unit/test_product_site_preparation.py tests/unit/test_compose_documentation.py tests/unit/test_documentation_render.py tests/unit/test_documentation_publication_policy.py tests/unit/test_documentation_custody.py
```

Для общего дерева скачайте и проверьте два оригинальных архива с шагами из `download-archives.py`. `tools/prepare_product_site.py --output _build/product-source --local-api-version 0.3.0 --local-api-version 0.4.0` подготовит проект. Соберите его официальным `github-pages build --source _build/product-source --destination _build/product-site` из GitHub Pages Gem 232, `JEKYLL_ENV=production`. В архиве сохранён скрипт получения Ruby и gems из точного образа действия GitHub.

Передайте компоновщику `_build/product-site`, `_build/api-reference` и обе пары `--retained-api-archive` и `--retained-api-sha256` из квитанции. Используйте `--require-published-archives --base-path /1337 --revision da6418adb6f33e017a6db02e6807c32fe706d849`. Для браузерной проверки укажите собранный каталог как `_build/pages/candidate` и браузер в скрипте `local-browser.py`. `tools/verify_documentation_render.py --browser PATH_TO_CHROMIUM` проверяет формулы отдельно.

## До публичной приёмки

На текущем кандидате `validate-release` вернул 1. Из 3 466 технических единиц 2 814 ещё не переведены (166 страниц, 2 648 описаний), 652 ожидают редакционного и технического утверждения (62 страницы, 590 описаний). Для утверждения нужны ответственные рецензенты, время и SHA-256 исходника и точных утверждённых байтов перевода. Кандидат не содержит отметок об утверждении. Метаданные development wheel пока указывают 0.3.0, поэтому попытка собрать неизменяемый снимок 0.5.0 завершилась предусмотренным отказом до рендера. [Матрица локализации](locale-inventory.json)

Обе карточки компании открывают правильные языковые страницы. Из 18 запрошенных публичных маршрутов 5 вернули 404. Это два индекса версий, архивные руководства 0.4.0 на обоих языках и русское сохранённое демо. Последний успешный Pages deployment 1 декабря собран из `05661f1`, где исходники этих маршрутов отсутствуют. Все пять отвечают 200 в локальной сборке. Прямую проверку нужно повторить на опубликованной версии. Оригинальные архивы 0.3.0 и 0.4.0 сохранены с исходным составом локалей. Сверка карточек `company-card.json` находится в архиве. [Публичные маршруты и ревизия Pages](publication.json)
