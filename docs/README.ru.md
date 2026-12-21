# 1337 Security Workbench

[English](../README.md) · **Русский**

![1337 Security Workbench от Fuzzy Technologies](https://fuzzy-technologies.com/1337/static/images/1337-logo.png)

[Сайт продукта](https://fuzzy-technologies.com/1337/ru/) · [Быстрый старт](https://fuzzy-technologies.com/1337/guide/ru/quickstart/) · [Руководство по эксплуатации](https://fuzzy-technologies.com/1337/guide/ru/) · [Актуальный справочник по Python API (содержимое на английском)](https://fuzzy-technologies.com/1337/api/latest/ru/) · [Версии документации](#версии-документации) · [Описание и файлы актуального выпуска (EN)](https://github.com/Fuzzy-Technologies/1337/releases/latest)

1337 — локальная среда для оценки защищённости и расследований. Специалисты по ИБ, ИИ-агенты и пайплайны CI/CD могут начать с сохранённых находок и проверить, какие данные их подтверждают. Передайте папку с результатами целиком, чтобы коллега мог сверить записи и заново сформировать отчёт без сети.

## Откройте первый отчёт

Создайте отдельное окружение с **CPython 3.13 или новее**. Перейдите в каталог, где ещё нет папки `portal-review`. Команда проверки версии должна вывести `1337 0.4.0`. После установки демо работает без сети и использует записи из комплекта. [Инструкция для Windows, PyCharm, Linux и macOS](https://fuzzy-technologies.com/1337/guide/ru/quickstart/) · [Пакет на PyPI](https://pypi.org/project/1337/0.4.0/)

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Откройте в браузере **`portal-review/reports/overview.html`**. В комплекте семь записей с примерами перенаправлений, форм входа, cookie и настроек кеширования. Шесть записей удалось оценить. В записи № 5 недостаточно данных, чтобы установить, применима ли cookie. Выберите любую из **семи информационных находок** и сверьте номер исходной записи и её SHA-256. [Разбор семи примеров](../guide/ru/saved-web/index.md)

## GitHub Actions

[1337 Repository Quality](https://github.com/Fuzzy-Technologies/1337-action/blob/v1.0.0/README.md)
проверяет синтаксис Python, выравнивание таблиц Markdown и объявление лицензии
в корневом `pyproject.toml`. Сохраните [проверенный пример](https://github.com/Fuzzy-Technologies/1337-action/actions/runs/50903502622)
в `.github/workflows/1337-quality.yml` и укажите разрешённый идентификатор SPDX.

```yaml
name: 1337 Repository Quality
on: [pull_request]

permissions:
  contents: read

jobs:
  quality:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: Fuzzy-Technologies/1337-action@v1
        id: quality
        with:
          version: '0.4.164'
          allowed-license: 'Apache-2.0'
```

Скачайте артефакт на вкладке **Actions**. HTML-отчёт работает без интернета.
Для автоматической обработки доступны SARIF 2.1.0 и JSON. Для фиксации версии
укажите `@v1.0.0`. Параметр `0.4.164` обозначает версию исходников
проверок качества. У экшна и пакета Python свои версии. Поиск уязвимостей в
эти проверки не входит.

## Что можно сделать с результатом

- **Сравнить два наблюдения.** Один редирект остаётся на HTTPS, второй ведёт на HTTP. В HTML видно различие, а из JSON можно получить его описание и хеши обеих записей. [Сравнение сохранённых ответов](../guide/ru/saved-responses/index.md)
- **Разобраться, откуда взялась оценка.** Добавьте отдельную учебную запись CVE и проверьте её **базовую оценку CVSS 3.1 — 8,1**. Семь исходных находок сохранят свой информационный уровень. Для выбранных записей CVE, CWE, CISA KEV и EPSS также можно проверить издателя и версию каталога. [Пример с учебной CVE](../guide/ru/guided-assessment/index.md) · [Источники данных](../guide/ru/intelligence/index.md)
- **Проследить историю находки.** Повторные наблюдения по тому же объекту, проверке и месту могут объединяться в одну находку. Для каждого сохраняются источник и доказательства. У связей со стандартами есть версия, обоснование и статус проверки. [Идентификация находок](../guide/ru/findings/index.md) · [Связи со стандартами](../guide/ru/standards/index.md)
- **Передать отчёт коллеге или в CI.** Скопируйте папку `portal-review/` целиком. В копии можно открыть рабочее пространство и выгрузить ту же модель в HTML, JSON, SARIF или JUnit. Для каждой выгрузки указывайте новое имя файла. [Форматы отчётов](../guide/ru/reports/index.md)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

[Работа с ИИ-помощником](https://fuzzy-technologies.com/1337/guide/ru/agents/) · [Проверка в CI](https://fuzzy-technologies.com/1337/guide/ru/ci/) · [Замысел проекта](../guide/ru/vision/index.md) · [План разработки](https://github.com/Fuzzy-Technologies/1337/milestones)

## Версии документации

- **0.4.0** · [Руководство по эксплуатации](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/guide/ru/index.md) · [Справочник по Python API (EN)](https://fuzzy-technologies.com/1337/api/0.4.0/ru/) · [Документация в теге v0.4.0 (EN)](https://github.com/Fuzzy-Technologies/1337/tree/v0.4.0/docs)
- **0.3.0** · [Руководство по эксплуатации](https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/) · [Справочник по Python API (EN)](https://fuzzy-technologies.com/1337/api/0.3.0/ru/) · [Описание выпуска (EN)](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0)

[Совместимость (EN)](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/COMPATIBILITY.md) · [Политика безопасности (EN)](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/SECURITY.md) · [Лицензия Apache 2.0](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/LICENSE)
