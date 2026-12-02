# 1337 Security Workbench

[English](../README.md) · **Русский** · [简体中文](README.zh-cn.md)

![1337 Security Workbench от Fuzzy Technologies](https://fuzzy-technologies.com/1337/static/images/1337-logo.png)

[Сайт продукта](https://fuzzy-technologies.com/1337/ru/) · [Быстрый старт для 0.4.0](https://fuzzy-technologies.com/1337/guide/ru/quickstart/) · [Руководство по эксплуатации 0.4.0](https://fuzzy-technologies.com/1337/guide/ru/) · [Актуальный справочник по Python API (содержимое на английском)](https://fuzzy-technologies.com/1337/api/latest/ru/) · [Версии документации](#версии-документации) · [Описание и файлы выпуска (EN)](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0)

1337 — локальная среда для оценки защищённости и расследований. Специалисты по ИБ, ИИ-агенты и пайплайны CI/CD могут начать с сохранённых находок и проверить, какие данные их подтверждают. Передайте папку с результатами целиком, чтобы коллега мог сверить записи и заново сформировать отчёт без сети.

## Откройте первый отчёт

Создайте отдельное окружение с **CPython 3.13 или новее**. Перейдите в каталог, где ещё нет папки `portal-review`. Команда проверки версии должна вывести `1337 0.4.0`. После установки демо работает без сети и использует записи из комплекта. [Инструкция для Windows, PyCharm, Linux и macOS](https://fuzzy-technologies.com/1337/guide/ru/quickstart/) · [Пакет на PyPI](https://pypi.org/project/1337/0.4.0/)

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Откройте в браузере **`portal-review/reports/overview.html`**. В комплекте семь записей с примерами перенаправлений, форм входа, cookie и настроек кеширования. Шесть записей удалось оценить. В записи № 5 недостаточно данных, чтобы установить, применима ли cookie. Выберите любую из **семи информационных находок** и сверьте номер исходной записи и её SHA-256. [Разбор семи примеров (EN)](https://fuzzy-technologies.com/1337/guide/en/saved-web/)

## Что можно сделать с результатом

- **Сравнить два наблюдения.** Один редирект остаётся на HTTPS, второй ведёт на HTTP. В HTML видно различие, а из JSON можно получить его описание и хеши обеих записей. [Сравнение сохранённых ответов (EN)](https://fuzzy-technologies.com/1337/guide/en/saved-responses/)
- **Разобраться, откуда взялась оценка.** Добавьте отдельную учебную запись CVE и проверьте её **базовую оценку CVSS 3.1 — 8,1**. Семь исходных находок сохранят свой информационный уровень. Для выбранных записей CVE, CWE, CISA KEV и EPSS также можно проверить издателя и версию каталога. [Пример с учебной CVE (EN)](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [Источники данных (EN)](https://fuzzy-technologies.com/1337/guide/en/intelligence/)
- **Проследить историю находки.** Повторные наблюдения по тому же объекту, проверке и месту могут объединяться в одну находку. Для каждого сохраняются источник и доказательства. У связей со стандартами есть версия, обоснование и статус проверки. [Идентификация находок (EN)](https://fuzzy-technologies.com/1337/guide/en/findings/) · [Связи со стандартами (EN)](https://fuzzy-technologies.com/1337/guide/en/standards/)
- **Передать отчёт коллеге или в CI.** Скопируйте папку `portal-review/` целиком. В копии можно открыть рабочее пространство и выгрузить ту же модель в HTML, JSON, SARIF или JUnit. Для каждой выгрузки указывайте новое имя файла. [Форматы отчётов (EN)](https://fuzzy-technologies.com/1337/guide/en/reports/)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

[Работа с ИИ-помощником](https://fuzzy-technologies.com/1337/guide/ru/agents/) · [Проверка в CI](https://fuzzy-technologies.com/1337/guide/ru/ci/) · [Замысел проекта (EN)](https://fuzzy-technologies.com/1337/guide/en/vision/) · [План разработки](https://github.com/Fuzzy-Technologies/1337/milestones)

## Версии документации

- **0.4.0** · [Руководство по эксплуатации](https://fuzzy-technologies.com/1337/guide/ru/) · [Справочник по Python API (EN)](https://fuzzy-technologies.com/1337/api/0.4.0/ru/) · [Документация в теге v0.4.0 (EN)](https://github.com/Fuzzy-Technologies/1337/tree/v0.4.0/docs)
- **0.3.0** · [Руководство по эксплуатации](https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/) · [Справочник по Python API (EN)](https://fuzzy-technologies.com/1337/api/0.3.0/ru/) · [Описание выпуска (EN)](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0)

[Совместимость (EN)](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/COMPATIBILITY.md) · [Политика безопасности (EN)](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/SECURITY.md) · [Лицензия Apache 2.0](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/LICENSE)
