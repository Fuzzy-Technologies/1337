# Справочник API 1337 { #1337-api-reference }

![1337 Security Workbench от Fuzzy Technologies](assets/images/1337-logo.png)

В справочнике описаны интерфейсы Python редакции Community. Перед разработкой
расширения проверьте статус стабильности нужного интерфейса в
[политике совместимости](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md).

Справочные сведения об API формируются статическим анализом пакета,
установленного из wheel в чистую среду. На страницах на русском и упрощённом
китайском английский текст явно помечен до утверждения актуального перевода.

## Откройте первый офлайн-отчёт { #try-the-release }

Установите проверенный wheel редакции Community в чистую среду с CPython 3.13
или новее. Настройка интерпретатора и установка описаны в
[кратком руководстве оператора](https://fuzzy-technologies.com/1337/guide/ru/quickstart/).
Запишите версию и выберите свободное имя каталога для результатов.

```sh
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Откройте в браузере файл `portal-review/reports/overview.html`. Демонстрация
читает семь встроенных синтетических входных записей. Шесть записей оценены,
результат по записи 5 остаётся неопределённым. В обзоре показаны семь
информационных находок (`Findings`). Выберите одну находку в разделе
**Findings** и сверьте номер входной записи и её хеш SHA-256 с файлом
`portal-review/scan-summary.json`.
[Руководство по демонстрации (на английском)](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md)
разбирает каждую входную запись.

Сохраните каталог `portal-review/` целиком, чтобы повторно открыть модель
вместе с доказательствами. Для повторного экспорта укажите новый файл.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

## Сопоставьте исходные оценки и наблюдения { #next-development-assessment }

[API пятиуровневой шкалы критичности](api/fuzzy1337.assessments.md) хранит
исходные оценки CVSS отдельно от степеней принадлежности к лингвистическим
уровням и риска для цели.
[Пошаговое руководство по оценке (на английском)](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/)
показывает находку, предлагаемую связь с данными Intel и офлайн-отчёт в HTML.

Если вы используете wheel из ветки разработки, сохраните точный проверенный
коммит Git и файл wheel. У нескольких сборок из ветки разработки может быть
одинаковая версия пакета.

## Создайте и повторно откройте рабочее пространство

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

with TemporaryDirectory(prefix="1337-demo-") as directory:
    store = LocalWorkspaceStore(Path(directory) / "workspace")
    initial = store.Create(WorkspaceConfiguration("Synthetic demo"), "synthetic-demo")
    store.Save(initial)
    print(store.Open().revision)
```

Пример выводит `1` и удаляет временное рабочее пространство. См.
[API рабочего пространства](api/fuzzy1337.workspace.md),
[API области проверки](api/fuzzy1337.scope.md),
[API модели](api/fuzzy1337.model.md) и
[API доказательств](api/fuzzy1337.evidence.md).
У этих интерфейсов статус Experimental. Для выполнения проверок требуются
полномочия, предусмотренные контрактами области проверки и политики.

## Правило покрытия { #coverage-rule }

Реестр покрытия API указывает для каждого модуля проекта справочную страницу
или документированное исключение. Поиск индексирует все документированные
модули. Сборка проверяет локальный MathJax на строчной формуле $x$ и
следующей формуле.

$$
x^2
$$

## Сайт продукта и языки справочника { #product-site-and-language-routes }

- [Обзор продукта](/1337/ru/)
- [English API reference](/1337/api/latest/en/)
- [Русский](/1337/api/latest/ru/)
- [简体中文](/1337/api/latest/zh-cn/)
