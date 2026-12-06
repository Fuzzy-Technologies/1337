<a id="1337-python-api-reference"></a>

# Справочник API 1337 { #1337-api-reference }

![1337 Security Workbench от Fuzzy Technologies](assets/images/1337-logo.png)

Интерфейсы Python редакции Community позволяют повторно открывать рабочие
пространства, прослеживать связь находок с сохранёнными доказательствами и
экспортировать офлайн-отчёты для коллег или заданий CI.

## Создайте и повторно откройте рабочее пространство { #create-and-reopen-a-workspace }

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

Пример выводит `1` и удаляет временное рабочее пространство.

## Выберите интерфейс { #choose-an-interface }

| Задача                                        | Что импортировать                                                                                                                                                                                                |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Открыть сохранённое рабочее пространство      | [`LocalWorkspaceStore`](api/fuzzy1337.workspace.md#fuzzy1337.workspace.LocalWorkspaceStore.Open) из `fuzzy1337.workspace`.                                                                                       |
| Прочитать манифест доказательства             | [`LocalEvidenceStore.ReadManifest`](api/fuzzy1337.evidence.md#fuzzy1337.evidence.LocalEvidenceStore.ReadManifest) из `fuzzy1337.evidence`.                                                                       |
| Проверить доказательства, связанные с отчётом | [`ReportSnapshot`](api/fuzzy1337.reporting.md#fuzzy1337.reporting.ReportSnapshot) и [`VerifyReportEvidence`](api/fuzzy1337.reporting.md#fuzzy1337.reporting.VerifyReportEvidence) из `fuzzy1337.reporting`.      |
| Просмотреть находки                           | [`LocalModelStore`](api/fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open) из `fuzzy1337.model` и [`Findings`](api/fuzzy1337.findings.md#fuzzy1337.findings.Findings) из `fuzzy1337.findings`.             |
| Экспортировать офлайн-отчёт                   | [`RenderHtml`](api/fuzzy1337.report_formats.md#fuzzy1337.report_formats.RenderHtml) или [`SerializeJson`](api/fuzzy1337.report_formats.md#fuzzy1337.report_formats.SerializeJson) из `fuzzy1337.report_formats`. |

У этих интерфейсов статус Experimental. Перед разработкой расширения проверьте
статус стабильности нужного интерфейса в
[политике совместимости](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md).
Для проверок с обращением к цели требуются полномочия, определённые в
[API области проверки](api/fuzzy1337.scope.md) и контрактах политики.

<a id="start-with-a-saved-report"></a>

## Откройте первый офлайн-отчёт { #try-the-release }

Установите проверенный wheel редакции Community в чистую среду с CPython 3.13
или новее по разделу об установке в
[кратком руководстве оператора](/1337/guide/ru/quickstart/).
Активируйте эту среду, чтобы выполнять команды в приведённом виде.
Если используете интерпретатор из руководства напрямую, замените `python`
в каждой команде на `.venv-demo/bin/python` в Linux и macOS или на
`.\.venv-demo\Scripts\python.exe` в PowerShell. Запускайте команды из каталога,
в котором имя `portal-review` свободно.

```sh
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

Откройте в браузере файл `portal-review/reports/overview.html`. Пример читает
семь встроенных синтетических записей и оценивает шесть из них. Результат по
записи 5 остаётся неизвестным. В обзоре показаны семь информационных находок
(`Findings`). В разделе **Findings** выберите находку и
запишите номер её входной записи. В разделе **Evidence** раскройте
**Technical evidence** и найдите эту запись в списке **Saved input SHA-256**.
Сверьте номер и хеш SHA-256 с данными в `portal-review/scan-summary.json`.
[Руководство по демонстрации](/1337/guide/ru/saved-web/)
разбирает каждую входную запись.

Чтобы передать результаты, скопируйте каталог `portal-review/` целиком.
Из родительского каталога копии откройте рабочее пространство с
доказательствами и экспортируйте сохранённую модель в новый файл JSON.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

<a id="interpret-a-source-score-in-python"></a>

## Сопоставьте исходные оценки и наблюдения { #next-development-assessment }

[API пятиуровневой шкалы критичности](api/fuzzy1337.assessments.md) хранит
исходные оценки CVSS отдельно от степеней принадлежности к лингвистическим
уровням. Оценка риска для цели требует дополнительного контекста.
[Пошаговое руководство по оценке](/1337/guide/ru/guided-assessment/)
показывает находку, предлагаемую связь с данными Intel и офлайн-отчёт в HTML.

Если вы используете wheel из ветки разработки, сохраните точный проверенный
коммит Git и файл wheel. У нескольких сборок из ветки разработки может быть
одинаковая версия пакета.

## Правило покрытия { #coverage-rule }

Справочные сведения об API формируются статическим анализом пакета,
установленного из wheel в чистую среду. Пока актуальный перевод ждёт
утверждения, русская версия показывает исходный английский текст с явной пометкой.

Реестр покрытия API указывает для каждого модуля проекта справочную страницу
или документированное исключение. Поиск индексирует все документированные
модули. Сборка проверяет локальный MathJax на строчной формуле $x$ и
следующей формуле.

$$
x^2
$$

<a id="language-and-edition"></a>

## Сайт продукта и языки справочника { #product-site-and-language-routes }

- [Обзор продукта](/1337/ru/)
- [Руководство оператора](/1337/guide/ru/)
- [Версии документации](/1337/versions/ru/)
- [English API reference](/1337/api/latest/en/)
- [Русский](/1337/api/latest/ru/)
