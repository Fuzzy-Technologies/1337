---
layout: guide
lang: ru
title: Быстрый старт
description: Как установить 1337, открыть первый офлайн-отчёт и передать рабочее пространство коллеге.
translations: "/quickstart/"
---

# Быстрый старт

Нужен CPython 3.13 или новее. В PyCharm откройте терминал проекта в каталоге, где будет лежать пример.

Установите [1337 0.4.0 с PyPI](https://pypi.org/project/1337/0.4.0/) в отдельное окружение. Для более раннего выпуска есть [быстрый старт 0.3.0](https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/quickstart/).

## Установите 1337

**Windows (PowerShell или терминал PyCharm)**

Проверьте, что `python --version` в терминале показывает 3.13 или новее. Если выбираете интерпретатор через uv, первую команду можно заменить на `uv venv --seed --python 3.13 .venv-demo`.

```powershell
python -m venv .venv-demo
.\.venv-demo\Scripts\python.exe -m pip install 1337==0.4.0
.\.venv-demo\Scripts\python.exe -m fuzzy1337 --version
```

**Linux или macOS**

```sh
python3.13 -m venv .venv-demo
.venv-demo/bin/python -m pip install 1337==0.4.0
.venv-demo/bin/python -m fuzzy1337 --version
```

В PyCharm выберите созданный `python.exe` или `bin/python` интерпретатором проекта.

Проверьте, что команда вывела `1337 0.4.0`. Если нужен локальный wheel, используйте файл с независимо полученной контрольной суммой. Wheel и `SHA256SUMS` лежат в [файлах выпуска](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0). Сверьте SHA-256 и в команде установки выше замените `1337==0.4.0` на `./1337-0.4.0-py3-none-any.whl`.

В 1337 инженеры по информационной безопасности могут оценивать защищённость и разбирать результаты проверок в одном рабочем пространстве. С этим же пространством могут работать ИИ-агенты и конвейеры CI/CD. Коллеге можно передать сохранённые материалы проверки: он сможет сверить выводы с исходными данными и заново сформировать отчёт без подключения к сети.

## Откройте первый отчёт

Выберите каталог, в котором ещё нет папки `portal-review`, и запустите пример.

**Windows**

```powershell
.\.venv-demo\Scripts\python.exe -m fuzzy1337 demo saved-web portal-review --json
```

**Linux / macOS**

```sh
.venv-demo/bin/python -m fuzzy1337 demo saved-web portal-review --json
```

Откройте **`portal-review/reports/overview.html`** в браузере. В примере семь сохранённых записей. Шесть удалось оценить. В записи № 5 недостаточно данных, чтобы установить, применима ли cookie. Выберите находку и сверьте номер входной записи и её SHA-256 с `scan-summary.json`.

## Передайте результат коллеге

Оставайтесь в каталоге проекта, где создано окружение `.venv-demo`. Команды ниже копируют все материалы в новую папку `handed-off-review` и проверяют рабочее пространство в этой копии. Выберите имя, которое ещё не занято.

**Windows**

```powershell
Copy-Item -Recurse .\portal-review .\handed-off-review
.\.venv-demo\Scripts\python.exe -m fuzzy1337 workspace open handed-off-review/workspace --json
```

**Linux / macOS**

```sh
cp -R portal-review handed-off-review
.venv-demo/bin/python -m fuzzy1337 workspace open handed-off-review/workspace --json
```

[Разбор всех семи примеров](../saved-web/) · [Выгрузка отчёта](../reports/)
