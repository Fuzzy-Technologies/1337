---
layout: guide
lang: ru
title: Быстрый старт
translations: "/quickstart/"
---

# Быстрый старт

Нужен CPython 3.13 или новее. В PyCharm откройте терминал проекта в каталоге, где будет лежать пример.

## Установите 1337

**Windows (PowerShell или терминал PyCharm)**

```powershell
py -3.13 -m venv .venv-demo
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

Проверьте, что вывод версии — `1337 0.4.0`. Если нужен локальный wheel, скачайте его вместе с `SHA256SUMS` из [файлов выпуска](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0), сверьте SHA-256 и в команде установки выше замените `1337==0.4.0` на `./1337-0.4.0-py3-none-any.whl`.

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

Скопируйте папку `portal-review` целиком. Из нового родительского каталога проверьте, что рабочее пространство открывается вместе с доказательствами.

**Windows**

```powershell
.\.venv-demo\Scripts\python.exe -m fuzzy1337 workspace open portal-review/workspace --json
```

**Linux / macOS**

```sh
.venv-demo/bin/python -m fuzzy1337 workspace open portal-review/workspace --json
```

[Разбор всех семи примеров (EN)](../../en/saved-web/) · [Выгрузка отчёта (EN)](../../en/reports/)
