---
layout: guide
lang: ru
title: Проверка находки и отдельной оценки из источника
description: Как различать находку и независимую оценку источника в учебном отчёте.
translations: "/guided-assessment/"
---

# Проверка находки и отдельной оценки из источника

В [офлайн-примере из быстрого старта](../quickstart/) есть **семь
информационных находок**. В этой главе вы импортируете отдельную вымышленную
запись CVE с **базовой оценкой CVSS 3.1 в 8,1 из 10**. Вектор описывает условия,
указанные в источнике. Просмотр записи сохраняет её происхождение и исходный
уровень серьёзности семи находок.

## Проверка учебного источника

Пройдите быстрый старт и сохраните исходный каталог `portal-review/`.
Скачайте [учебный JSON](../../en/guided-assessment/training-cve.json) и
сохраните его под именем `training-cve.json` рядом с каталогом
`portal-review/`. Рабочее пространство примера уже содержит сохранённые
наблюдения. Скрипт импортирует отдельный учебный файл и использует
идентификаторы снимка и квитанции, возвращённые командой импорта.

Сохраните следующий код в файле `review_source.py` в том же каталоге.

```python
import json
import subprocess
import sys


def Run(*arguments):
    """Run the installed CLI and read its structured result."""

    command = [sys.executable, "-m", "fuzzy1337", *arguments, "--json"]
    return json.loads(subprocess.check_output(command))


workspace = "portal-review/workspace"
digest = "d90d13e40dc2b6984d7f695182a982ebfed08e632053c42e22c5fdab8b21ead9"
receipt = Run(
    "intel", "import", workspace, "training-cve.json",
    "--feed", "cve-record-5", "--catalog-version", "training-1",
    "--origin", "synthetic", "--publisher", "Owned synthetic training data",
    "--source-url", "https://example.invalid/training.cve.json",
    "--license-name", "Apache-2.0 synthetic fixture",
    "--license-url", "https://example.invalid/LICENSE", "--scope", "scope:local",
    "--max-bytes", "1048576", "--expected-sha256", digest,
)
inspected = Run(
    "intel", "inspect", workspace, "--snapshot", receipt["snapshot_id"],
    "--receipt", receipt["receipt_id"], "--identifier", "CVE-1900-9999",
)
details = inspected["details"]
record = details["records"][0]
score = record["data"]["cvss"][0]
print(record["identifier"], score["base_score"], details["target_applicability"])
print(inspected["source_sha256"])
```

**Windows (PowerShell или терминал PyCharm)**

```powershell
.\.venv-demo\Scripts\python.exe review_source.py
```

**Linux / macOS**

```sh
.venv-demo/bin/python review_source.py
```

В первой строке ожидается `CVE-1900-9999 8.1 not-evaluated`. Во второй
строке будет SHA-256 проверенного учебного файла. Сверьте его со значением
`digest` в скрипте. URL в параметрах импорта описывает вымышленный
источник. При выполнении примера команды читают только локальные файлы.

## Независимый пересчёт оценки

SDK позволяет пересчитать базовую оценку по восьми метрикам исходного
вектора. Чтобы проверить расчёт источника, добавьте строки ниже к тому же
скрипту и повторите запуск с новым рабочим пространством из быстрого старта.

```python
from fuzzy1337.intelligence_cvss31_base import CalculateCvss31Base

vector = score["vector"]
print(CalculateCvss31Base(vector).DisplayScore())
```

Ожидаемый результат — `8.1`.

## Чтение отчёта

Откройте `portal-review/reports/overview.html` и проследите любую находку до
входной записи и хеша доказательства. После импорта оценки все семь находок
остаются информационными. Оценка относится к учебной записи CVE. Явную
связь между записью и находкой фиксируют отдельной операцией. Подробнее
о сохранении происхождения данных см. в
[руководстве по источникам](../intelligence/), а о передаче
исходных находок коллеге — в [главе о выгрузке отчётов](../reports/).
