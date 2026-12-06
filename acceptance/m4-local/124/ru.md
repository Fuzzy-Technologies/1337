# Локальная демонстрация на сборке M4

В рабочей копии коммита `8733e6fc1b160245426d51c327a96a32117fef26` поместите три файла из [каталога примеров](examples/) в `docs/examples/session-handoff/`. Для демонстрации нужен новый каталог результатов.

## Передайте коллеге результаты проверки сохранённой формы

Откройте каталог с исходниками M4. Понадобятся Python 3.13 и uv. Первая
команда установит проверяемую версию из wheel в окружение проекта. Остальные
команды работают офлайн. Для каждого прогона нужен новый каталог.

```sh
uv sync --locked --no-editable --python 3.13
uv run --no-sync python -c "from pathlib import Path; Path('artifacts/session-handoff').mkdir(parents=True)"
uv run --no-sync 1337 response scan-saved artifacts/session-handoff/review docs/examples/session-handoff/01-form.json docs/examples/session-handoff/02-hidden-field.json docs/examples/session-handoff/03-unknown.json --json
```

Откройте `artifacts/session-handoff/review/reports/overview.html`. Три записи
описывают форму настроек вымышленного сервиса `account.invalid`. В первых
двух записях оператор указал, что форма относится к выбранному сеансу. Для
третьей записи это неизвестно.

| Запись                 | Что показать в отчёте                                                                                                                                   |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `01-form.json`         | Форма объявляет HTTPS POST в пределах того же источника. В разметке нет распознаваемого скрытого поля для токена. В отчёте одна информационная находка. |
| `02-hidden-field.json` | Добавлено скрытое поле `_csrf`. По этой записи замечаний нет.                                                                                           |
| `03-unknown.json`      | Разметка совпадает с первой записью. Статус проверки — `unknown`, поскольку связь формы с выбранным сеансом не установлена.                             |

Перейдите от находки к первой записи в разделе **Evidence**. Сверьте её SHA-256
с полем `inputs[0].input_sha256` файла `review/scan-summary.json`. Сводка
покажет `assessed: 2`, `unknown: 1` и `observations: 1`. Сравнение показывает
изменение в сохранённой разметке. Проверяет ли сервер токен, остаётся
неизвестным. Исходные JSON-файлы остаются у отправителя. Рабочее пространство
содержит результаты разбора и контрольные суммы выбранных записей.

Скопируйте коллеге только рабочее пространство. Откройте модель из копии
и заново сформируйте HTML-отчёт.

```sh
uv run --no-sync python -c "from shutil import copytree; copytree('artifacts/session-handoff/review/workspace', 'artifacts/session-handoff/received')"
uv run --no-sync 1337 workspace open artifacts/session-handoff/received --json
uv run --no-sync 1337 report export artifacts/session-handoff/received --format html --output artifacts/session-handoff/received.html --json
```

При открытии копии CLI сообщает `verified_evidence_records: 1`. В результате
экспорта ожидаются `status: completed`, `output_published: true` и
`scan_completeness: not-assessed`. Откройте `artifacts/session-handoff/received.html`
и найдите ту же находку. Команда ниже печатает хеши исходного и полученного
HTML-отчётов. Оба значения должны совпасть с `report_sha256` в результате экспорта.

```sh
uv run --no-sync python -c "from hashlib import sha256; from pathlib import Path; root = Path('artifacts/session-handoff'); print(*(sha256((root / name).read_bytes()).hexdigest() for name in ('review/reports/model.html', 'received.html')), sep='\n')"
```
