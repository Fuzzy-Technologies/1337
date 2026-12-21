---
layout: guide
lang: ru
title: Разбор семи сохранённых ответов портала
description: Офлайн-пример разбора семи сохранённых записей и чтения итогового отчёта.
translations: "/saved-web/"
---

# Разбор семи сохранённых ответов портала

В этом офлайн-примере анализируются семь заранее обезличенных записей
синтетического портала учётных записей. Сохранённые перенаправления и
страницы с формами относятся к `account.invalid`. В одной форме входа
указана отправка HTTPS POST на `identity.invalid`. Записи о кэшировании
содержат только признак чувствительных данных и директивы кэша.

См. также [руководство по проверке сохранённых ответов](../saved-responses/).

## Запуск примера

Установите `1337`, создайте родительский каталог и выберите новый путь для
результатов.

```sh
mkdir -p artifacts
1337 demo saved-web artifacts/saved-web-demo --json
```

Для каждого запуска выбирайте новый каталог результатов. При успешном
завершении JSON-ответ CLI содержит ключ `overview` с относительным путём
`reports/overview.html`.

## Просмотр результатов

1. Откройте локальный файл `artifacts/saved-web-demo/reports/overview.html`.
   Посмотрите разделы **Scope** и **Outcomes**. Три записи оценены с
   замечаниями по политике и три — без замечаний. Результат по одной записи
   остался неизвестным. Семь замечаний представлены семью информационными
   находками. Значок луны или солнца в верхней части страницы переключает
   тему оформления.
2. В разделе **Scenarios** сравните перенаправления в записях 1 и 2,
   формы входа в записях 3 и 4 и правила кэша в записях 6 и 7.
   Проверьте, почему результат записи 5 неизвестен. Находки описывают
   свойства сохранённых примеров, включая адреса отправки форм из записанной
   разметки.
3. Выберите результат в разделе **Findings** и запишите номер входной
   записи. Раскройте **Evidence** и сверьте SHA-256 входных данных.
   По номеру и хешу найдите запись в `scan-summary.json`, затем
   соответствующие находки в отчёте по модели.

| Запись | Сохранённый случай                                                | Результат                                                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| 1      | Перенаправление с HTTPS на HTTP                                   | Переход на менее защищённый протокол.                                                             |
| 2      | Перенаправление по HTTPS в пределах одного источника              | Оценено, замечаний по политике нет.                                                               |
| 3      | Применимая cookie и POST формы входа на другой источник           | Отсутствуют `Secure`, `HttpOnly` и явный `SameSite`. Форма объявляет отправку на другой источник. |
| 4      | `Secure`, `HttpOnly`, `SameSite=Strict` и POST на тот же источник | Оценено, замечаний по политике нет.                                                               |
| 5      | Применимость cookie установить не удалось                         | Результат неизвестен, находок нет.                                                                |
| 6      | Чувствительный ответ с `public, max-age=60`                       | Явно разрешено совместное кэширование, директива `no-store` отсутствует.                          |
| 7      | Чувствительный ответ с `private, no-store`                        | Оценено, замечаний по политике нет.                                                               |

| Путь                                    | Содержимое                                                                      |
| --------------------------------------- | ------------------------------------------------------------------------------- |
| `reports/overview.html`                 | Самостоятельная HTML-страница для просмотра входных записей и находок.          |
| `reports/model.html`                    | Стандартный HTML-отчёт по сохранённой модели со ссылками на доказательства.     |
| `reports/model.json`                    | Стандартный JSON-отчёт для автоматической обработки модели и доказательств.     |
| `scan-summary.json`                     | Производный результат со статусами отдельных записей, замечаниями и счётчиками. |
| `workspace/`                            | Рабочее пространство с моделью и сохранёнными производными доказательствами.    |
| От `inputs/01.json` до `inputs/07.json` | Точные синтетические записи из комплекта в порядке обработки.                   |

## Проверка в браузере, с ИИ-помощником или в CI

- Откройте `reports/overview.html` для просмотра статусов входных записей
  и находок. В `reports/model.html` доступны связанные объекты модели
  и ссылки на доказательства.
- Передайте ИИ-помощнику сводку JSON и отчёт по модели. Попросите ссылаться
  на номера входных записей, хеши и идентификаторы находок из одних и тех же
  сохранённых материалов. В ответе должны остаться явно отмеченные неизвестные
  результаты.
- В CI проверьте код завершения команды, прежде чем читать JSON. Для
  фиксированного примера в `scan-summary.json` ожидаются
  `counts.assessed == 6`, `counts.unknown == 1` и
  `counts.observations == 7`. В JSON-результате CLI ожидается `finding_count == 7`.
  При проверке отдельных находок сверяйте номера и хеши входных записей
  с отчётом по модели. Решения по неизвестным результатам и находкам
  принимайте согласно политике вашей команды.

<a id="show-how-ci-can-compare-two-observations"></a>

## Сравнение двух сохранённых наблюдений в CI

Возьмите запись 02 за исходное состояние и сравните с ней запись 01.
Сравнение фиксирует переход от перенаправления в пределах одного источника
к переходу с HTTPS на HTTP. Выполните команду и откройте
`reports/comparison.html` в каталоге примера. В отчёте два наблюдения показаны
рядом. Хеши входных данных в сравнении совпадают с хешами раздела **Evidence**
в сводном отчёте.

```sh
1337 response compare-posture artifacts/saved-web-demo/inputs/02.json \
  artifacts/saved-web-demo/inputs/01.json \
  --output-html artifacts/saved-web-demo/reports/comparison.html --json
```

В записях 06 и 07 указаны чувствительные ответы. Сравните пример с
общедоступным кэшем и пример с `no-store`. Два наблюдения — отсутствие
`no-store` и явное разрешение совместного кэширования — изменятся с
**Yes** на **No**.

```sh
1337 response compare-posture artifacts/saved-web-demo/inputs/06.json \
  artifacts/saved-web-demo/inputs/07.json \
  --output-html artifacts/saved-web-demo/reports/cache-comparison.html --json
```

CI получает один и тот же JSON-результат с параметром вывода HTML или без
него. Для каждого отчёта выбирайте свободное имя в существующем каталоге.

Рабочее пространство примера можно снова открыть, а модель — повторно
выгрузить. Чтобы перенести модель вместе с доказательствами, скопируйте
каталог `workspace/` целиком. Для повторной выгрузки укажите новое имя файла.

```sh
1337 workspace open artifacts/saved-web-demo/workspace --json
1337 report export artifacts/saved-web-demo/workspace --format json \
  --output artifacts/saved-web-demo/reports/reopened-model.json --json
```

<a id="offline-session-handoff"></a>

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

### Проверка повреждённой копии

Создайте отдельную копию полученного рабочего пространства и добавьте один
байт в файл сохранённого доказательства. Выполните три команды по отдельности.
Экспорт должен завершиться с кодом 4 и вернуть `failure: integrity` и
`output_published: false`. Последняя команда проверяет, что HTML-файл не создан.

```sh
uv run --no-sync python -c "from pathlib import Path; from shutil import copytree; root = Path('artifacts/session-handoff'); damaged = copytree(root / 'received', root / 'damaged'); blob, = (damaged / 'evidence' / 'blobs' / 'sha256').glob('*'); blob.write_bytes(blob.read_bytes() + b' ')"
uv run --no-sync 1337 report export artifacts/session-handoff/damaged --format html --output artifacts/session-handoff/refused.html --json
uv run --no-sync python -c "from pathlib import Path; assert not Path('artifacts/session-handoff/refused.html').exists()"
```
