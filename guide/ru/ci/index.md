---
layout: guide
lang: ru
title: Как проверить сохранённые результаты в CI
description: Как читать и сравнивать сохранённые результаты проверки в CI.
translations: "/ci/"
---

# Как проверить сохранённые результаты в CI

Возьмите папку `portal-review/` целиком из [быстрого старта](../quickstart/). Вместе с артефактом сохраните код завершения команды, которая его создала. Это позволит отличить готовый результат от файлов, оставшихся после прерванного задания.

В каталоге с восстановленной папкой проверьте рабочее пространство и выгрузите модель в JUnit. Выберите новое имя выходного файла.

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

Для примера из комплекта в `portal-review/scan-summary.json` ожидаются следующие значения.

| Поле                  | Значение |
| --------------------- | -------: |
| `counts.assessed`     | 6        |
| `counts.unknown`      | 1        |
| `counts.observations` | 7        |

Правило CI может отдельно учитывать находки и записи, для которых данных недостаточно. В [примере сравнения](../saved-web/#show-how-ci-can-compare-two-observations) из двух сохранённых ответов строятся JSON и HTML с результатом и хешами обеих записей.

Для готового задания CI можно взять [составной GitHub Action (EN)](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/github-retained-report/action.yml) с параметрами `saved_workspace` и уникальным `report_key`. Для GitLab есть [шаблон задания (EN)](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/gitlab-retained-report.yml), которому передают `F1337_SAVED_WORKSPACE`. Оба примера используют установленный 1337 0.4.0 и сохраняют JSON, JUnit и исходные квитанции о выгрузке.
