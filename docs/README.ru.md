# 1337 Security Workbench

[English](../README.md) · **Русский** · [简体中文](README.zh-cn.md)

![1337 Security Workbench от Fuzzy Technologies](site/content/en/assets/images/1337-logo.png)

**1337 Security Workbench от Fuzzy Technologies** хранит результаты проверок
и исходные доказательства в локальном рабочем пространстве. Инженер может
проверить, на чём основана находка, ИИ-помощник — сослаться на ту же запись,
а CI — сохранить материалы вместе со сборкой. Разбор можно продолжить, даже
если проверенная система уже недоступна.

[Что вошло в Community 0.4.0 (EN)](releases/v0.4.0.md) · [Сайт продукта](https://fuzzy-technologies.com/1337/ru/) · [Руководство по эксплуатации](https://fuzzy-technologies.com/1337/guide/ru/) · [Справочник Python API](https://fuzzy-technologies.com/1337/api/latest/ru/) · [Лицензия Apache 2.0](../LICENSE)

## Откройте первый отчёт

Создайте и активируйте виртуальное окружение с **CPython 3.13 или новее**.
Проверьте, что на [PyPI](https://pypi.org/project/1337/) уже есть 0.4.0. Для установленной 0.3.0 используйте [её быстрый старт](https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/quickstart/). После установки вторая команда должна вывести `1337 0.4.0`.

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
```

Для работы нужен FuzzyRoutines 2.1.0. Для ручной установки можно взять wheel
из [файлов выпуска на GitHub](https://github.com/Fuzzy-Technologies/1337/releases)
и [сверить контрольную сумму и установить скачанный wheel (EN)](https://fuzzy-technologies.com/1337/guide/en/quickstart/#install-a-reviewed-wheel).

Запустите демо в каталоге, где ещё нет папки `portal-review`.

```sh
python -m fuzzy1337 demo saved-web portal-review --json
```

Откройте **`portal-review/reports/overview.html`** в браузере. Демо читает семь
подготовленных примеров с перенаправлениями, формами входа, cookie и настройками
кеширования. Шесть удалось оценить. В одном случае по сохранённым данным
нельзя установить, применима ли cookie, поэтому результат помечен как неизвестный.
Семь информационных находок можно проследить до исходных записей. Демо работает
офлайн.

## Что можно посмотреть дальше

- **Сравнить два ответа.** В одном примере перенаправление сохраняет HTTPS,
  в другом ведёт на HTTP. Оба ответа можно открыть рядом в HTML, а CI получит
  описание изменения и контрольные суммы двух исходных файлов из JSON.
  [Пример сравнения (EN)](https://fuzzy-technologies.com/1337/guide/en/saved-web/#show-how-ci-can-compare-two-observations)
- **Разобраться с оценкой.** В учебном примере детектор присвоил находке об
  открытых метаданных Git низкую серьёзность (LOW). Балл CVSS 8.1/10 указан
  в отдельной вымышленной записи CVE. В отчёте показаны обе оценки, а для балла
  источника — ещё и его интерпретация по пятиуровневой шкале FuzzyRoutines.
  Для выбранных записей CVE, CWE, CISA KEV и EPSS можно сверить источник
  и версию каталога. [Разбор примера (EN)](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [Источники данных (EN)](https://fuzzy-technologies.com/1337/guide/en/intelligence/)
- **Проверить сохранённые данные.** Можно разобрать поддерживаемые записи
  из перечня компонентов CycloneDX 1.6, отчёта SARIF 2.1.0 или журнала
  syslog в формате RFC 5424. При импорте сохраняется оригинал для сверки.
  [CycloneDX](https://fuzzy-technologies.com/1337/guide/en/cyclonedx/) · [SARIF](https://fuzzy-technologies.com/1337/guide/en/sarif/) · [Syslog](https://fuzzy-technologies.com/1337/guide/en/syslog/)
- **Передать разбор коллеге.** Скопируйте `portal-review/` целиком. В папке
  останутся исходные примеры, отчёты и рабочее пространство. Команда ниже
  проверит сохранённые доказательства в копии офлайн.
  [Руководство по демо (EN)](https://fuzzy-technologies.com/1337/guide/en/saved-web/) · [Форматы отчётов (EN)](https://fuzzy-technologies.com/1337/guide/en/reports/)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
```

## Куда дальше

[Инженер](https://fuzzy-technologies.com/1337/guide/ru/quickstart/) открывает результаты в браузере или интерактивной
консоли. [ИИ-агент (EN)](https://fuzzy-technologies.com/1337/guide/en/agents/) может сослаться на контрольную сумму
конкретной записи. [CI (EN)](https://fuzzy-technologies.com/1337/guide/en/ci/) сохраняет отчёты и применяет правила
команды. Для обращения к работающей системе нужно явно задать область проверки
и подтвердить действия.

**Модель объектов ИБ** связывает активы, сервисы, конечные точки, находки и
доказательства. В планах проекта — представления для пентеста, расследований
(DFIR), DevSecOps и Purple Team, а также интерактивный анализ общей модели.

[Видение проекта (EN)](https://fuzzy-technologies.com/1337/guide/en/vision/) · [План разработки](https://github.com/Fuzzy-Technologies/1337/milestones) · [Архитектурные решения (EN)](adr/) · [Совместимость (EN)](COMPATIBILITY.md)

Для прежних версий используйте [руководство по эксплуатации 0.3.0](https://fuzzy-technologies.com/manuals/1337/0.3.0/ru/)
или [документацию v0.2.1](https://github.com/Fuzzy-Technologies/1337/tree/v0.2.1/docs).
[Правила разработки (EN)](../DEVELOPMENT_PROTOCOL.md) · [Порядок выпуска (EN)](RELEASE_WORKFLOW.md) · [Политика безопасности (EN)](../SECURITY.md)
