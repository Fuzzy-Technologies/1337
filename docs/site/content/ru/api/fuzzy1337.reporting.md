# Отчёты со ссылками на доказательства {#evidence-linked-report-projections}

## Просмотр сохранённой ревизии модели { #inspect-a-saved-model-revision }

[`ReportSnapshot`](#fuzzy1337.reporting.ReportSnapshot) формирует в памяти
представление одного неизменяемого `ModelState`. Если размер канонического JSON
модели превышает 8 МиБ, при создании снимка возникает `ValueError`. Существующую
модель можно прочитать через
[`LocalModelStore.Open()`](fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open).
Выполните пример из каталога, где запускали
[демонстрацию с сохранёнными веб-данными](../index.md#try-the-release), или
укажите в `root` каталог своего рабочего пространства.

```python
from pathlib import Path

from fuzzy1337.model import LocalModelStore
from fuzzy1337.reporting import ReportSnapshot

root = Path("portal-review/workspace")
snapshot = ReportSnapshot(LocalModelStore(root).Open())
document = snapshot.ToDict()

print("Model revision:", document["model_revision"])
print("Snapshot SHA-256:", document["snapshot_sha256"])
print("Saved findings:", document["summary"]["findings"])
print("Scan completeness:", document["scan_completeness"])
```

Хеш вычисляется по каноническому JSON модели, включая ревизию и сведения о
происхождении данных. Для пустой модели число сохранённых находок равно нулю.
В представлении `scan_completeness` всегда имеет значение `not-assessed`, а
исходный список `evidence_integrity.checked_references` пуст даже при наличии
ссылок на доказательства в модели.

## Проверка связанных доказательств { #verify-linked-evidence }

[`VerifyReportEvidence()`](#fuzzy1337.reporting.VerifyReportEvidence) принимает
`ReportSnapshot` и путь `Path` к рабочему пространству, которому принадлежат
доказательства. Функция сравнивает `workspace_id` из метаданных рабочего
пространства на диске с `workspace_id` сохранённой модели в снимке.
Для каждой уникальной ссылки на доказательство из сведений о происхождении
объектов, связей и наблюдений функция проверяет канонический адрес файла и
сверяет количество байтов и хеш SHA-256 со значениями в ссылке. После успешного
завершения всех проверок функция возвращает новый неизменяемый `ReportSnapshot`
со списком проверенных ссылок. Операция читает файлы и подтверждает целостность
данных на момент проверки.

При недопустимом аргументе, несовпадении идентификаторов, отсутствии каталога
рабочего пространства, небезопасном пути его хранилища, некорректных метаданных
или неканоническом адресе доказательства возникает `ValueError`. Отсутствие файла
доказательства, его небезопасное расположение, ошибка чтения или нарушение
целостности вызывают `EvidenceError`. Если метаданные рабочего пространства
отсутствуют или недоступны для чтения, возникает `OSError`.

::: fuzzy1337.reporting
