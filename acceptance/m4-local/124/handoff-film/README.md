# Saved-form handoff · Передача отчёта

[Video, 2:10](handoff.mp4) · [Русская расшифровка](script-ru.md) · [English transcript](script-en.md) · [Recipient HTML](evidence/recipient-report.html)

Этот материал для #124 показывает передачу сохранённых результатов между двумя локальными рабочими пространствами по руководству #675. Видеоряд смонтирован из четырёх снимков реального HTML в Chromium и четырёх кадров с выводом команд нового прогона. Можно выбрать русские или английские субтитры. Аудиодорожки нет. Присутствие поля в HTML и его отсутствие описывают сохранённую разметку. Проверка токенов сервером и канонический сценарий #124 остаются вне показанного результата.

This clip documents the saved-evidence handoff covered by #675. It tracks one informational form observation from the sender's overview through an input link to the recipient's verified HTML export. A disposable altered copy demonstrates refusal. The operator used three synthetic local files. IPv4 and IPv6 socket creation was denied for all measured CLI commands. The browser opened files from disk and requested no HTTP resources.

## Source and measurements

| Item | Observed value |
| --- | --- |
| Source commit | `8871fca2abe5870fc0d64879f9e80fdddf731f6e` |
| Git tree | `c8ecb88d2ac0e889200639207fa62475e0eeec5a` |
| Installed package | `1337 0.3.0`, non-editable wheel, 219 installed package files compared with wheel bytes |
| Saved inputs | 2 assessed, 1 unknown, 1 informational observation |
| Recipient report | 37,697 bytes, SHA-256 `4c0ad48d765cc0fe6920bfe2b7c7cf00183c9b55ca1078a3fa1ea4a210ba946f` |
| Altered copy | Exit 4, `failure=integrity`, `output_published=false`, output absent |
| Product CLI wall time | 1.674 s for version, assessment, open and both export invocations combined |
| All timed commands | 1.811 s including socket probes, workspace copies and digest checks |
| Viewing time | 130 s, with reading time allocated to each frame. Build, installation, browser capture and video encoding are outside the CLI timings. |

The [command receipt](evidence/run.json) records the wheel digest, exact commands, individual timings and exit status. The [new HTML report](evidence/recipient-report.html), [original CLI records](evidence/recipient-export.json), [browser navigation](evidence/browser.json) and [media checks](evidence/verification.json) identify this run independently of earlier #124 and #675 receipts. Fresh runs can have different workspaces and report digests. Compare sender and recipient within the same run.

## Repeat from the pinned checkout

The example uses Python 3.13 and uv. An offline cache populated with the locked runtime and wheel build dependencies is required for `--offline`. Start in the root of the indicated Git revision. The rehearsal directory must be new. The checked-in operator guide gives the corresponding [English](https://github.com/Fuzzy-Technologies/1337/blob/8871fca2abe5870fc0d64879f9e80fdddf731f6e/docs/SAVED_WEB_SCAN_DEMO.md#offline-session-handoff) and [Russian](https://github.com/Fuzzy-Technologies/1337/blob/8871fca2abe5870fc0d64879f9e80fdddf731f6e/guide/ru/saved-web/index.md#offline-session-handoff) instructions.

```bash
test "$(git rev-parse HEAD)" = 8871fca2abe5870fc0d64879f9e80fdddf731f6e
work=$(mktemp -d)
uv build --offline --wheel --out-dir "$work/dist"
uv venv --offline --python 3.13 "$work/runtime"
uv export --offline --locked --no-dev --no-emit-project --format requirements-txt -o "$work/runtime.txt"
python3 - "$work" <<'PY'
import hashlib
import sys
from pathlib import Path
work = Path(sys.argv[1]).resolve()
wheel, = (work / "dist").glob("*.whl")
digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
(work / "wheel.txt").write_text(f"1337 @ {wheel.as_uri()} --hash=sha256:{digest}\n")
PY
uv pip install --offline --python "$work/runtime/bin/python" --require-hashes -r "$work/runtime.txt" -r "$work/wheel.txt"
cp -a docs/examples/session-handoff "$work/inputs"
cd "$work"
export PATH="$work/runtime/bin:$PATH"
mkdir sender recipient
1337 response scan-saved sender/review inputs/01-form.json inputs/02-hidden-field.json inputs/03-unknown.json --json
cp -a sender/review/workspace recipient/workspace
1337 workspace open recipient/workspace --json
1337 report export recipient/workspace --format html --output recipient/report.html --json
sha256sum sender/review/reports/model.html recipient/report.html
```

Open `sender/review/reports/overview.html`, follow **Findings → Input 1**, and open `recipient/report.html`. Perform the refusal check on a separate copy.

```bash
cp -a recipient/workspace recipient/damaged
python -c "from pathlib import Path; blob, = Path('recipient/damaged/evidence/blobs/sha256').glob('*'); blob.write_bytes(blob.read_bytes() + b' ')"
status=0
1337 report export recipient/damaged --format html --output recipient/refused.html --json || status=$?
test "$status" -eq 4 && test ! -e recipient/refused.html
```

[Individual frames](evidence/frames.json) · [Russian captions](ru.srt) · [English captions](en.srt) · [File digests](SHA256SUMS)
