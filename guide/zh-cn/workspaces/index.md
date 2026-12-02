---
layout: guide
lang: zh-CN
title: 移动和重新打开工作区
translations: "/workspaces/"
---

<a id="move-and-reopen-a-workspace"></a>

# 移动和重新打开工作区

工作区保存评估的模型和证据。导出的 HTML 和 JSON 是独立文件。如果需要同事核验输入，请同时提供报告和工作区。

<a id="move-a-complete-review"></a>

## 移动完整的评估目录

1. 等待评估文件全部写入后再开始复制。以下步骤使用[快速入门](../quickstart/)创建的 `portal-review/`。
2. 复制整个示例目录，包括 `workspace/`、`reports/` 和 `inputs/`。保留内部文件名和目录结构。
3. 进入复制后所在的上一级目录，使用已安装 1337 的 Python 解释器打开工作区。

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
```

检查返回的模型修订号和证据核验结果。如果保留了原始回执，请核对修订号和记录的证据标识符。如果无法打开工作区，请保留完整目录，根据报错确认原因后再使用导出文件。

<a id="export-again-after-a-move"></a>

## 移动后重新导出

```sh
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

请选择新的输出文件名。如果未改动[离线演示](../saved-web/)中的模型和证据，新导出文件与原始 `portal-review/reports/model.json` 逐字节一致。可按[报告格式](../reports/)选择适合工程师或 CI 系统的输出。
