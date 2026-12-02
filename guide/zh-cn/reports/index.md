---
layout: guide
lang: zh-CN
title: 导出和共享报告
translations: "/reports/"
---

<a id="export-and-share-a-report"></a>

# 导出和共享报告

第一次查看结果时，请打开[快速入门](../quickstart/)生成的 `portal-review/reports/overview.html`。选中一项发现，查看对应的输入编号和摘要。模型报告列出关联的对象和证据引用。[离线演示](../saved-web/)逐一说明这些输入。

<a id="export-from-a-saved-workspace"></a>

## 从已保存的工作区导出

将[工作区](../workspaces/)复制到另一台计算机后，仍可生成新报告。请使用已有的输出目录，并选择尚未使用的文件名。

```sh
python -m fuzzy1337 report export portal-review/workspace --format html --output review.html --json
```

在浏览器中打开 `review.html`。请把命令返回的 JSON 与报告一起保存，便于核对导出结果和文件摘要。读者可以在 HTML 报告中查看证据引用。如果对方需要独立核验原始证据，请一并提供工作区。

| 格式      | 用途                         |
| ------- | -------------------------- |
| `html`  | 在浏览器中离线查看报告，无需连接目标。        |
| `json`  | 检查已保存的模型，或用程序比较两次导出。       |
| `sarif` | 将受支持的发现数据交给能够读取 SARIF 的工具。 |
| `junit` | 向 [CI 作业](../ci/)提供测试报告产物。 |

切换格式时，请同时修改 `--format` 的值和输出文件名。发布报告前，请检查命令的退出状态。
