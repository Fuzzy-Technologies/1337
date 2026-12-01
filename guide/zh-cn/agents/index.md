---
layout: guide
lang: zh-CN
title: 与 AI 助手一起审阅证据
translations: "/agents/"
---

# 与 AI 助手一起审阅证据

完成[快速入门](../quickstart/)后，将 `portal-review/` 的副本以只读方式交给助手。这样你和助手可以用同一组文件核对结论。

> 请阅读 `scan-summary.json`、`reports/model.json` 和 `inputs/` 中对应的文件。选择一项提示性发现，给出输入编号及其 SHA-256，并引用支持该结论的观测。解释第 5 条记录为什么仍然未知。仅根据这些文件作答。

打开 `reports/overview.html`，在 **Findings** 部分找到同一项发现，并在 **Evidence** 中核对助手引用的摘要。三条记录完成了评估且没有产生观察项，第 5 条记录则缺少完成评估所需的信息。核对助手是否准确区分了这两种结果。

如果副本来自另一台计算机，请先[重新打开工作区并核验其内容（英文）](../../en/workspaces/)。
