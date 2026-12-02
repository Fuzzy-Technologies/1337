---
layout: guide
lang: zh-CN
title: 使用指南
translations: "/"
---

# 使用指南

先按[快速入门](quickstart/)在浏览器中打开第一份报告。你可以从一项发现追溯到原始记录，将工作区交给同事，或让 CI 读取相同的结果。

## 审阅已保存的评估

- [查看七条门户记录](saved-web/)，比较两次重定向，并找出一条 Cookie 记录的结果仍然未知的原因。
- [打开和移动工作区](workspaces/)，将模型和原始证据一并交接。
- [导出报告](reports/)，为同事生成 HTML，为程序提供 JSON，或为 CI 生成 SARIF 和 JUnit。
- [让 AI 助手审阅证据](agents/)，或[在 CI 中核验结果](ci/)。

## 理解证据的含义

[评分示例](guided-assessment/)使用一条虚构的 CVE 记录，展示如何核对其 CVSS 基础分 8.1 及其来源。[情报指南](intelligence/)说明如何导入、核验并记录对选定数据的解读。[发现模型](findings/)说明如何保留多次观测的证据；[标准映射](standards/)记录与框架关联时所用的版本、依据和审核结果。

从 Python 调用时，请查阅 [0.4.0 API 参考](../../api/0.4.0/zh-cn/)。尚无中文译文的页面会提示并显示英文原文。
