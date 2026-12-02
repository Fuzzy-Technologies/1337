---
layout: guide
lang: zh-CN
title: 1337 的设计目标
translations: "/vision/"
---

<a id="what-1337-is-designed-to-do"></a>

# 1337 的设计目标

1337 为安全工程师、CI 作业和 AI 助手提供同一份评估记录。每项发现都关联到受影响的对象和可供他人核查的证据。即使原系统已经离线，这些关联仍保留在可移交的工作区中。

工程师设定评估范围，并判断证据支持哪些结论。CI 可以随构建保留工作区。AI 助手可以引用相同的输入，帮助审阅者比较观测记录或解释报告。

**安全对象模型（Security Object Model）**连接资产、服务、端点、发现和证据。项目正在围绕该模型开发面向渗透测试、事件响应、DevSecOps 和紫队工作的视图。

打开[离线演示](../saved-web/)，体验本版指南介绍的社区版工作流程。未来计划见[公开路线图](https://github.com/Fuzzy-Technologies/1337/milestones)。
