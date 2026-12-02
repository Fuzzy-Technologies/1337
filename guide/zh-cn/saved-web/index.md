---
layout: guide
lang: zh-CN
title: 审阅七条留存的门户响应
translations: "/saved-web/"
---

<a id="review-seven-saved-portal-responses"></a>

# 审阅七条留存的门户响应

本离线演示使用七条预先脱敏的输入记录，模拟一个账户门户。记录中的重定向和表单来源使用 `account.invalid`。其中一个登录表单声明向 `identity.invalid` 发送 HTTPS POST。缓存示例仅提供敏感性标记和缓存指令。

<a id="run-the-demo"></a>

## 运行演示

安装 `1337` 后，创建输出目录的上一级目录，并指定尚不存在的输出目录。

```sh
mkdir -p artifacts
1337 demo saved-web artifacts/saved-web-demo --json
```

每次运行请选择新的输出目录。成功后，命令输出的 JSON 中包含 `overview` 键，值为相对路径 `reports/overview.html`。

<a id="walk-through-the-results-in-12-minutes"></a>

## 用 1 到 2 分钟查看结果

1. 在本地打开 `artifacts/saved-web-demo/reports/overview.html`，查看 **Scope** 和 **Outcomes**。三条输入经评估产生了策略观测，另外三条已评估且没有产生策略观测，一条结果仍为未知。七条策略观测对应七项提示级发现。顶部的太阳或月亮图标可切换主题。
2. 在 **Scenarios** 中分别比较重定向输入 1 和 2、登录输入 3 和 4，以及缓存输入 6 和 7。查看第 5 条输入的结果为何仍为未知。发现项描述输入记录体现的安全状况，包括从留存页面标记中读取的表单提交目标。
3. 在 **Findings** 中任选一项，记下输入编号。在 **Evidence** 中展开 **Technical evidence**，查看该输入的 SHA-256 摘要。用编号和摘要在 `scan-summary.json` 中定位输入，并在模型报告中找到对应的发现项。

| 输入  | 留存的情形                                                   | 结果                                                    |
| --- | ------------------------------------------------------- | ----------------------------------------------------- |
| 1   | 从 HTTPS 重定向到 HTTP                                       | HTTPS 降级                                              |
| 2   | 同源 HTTPS 重定向                                            | 已评估，无策略观测                                             |
| 3   | Cookie 适用，提交凭据的表单声明跨源 POST                              | 缺少 `Secure`、`HttpOnly` 和显式 `SameSite` 三个属性，另有一项跨源提交声明 |
| 4   | 设置了 `Secure`、`HttpOnly` 和 `SameSite=Strict`，表单声明同源 POST | 已评估，无策略观测                                             |
| 5   | 无法确定 Cookie 是否适用                                        | 结果未知，无发现项                                             |
| 6   | 敏感响应声明 `public, max-age=60`                             | 显式允许共享缓存，且缺少 `no-store`                               |
| 7   | 敏感响应声明 `private, no-store`                              | 已评估，无策略观测                                             |

| 路径                                  | 内容                             |
| ----------------------------------- | ------------------------------ |
| `reports/overview.html`             | 可在浏览器中独立打开，查看留存输入及其发现项         |
| `reports/model.html`                | 标准 HTML 报告，包含已保存的模型和证据引用       |
| `reports/model.json`                | 标准 JSON 报告，供程序审阅模型和证据          |
| `scan-summary.json`                 | 由留存数据生成的扫描结果，包含每条输入的状态、策略观测和计数 |
| `workspace/`                        | 规范工作区、模型及留存的派生证据               |
| `inputs/01.json` 至 `inputs/07.json` | 按扫描顺序排列的原始内置合成输入               |

<a id="review-in-a-browser-with-an-ai-assistant-or-in-ci"></a>

## 在浏览器中审阅，或交给 AI 助手及 CI

- 打开 `reports/overview.html` 查看输入状态和发现项。使用 `reports/model.html` 查看相关模型和证据引用。
- 将派生的 JSON 摘要和模型报告提供给 AI 助手。要求它引用同一份留存证据中的输入编号、摘要及发现项引用，并在回答中保留未知状态。
- 在 CI 中先检查命令的退出状态，再读取 JSON。对于本演示的固定输入，核对 `scan-summary.json` 中的 `counts.assessed == 6`、`counts.unknown == 1` 和 `counts.observations == 7`，并检查命令结果中的 `finding_count == 7`。核验对应发现项时，请将输入编号和摘要与模型报告中记录的值比对。根据自己的策略处理已保存评估中的未知项和发现项。

<a id="show-how-ci-can-compare-two-observations"></a>

## 在 CI 中比较两条观测

以输入 02 为基准，以输入 01 为待比较项。对比结果记录了从同源重定向到 HTTPS 降级的变化。运行以下命令，然后在演示目录中打开 `reports/comparison.html`，并排查看两条观测。对比报告中的输入摘要与概览的 **Evidence** 部分一致。

```sh
1337 response compare-posture artifacts/saved-web-demo/inputs/02.json \
  artifacts/saved-web-demo/inputs/01.json \
  --output-html artifacts/saved-web-demo/reports/comparison.html --json
```

输入 06 和 07 都是标记为敏感的响应。比较允许共享缓存的示例和声明 `no-store` 的示例，可看到“缺少 `no-store`”和“显式允许共享缓存”两项观测从 `Yes` 变为 `No`。

```sh
1337 response compare-posture artifacts/saved-web-demo/inputs/06.json \
  artifacts/saved-web-demo/inputs/07.json \
  --output-html artifacts/saved-web-demo/reports/cache-comparison.html --json
```

无论是否提供 HTML 选项，CI 都会收到相同的 JSON 结果。每份报告都应使用已存在目录下的新文件名。

要重新打开演示工作区或再次导出已保存的模型，请使用以下命令。移动工作区时，复制整个 `workspace/` 目录即可同时带走模型和证据。导出时请选择新的文件名。

```sh
1337 workspace open artifacts/saved-web-demo/workspace --json
1337 report export artifacts/saved-web-demo/workspace --format json \
  --output artifacts/saved-web-demo/reports/reopened-model.json --json
```
