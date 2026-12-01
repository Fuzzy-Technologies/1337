---
layout: guide
lang: zh-CN
title: 在 CI 中核验已保存的结果
translations: "/ci/"
---

# 在 CI 中核验已保存的结果

从[快速入门](../quickstart/)中取得完整的 `portal-review/` 目录，同时保存生成该目录的命令退出码。这可以区分成功完成的任务和中断后留下的文件。

在还原该目录后，运行以下命令打开工作区并将模型导出为 JUnit。每次导出都请使用新的文件名。

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

内置示例的 `portal-review/scan-summary.json` 应包含下列数值。

| 字段                    | 预期值  |
| --------------------- | ---: |
| `counts.assessed`     | 6    |
| `counts.unknown`      | 1    |
| `counts.observations` | 7    |

可以根据团队的规则分别处理发现和仍未得到评估的记录。[重定向比较示例（英文）](../../en/saved-web/#show-how-ci-can-compare-two-observations)展示如何用两份保存的响应生成 JSON 和 HTML，核对结果以及两条记录的摘要。

如需复用 CI 配置，可用 [GitHub 组合操作（英文）](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/github-retained-report/action.yml)并提供 `saved_workspace` 和唯一的 `report_key`，或继承 [GitLab 作业模板（英文）](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/examples/ci/gitlab-retained-report.yml)并设置 `F1337_SAVED_WORKSPACE`。两份示例均使用已安装的 1337 0.4.0，同时保存 JSON、JUnit 及原始导出回执。
