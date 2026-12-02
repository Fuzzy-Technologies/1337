<a id="1337-python-api-reference"></a>

# 1337 API 参考 { #1337-api-reference }

![Fuzzy Technologies 的 1337 Security Workbench](assets/images/1337-logo.png)

社区版 Python 接口可以重新打开已保存的工作区，将发现追溯到留存的证据，
并为同事或 CI 作业导出离线报告。

## 创建并重新打开工作区 { #create-and-reopen-a-workspace }

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

with TemporaryDirectory(prefix="1337-demo-") as directory:
    store = LocalWorkspaceStore(Path(directory) / "workspace")
    initial = store.Create(WorkspaceConfiguration("Synthetic demo"), "synthetic-demo")
    store.Save(initial)
    print(store.Open().revision)
```

示例输出 `1` 并清理临时工作区。

## 选择接口 { #choose-an-interface }

| 任务        | 常用 Python 导入项                                                                                                                                                                                                    |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 打开已保存的工作区 | 从 `fuzzy1337.workspace` 导入 [`LocalWorkspaceStore`](api/fuzzy1337.workspace.md#fuzzy1337.workspace.LocalWorkspaceStore.Open)。                                                                                     |
| 验证报告关联的证据 | 从 `fuzzy1337.reporting` 导入 [`ReportSnapshot`](api/fuzzy1337.reporting.md#fuzzy1337.reporting.ReportSnapshot) 和 [`VerifyReportEvidence`](api/fuzzy1337.reporting.md#fuzzy1337.reporting.VerifyReportEvidence)。    |
| 查看发现      | 从 `fuzzy1337.model` 导入 [`LocalModelStore`](api/fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open)，从 `fuzzy1337.findings` 导入 [`Findings`](api/fuzzy1337.findings.md#fuzzy1337.findings.Findings)。           |
| 导出离线报告    | 从 `fuzzy1337.report_formats` 导入 [`RenderHtml`](api/fuzzy1337.report_formats.md#fuzzy1337.report_formats.RenderHtml) 或 [`SerializeJson`](api/fuzzy1337.report_formats.md#fuzzy1337.report_formats.SerializeJson)。 |

这些接口的稳定性等级为 Experimental。开发扩展前，请查阅
[兼容性政策](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md)。
对目标发起检查时，须满足[范围 API](api/fuzzy1337.scope.md)与执行策略规定的授权要求。

<a id="start-with-a-saved-report"></a>

## 打开第一份离线报告 { #try-the-release }

请按照[操作指南的快速入门](https://fuzzy-technologies.com/1337/guide/zh-cn/quickstart/)
中的安装步骤，在 CPython 3.13 或更新版本的干净环境中安装经过审查的社区版 wheel。
激活该环境后，即可按原样运行以下命令。若直接使用快速入门中的解释器，请将各命令中的
`python` 替换为 Linux 或 macOS 上的 `.venv-demo/bin/python`，
或 PowerShell 中的 `.\.venv-demo\Scripts\python.exe`。
请选择可以新建 `portal-review` 子目录的工作目录。

```sh
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

在浏览器中打开 `portal-review/reports/overview.html`。演示读取七条内置的
合成输入记录。其中六条已完成评估，第 5 条的结果仍为未知。概览列出七项
信息级发现（Findings）。在 **Findings** 中任选一项，记下对应的输入编号。
在 **Evidence** 中展开 **Technical evidence**，然后在 **Saved input SHA-256**
列表中找到该输入。将输入编号和摘要与 `portal-review/scan-summary.json` 中的记录核对。
[已保存网页响应演示指南（英文）](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md)
逐一说明这些输入记录。

交接结果时，请提供完整的 `portal-review/` 目录。在该目录的上一级重新打开
带有证据的工作区，然后将保存的模型导出到新的 JSON 文件。

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

<a id="interpret-a-source-score-in-python"></a>

## 对照原始评分与观测结果 { #next-development-assessment }

[五级严重性 API](api/fuzzy1337.assessments.md) 分别记录原始 CVSS 评分、
各严重性等级的隶属度和目标风险。
[评估操作指南（英文）](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/)
介绍如何查看发现、候选情报关联和离线 HTML 报告。

使用开发版 wheel 时，请保留经过审查的确切 Git 提交和 wheel 文件。
多个开发构建可能使用同一个软件包版本号。

## 覆盖规则 { #coverage-rule }

构建过程对安装在干净环境中的 wheel 进行静态分析，并据此生成 API 条目。
俄语和简体中文页面会明确标出尚无当前获批译文时所用的英文内容。

API 覆盖清单为每个项目模块指定编写的参考页面或说明排除理由。
搜索索引包含所有已编写参考文档的模块。构建过程使用行内公式 $x$
及以下公式验证本地托管的 MathJax 渲染器。

$$
x^2
$$

<a id="language-and-edition"></a>

## 产品网站与文档语言 { #product-site-and-language-routes }

- [产品概览](/1337/zh-cn/)
- [文档版本](/1337/versions/zh-cn/)
- [English API reference](/1337/api/latest/en/)
- [Русский](/1337/api/latest/ru/)
- [简体中文](/1337/api/latest/zh-cn/)
