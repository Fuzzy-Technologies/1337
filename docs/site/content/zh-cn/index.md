# 1337 API 参考 { #1337-api-reference }

![Fuzzy Technologies 的 1337 Security Workbench](assets/images/1337-logo.png)

本参考文档介绍社区版的 Python 接口。开发扩展前，请查阅
[兼容性政策](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/COMPATIBILITY.md)，
确认所用接口的稳定性等级。

构建过程对安装在干净环境中的 wheel 进行静态分析，并据此生成 API 条目。
俄语和简体中文页面会明确标出尚无当前获批译文时所用的英文内容。

## 打开第一份离线报告 { #try-the-release }

请在 CPython 3.13 或更新版本的干净环境中安装经过审查的社区版 wheel。
[操作指南的快速入门](https://fuzzy-technologies.com/1337/guide/zh-cn/quickstart/)
介绍了解释器配置和安装步骤。记录版本号，并选择一个尚未使用的输出目录。

```sh
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

在浏览器中打开 `portal-review/reports/overview.html`。演示读取七条内置的
合成输入记录。其中六条已完成评估，第 5 条的结果仍为未知。概览列出七项
信息级发现（Findings）。在 **Findings** 中任选一项，将其输入编号和
SHA-256 摘要与 `portal-review/scan-summary.json` 中的记录核对。
[已保存网页响应演示指南（英文）](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/SAVED_WEB_SCAN_DEMO.md)
逐一说明这些输入记录。

请保留完整的 `portal-review/` 目录，以便重新打开模型并查看关联证据。
再次导出时，请使用新的输出文件名。

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format json --output reopened-model.json --json
```

## 对照原始评分与观测结果 { #next-development-assessment }

[五级严重性 API](api/fuzzy1337.assessments.md) 分别记录原始 CVSS 评分、
各语言等级的隶属度和目标风险。
[评估操作指南（英文）](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/)
介绍如何查看发现、候选情报关联和离线 HTML 报告。

使用开发版 wheel 时，请保留经过审查的确切 Git 提交和 wheel 文件。
多个开发构建可能使用同一个软件包版本号。

## 创建并重新打开工作区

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

示例输出 `1` 并清理临时工作区。请参阅
[工作区 API](api/fuzzy1337.workspace.md)、[范围 API](api/fuzzy1337.scope.md)、
[模型 API](api/fuzzy1337.model.md) 和 [证据 API](api/fuzzy1337.evidence.md)。
这些接口的稳定性等级为 Experimental。执行检查须满足范围和策略约定的
授权要求。

## 覆盖规则 { #coverage-rule }

API 覆盖清单为每个项目模块指定编写的参考页面或说明排除理由。
搜索索引包含所有已编写参考文档的模块。构建过程使用行内公式 $x$
及以下公式验证本地托管的 MathJax 渲染器。

$$
x^2
$$

## 产品网站与文档语言 { #product-site-and-language-routes }

- [产品概览](/1337/zh-cn/)
- [English API reference](/1337/api/latest/en/)
- [Русский](/1337/api/latest/ru/)
- [简体中文](/1337/api/latest/zh-cn/)
