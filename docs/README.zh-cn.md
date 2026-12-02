# 1337 Security Workbench

[English](../README.md) · [Русский](README.ru.md) · **简体中文**

![Fuzzy Technologies 的 1337 Security Workbench](https://fuzzy-technologies.com/1337/static/images/1337-logo.png)

[产品网站](https://fuzzy-technologies.com/1337/zh-cn/) · [0.4.0 快速入门](https://fuzzy-technologies.com/1337/guide/zh-cn/quickstart/) · [0.4.0 使用指南](https://fuzzy-technologies.com/1337/guide/zh-cn/) · [最新 Python API 参考（英文内容）](https://fuzzy-technologies.com/1337/api/latest/zh-cn/) · [文档版本](#文档版本) · [版本说明与下载（英文）](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0)

1337 是面向安全工程师、AI 智能体和 CI/CD 流水线的本地安全工作台，用于安全评估和调查。从已保存的安全发现入手，追溯原始证据，再把完整的评估目录交给同事，让对方可以离线核验记录并重新生成报告。

## 打开第一份报告

请使用 **CPython 3.13 或更高版本**的新虚拟环境，并选择尚无 `portal-review` 子目录的位置。版本命令应输出 `1337 0.4.0`。安装完成后，演示使用软件包内置的记录离线运行。[Windows、PyCharm、Linux 和 macOS 的设置步骤](https://fuzzy-technologies.com/1337/guide/zh-cn/quickstart/) · [PyPI 软件包](https://pypi.org/project/1337/0.4.0/)

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
python -m fuzzy1337 demo saved-web portal-review --json
```

在浏览器中打开 **`portal-review/reports/overview.html`**。七条内置的门户记录涵盖重定向、登录表单、Cookie 和缓存设置。其中六条可以评估。第 5 条记录缺少判断该 Cookie 是否适用的信息，因此结果保留为未知。选择**七项提示性发现**中的任何一项，都可以回溯到输入编号和 SHA-256 摘要。[逐条阅读示例（英文）](https://fuzzy-technologies.com/1337/guide/en/saved-web/)

## 如何使用评估结果

- **比较两次观测。** 一条重定向全程使用 HTTPS，另一条从 HTTPS 跳转到 HTTP。在 HTML 中可以并排查看两条记录，JSON 则提供差异和两份输入的摘要。[比较已保存的响应（英文）](https://fuzzy-technologies.com/1337/guide/en/saved-responses/)
- **核对分数的来源。** 导入一条独立的虚构 CVE 教学记录，查看其 **CVSS 3.1 基础分 8.1**。原有的七项发现仍然是提示级。选定的 CVE、CWE、CISA KEV 和 EPSS 记录也可以追溯到发布者和数据版本。[CVE 教学示例（英文）](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [情报来源（英文）](https://fuzzy-technologies.com/1337/guide/en/intelligence/)
- **保留发现的历史。** 对同一对象的同一位置执行同一项检查时，多次观测可以归入一项发现，各自的来源和证据仍然保留。与标准的映射还会记录版本、依据和审核状态。[发现的标识与证据（英文）](https://fuzzy-technologies.com/1337/guide/en/findings/) · [标准映射（英文）](https://fuzzy-technologies.com/1337/guide/en/standards/)
- **交接给同事或 CI。** 复制整个 `portal-review/` 目录，让输入、报告和工作区一起移交。在副本上可以重新打开工作区，将同一模型导出为 HTML、JSON、SARIF 或 JUnit。每次导出都请使用新的文件名。[报告格式（英文）](https://fuzzy-technologies.com/1337/guide/en/reports/)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
python -m fuzzy1337 report export portal-review/workspace --format junit --output review.junit.xml --json
```

[与 AI 助手一起审阅](https://fuzzy-technologies.com/1337/guide/zh-cn/agents/) · [在 CI 中核验结果](https://fuzzy-technologies.com/1337/guide/zh-cn/ci/) · [项目愿景（英文）](https://fuzzy-technologies.com/1337/guide/en/vision/) · [公开路线图](https://github.com/Fuzzy-Technologies/1337/milestones)

## 文档版本

- **0.4.0** · [使用指南](https://fuzzy-technologies.com/1337/guide/zh-cn/) · [Python API 参考（英文）](https://fuzzy-technologies.com/1337/api/0.4.0/zh-cn/) · [v0.4.0 标签下的文档（英文）](https://github.com/Fuzzy-Technologies/1337/tree/v0.4.0/docs)
- **0.3.0** · [使用手册](https://fuzzy-technologies.com/manuals/1337/0.3.0/zh-cn/) · [Python API 参考（英文）](https://fuzzy-technologies.com/1337/api/0.3.0/zh-cn/) · [发布说明（英文）](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.3.0)

[兼容性（英文）](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/docs/COMPATIBILITY.md) · [安全政策（英文）](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/SECURITY.md) · [Apache 2.0 许可证](https://github.com/Fuzzy-Technologies/1337/blob/v0.4.0/LICENSE)
