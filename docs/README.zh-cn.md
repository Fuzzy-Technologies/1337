# 1337 Security Workbench

[English](../README.md) · [Русский](README.ru.md) · **简体中文**

![Fuzzy Technologies 的 1337 Security Workbench](site/content/en/assets/images/1337-logo.png)

**1337 Security Workbench** 是 Fuzzy Technologies 开发的本地安全工作台。工程师可以从一项发现追溯到原始证据，AI 助手可以引用同一条记录，CI 可以把整个工作空间随构建产物归档。即使目标系统已经离线，团队仍然可以继续复核。

[Community 0.4.0 版本说明（英文）](releases/v0.4.0.md) · [产品网站](https://fuzzy-technologies.com/1337/zh-cn/) · [使用手册](https://fuzzy-technologies.com/1337/guide/zh-cn/) · [Python API 参考](https://fuzzy-technologies.com/1337/api/latest/zh-cn/) · [Apache 2.0 许可证](../LICENSE)

## 打开第一份报告

创建并激活一个 **CPython 3.13 或更高版本**的虚拟环境。先在 [PyPI](https://pypi.org/project/1337/) 确认 0.4.0 已发布，再安装该版本。如果使用 0.3.0，请参阅[对应的快速入门](https://fuzzy-technologies.com/manuals/1337/0.3.0/zh-cn/quickstart/)。第二条命令应输出 `1337 0.4.0`。

```sh
python -m pip install 1337==0.4.0
python -m fuzzy1337 --version
```

该版本依赖 FuzzyRoutines 2.1.0。手动安装时，可以从 [GitHub 发布页](https://github.com/Fuzzy-Technologies/1337/releases)下载 wheel，然后[校验并安装下载的 wheel（英文）](https://fuzzy-technologies.com/1337/guide/en/quickstart/#install-a-reviewed-wheel)。

在当前目录中运行以下命令。请使用尚不存在的输出目录 `portal-review`。

```sh
python -m fuzzy1337 demo saved-web portal-review --json
```

用浏览器打开 **`portal-review/reports/overview.html`**。演示离线读取七份经过脱敏的模拟记录，涵盖重定向、登录表单、Cookie 和缓存设置。其中六份可以评估。另一份记录无法确定 Cookie 是否适用，因此结果保留为未知。报告中的七项提示性发现都可以追溯到对应的输入记录。

## 接下来可以做什么

- **比较两份记录。** 一条重定向全程使用 HTTPS，另一条从 HTTPS 跳转到 HTTP。可以在 HTML 中并排查看，也可以让 CI 从 JSON 中读取差异和两份输入的哈希值。[比较示例（英文）](https://fuzzy-technologies.com/1337/guide/en/saved-web/#show-how-ci-can-compare-two-observations)
- **弄清评分的来源。** 在教学示例中，检测器将 Git 元数据暴露的严重性定为低（LOW）。CVSS 8.1/10 来自另一条虚构的 CVE 教学记录。报告分别列出两者，并用 FuzzyRoutines 的五级尺度解读来源记录中的分数。还可以核对选定的 CVE、CWE、CISA KEV 和 EPSS 记录的来源和数据版本。[评估示例（英文）](https://fuzzy-technologies.com/1337/guide/en/guided-assessment/) · [情报来源（英文）](https://fuzzy-technologies.com/1337/guide/en/intelligence/)
- **复核已有文件。** 可以读取 CycloneDX 1.6 软件物料清单、SARIF 2.1.0 报告和 RFC 5424 syslog 日志中受支持的记录。导入时会保存原文件，以便日后校验。[CycloneDX](https://fuzzy-technologies.com/1337/guide/en/cyclonedx/) · [SARIF](https://fuzzy-technologies.com/1337/guide/en/sarif/) · [Syslog](https://fuzzy-technologies.com/1337/guide/en/syslog/)
- **把复核工作交给同事。** 复制整个 `portal-review/` 目录即可带走输入记录、报告和工作空间。在副本上运行以下命令，可以离线校验证据。[演示指南（英文）](https://fuzzy-technologies.com/1337/guide/en/saved-web/) · [报告格式（英文）](https://fuzzy-technologies.com/1337/guide/en/reports/)

```sh
python -m fuzzy1337 workspace open portal-review/workspace --json
```

## 选择适合你的指南

[工程师](https://fuzzy-technologies.com/1337/guide/zh-cn/quickstart/)可以在浏览器或交互式命令行中复核发现。[AI 智能体（英文）](https://fuzzy-technologies.com/1337/guide/en/agents/)可以在答复中引用具体输入的哈希值。[CI（英文）](https://fuzzy-technologies.com/1337/guide/en/ci/)可以保留报告并按团队的规则判断结果。对运行中的系统执行检查，需要明确范围并获得批准。

**安全对象模型**把资产、服务、端点、发现和证据关联起来。项目计划在同一个模型上，为渗透测试、数字取证与事件响应（DFIR）、DevSecOps 和紫队协作提供各自的分析视图。

[项目愿景（英文）](https://fuzzy-technologies.com/1337/guide/en/vision/) · [公开路线图](https://github.com/Fuzzy-Technologies/1337/milestones) · [架构决策（英文）](adr/) · [兼容性（英文）](COMPATIBILITY.md)

对于旧版本，请参阅 [0.3.0 使用手册](https://fuzzy-technologies.com/manuals/1337/0.3.0/zh-cn/)或 [v0.2.1 文档](https://github.com/Fuzzy-Technologies/1337/tree/v0.2.1/docs)。
[开发规范（英文）](../DEVELOPMENT_PROTOCOL.md) · [发布流程（英文）](RELEASE_WORKFLOW.md) · [安全政策（英文）](../SECURITY.md)
