---
layout: guide
lang: zh-CN
title: 快速入门
translations: "/quickstart/"
---

# 快速入门

需要 CPython 3.13 或更高版本。在 PyCharm 中，进入用于保存示例的目录并打开项目终端。

## 安装并核对版本

**Windows（PowerShell 或 PyCharm 终端）**

```powershell
py -3.13 -m venv .venv-demo
.\.venv-demo\Scripts\python.exe -m pip install 1337==0.4.0
.\.venv-demo\Scripts\python.exe -m fuzzy1337 --version
```

**Linux 或 macOS**

```sh
python3.13 -m venv .venv-demo
.venv-demo/bin/python -m pip install 1337==0.4.0
.venv-demo/bin/python -m fuzzy1337 --version
```

在 PyCharm 中将刚创建的 `python.exe` 或 `bin/python` 设为项目解释器。

版本命令应输出 `1337 0.4.0`。如需使用本地 wheel，请从[发布文件](https://github.com/Fuzzy-Technologies/1337/releases/tag/v0.4.0)下载 wheel 和 `SHA256SUMS`，核对 SHA-256 后，重新运行上述安装命令，将 `1337==0.4.0` 替换为 `./1337-0.4.0-py3-none-any.whl`。

## 打开第一份报告

在尚无 `portal-review` 子目录的位置运行内置示例。

**Windows**

```powershell
.\.venv-demo\Scripts\python.exe -m fuzzy1337 demo saved-web portal-review --json
```

**Linux / macOS**

```sh
.venv-demo/bin/python -m fuzzy1337 demo saved-web portal-review --json
```

用浏览器打开 **`portal-review/reports/overview.html`**。七条已保存的输入中有六条可评估。第 5 条记录缺少判断该 Cookie 是否适用的信息，因此结果为未知。选择一条发现，将其输入编号和 SHA-256 与 `scan-summary.json` 中的记录核对。

## 交接工作区

完整复制 `portal-review` 目录。在新位置从其父目录运行以下命令，检查工作区和证据。

**Windows**

```powershell
.\.venv-demo\Scripts\python.exe -m fuzzy1337 workspace open portal-review/workspace --json
```

**Linux / macOS**

```sh
.venv-demo/bin/python -m fuzzy1337 workspace open portal-review/workspace --json
```

[逐条阅读示例（英文）](../../en/saved-web/) · [导出报告（英文）](../../en/reports/)
