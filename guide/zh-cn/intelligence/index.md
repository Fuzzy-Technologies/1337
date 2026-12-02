---
layout: guide
lang: zh-CN
title: 本地情报命令
translations: "/intelligence/"
---

<a id="local-intelligence-commands"></a>

# 本地情报命令

`1337 intel` 是实验性的离线产品接口。它将一个显式选择的本地 CVE、CWE、KEV 或 EPSS 文档导入现有工作区，并保留原始证据、规范化快照和终态回执。它不会访问声明的 URL、查找最新来源或自动补充发现。

独立的[选定 EPSS gzip 配置](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/INTELLIGENCE_EPSS_SELECTION.md)增加了 `intel epss import|inspect`，可显式选择标识符并使用独立的保全引用。其回执不进入下文所述的旧版快照和应用流程。新增的[固定 HTTPS 配置](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/INTELLIGENCE_EPSS_HTTPS.md)使用单独的 `intel epss https fetch|inspect` 命名空间，并保全原始远程资料。独立的[选定 CVE HTTPS 配置](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/INTELLIGENCE_CVE_HTTPS.md)提供 `intel cve https fetch|inspect`，用于一条明确固定的已发布 5.2 版记录。

先用 `1337 workspace create` 创建工作区。导入所需的来源归属必须全部显式提供。以下示例使用一个自有的合成 EPSS 测试样例。

```bash
1337 intel import ./workspace ./owned-scores.csv \
  --feed first-epss-csv --catalog-version synthetic-1 --origin synthetic \
  --publisher 'Owned synthetic fixture' --source-url https://example.invalid/scores.csv \
  --license-name 'Apache-2.0 synthetic fixture' \
  --license-url https://example.invalid/LICENSE --scope scope:owned \
  --max-bytes 1048576 --json
```

支持的情报源名称为 `cve-record-5`、`cwe-xml-7`、`cisa-kev-json` 和 `first-epss-csv`。`--catalog-version` 必须符合所选解析器的版本契约。`--origin` 可为 `synthetic` 或 `external`。归属由调用方声明，不构成对发布者的认证。可选的 `--expected-sha256` 用于固定所选文件的精确字节。`--max-bytes` 为正数，默认且最高为 16 MiB。文件过大时会产生失败回执，至多保留上限所允许的原始字节。接收时间戳在导入时记录，操作员不能自行提供。

保存成功输出中的 `snapshot_id` 和 `receipt_id`。两者均为不可变的采集清单标识符，格式为 `sha256:<64 lowercase hex digits>`，即 `sha256:` 后接 64 个小写十六进制字符。显式选择这两个标识符以核验原始来源和回执。

```bash
1337 intel inspect ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --json
```

将占位符替换为输出中的完整摘要。检查会核验所属工作区、原始清单和字节、来源的重新解析结果，以及选定的本地成功回执。它不写入状态。移动整个工作区可保留这些标识。仅将制品复制到另一工作区不会转移归属。导入失败时，输出终态和已保留的记录标识符。失败的导入不能作为 `inspect`、`preview` 或 `apply` 已通过核验的选项。

`inspect`、`preview` 和 `apply` 先通过现有的字节受限存储选取并读取快照和回执。显式通过 `Get` 取回原始记录或调用 SDK 重新解析原始来源之前，选择过程会核对回执的整数型字节上限（1 字节至 16 MiB）、有限接收超时（0.05 至 60 秒）、可选的预期 SHA-256 摘要及快照声明的原始记录引用大小是否超出该上限。此后仍须核验所属原始清单、字节完整性和精确的重新解析结果。

<a id="selected-source-details"></a>

## 所选来源的详细信息

默认检查仍返回现有的受限终态摘要。可显式选择一个或多个 CVE/CWE 标识符查看来源声明，无需输出整个目录。

```bash
1337 intel inspect ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --identifier CVE-1900-9999 --json
```

重复使用 `--identifier` 可指定至多 64 个不同的标识符。标识符区分大小写。格式错误、重复或超量的选择会在核验来源之前失败。所选详情文档的总大小上限为 1 MiB。输出超限时返回 `inspection-limit`，不会悄然截断记录。标识符不会根据产品、服务横幅、描述或其他记录推断。

仅在选定标识符进行检查时，终态 JSON 才会增加实验性的 `details` 配置 `1`。它保留原始快照引用，统一记录来源、许可证和导入归属，并列出请求的标识符、未匹配的标识符及所选规范化记录。`target_applicability="not-evaluated"` 和 `publisher_authentication="not-assessed"` 仍会明确给出。目录中缺少条目，不能据此认定没有漏洞、利用活动或风险。省略 `--json` 可查看文本摘要，其中说明每种情报源的含义。

至少匹配一个标识符时，文本摘要会展示已保留的原始来源字节经核验的 SHA-256。JSON 中也可通过 `source_sha256` 查看该值。`raw_id` 标识已保留的证据清单。

对于匹配的 EPSS 记录，文本摘要把发布者评分的时间戳规范化为 UTC，并同时显示概率和百分位。该时间戳来自记录的 `effective_at` 字段。对于匹配的 KEV 记录，文本摘要显示目录中的修复截止日期和所要求的措施。日期来自记录的 `due_date` 字段。

对于选中的 CVE Record `5.2`/`5.2.0`，`cve_source_profiles` 提供现有的独立检查结果，无需重复快照。

- `applicability.containers` 保留有序的 CNA/ADP 提供方及来源中的产品声明，包括确切的 `affected`、`unaffected` 和 `unknown` 状态。这些是来源对版本作出的声明，不能用来直接判定目标。
- `cvss2.assessments` 保留来源的封装和声明的分数。`cvss2.base_calculations` 则通过 `assessment_index`、`algorithm` 和整数 `base_score_tenths` 单独关联现有的精确基础分计算结果。计算分数不会覆盖或修正来源分数。
- CVSS 3/4 的来源评估在 `records[].data.cvss` 中各自保留版本、向量、来源基础分和评估方，不会合并。

较旧但受支持的 CVE 格式保留常规声明，并将附加配置标为 `unsupported-format`。当来源超出某个附加严格读取器所支持的结构时，该读取器可能报告 `unsupported-content`，且不返回声明。其他独立读取器及经核验的基础声明仍可使用，整个发布者文档不会因此被判无效。被拒绝的 CVE 不会返回肯定性的产品或评分评估。所选 CVE 未匹配时，不会披露无关的产品或评分配置。

检查不写入模型状态，也不会授予适用性评审或执行批准。迁移整个所属工作区之后仍可离线检查。

保存候选观察记录之前，可针对已有证据关联的发现预览所选快照。

```bash
1337 intel preview ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --finding object:FINDING_DIGEST \
  --identifier CVE-1900-9999 --identifier CWE-89 --expected-revision 3 \
  --as-of 2026-10-15T00:00:00Z --max-age-seconds 86400 \
  --scope scope:owned --run run:explicit-review --json
```

预览会核验原始来源和回执、选中的已保存发现及预期修订，并调用与 `apply` 相同的提案生成组件。其 `preview` 配置列出新的候选观察记录，包括准确的来源和证据链接、明确未匹配的标识符、记录年龄及是否过期。这一只读结果将 `model_commit` 保持为 `not-attempted`，将 `model_revision` 保持为已保存的修订。`proposed_revision` 描述尚未保存的提案。重复同一次未保存的预览会得到一致结果。如果已经保存了完全相同的解释，则报告 `already_applied=true`，不会产生新观察记录。输出超限即失败，不打印部分结果。

预览和应用接受同一系列的原始本地快照。移动工作区后，预览仍可使用已保留的来源，且不会刷新来源。预览时的修订检查不会预留未来的写入。应用时会在保存前再次核验修订。

只能把所选快照应用到已有证据关联的发现，并须显式提供解释与模型并发控制所需的输入。

```bash
1337 intel apply ./workspace --snapshot sha256:SNAPSHOT_DIGEST \
  --receipt sha256:RECEIPT_DIGEST --finding object:FINDING_DIGEST \
  --identifier CVE-1900-9999 --expected-revision 3 \
  --as-of 2026-10-15T00:00:00Z --max-age-seconds 86400 \
  --scope scope:owned --run run:explicit-review --json
```

将标识符、解释时间和修订号替换为实际选定的值。可重复使用 `--identifier` 以提供多个精确标识符，总数仍不得超过 64 个。`--as-of` 必须是带明确 UTC 偏移的完整时间戳，且不得早于来源采集时间。须以秒显式指定时效预算，范围为零至十年。过期和未匹配的标识仍可在保存的观察记录中查看，但不构成利用适用性或经过评审的关联。应用操作保留发现的严重性、置信度、处置状态和原始证据。重放完全相同的解释不会产生变更。

在 `1337 shell` 中也可使用同样的命令，且须显式指定全部参数。交互环境中的选择不会隐式提供工作区、发现、来源或批准。历史记录仅保留 `intel` 命名空间。通过 `1337 intel import --help`、`inspect --help`、`preview --help` 或 `apply --help` 查询各操作的必需参数。

JSON 模式输出一个符合第 1 版结构的终态文档。成功时退出码为 0，设置无效时为 2，采集、完整性核验或模型存储失败时为 4，中断时为 130。输出包含采集记录标识、来源摘要和计数、实际时间戳，以及保存时确认的模型修订号。输出不含来源正文或文件名。模型保存可能已经完成，但确认回执失败。遇到 `model_commit: unknown` 时，应先重新打开已保存的模型，再决定是否重试。报告失败也不意味着此前发布的全部证据均已回滚。

参见 [ADR 0069](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/adr/0069-explicit-local-intelligence-cli.md) 和[采集契约](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/adr/0060-bounded-intelligence-snapshot-acquisition.md)。[ADR 0123](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/adr/0123-selected-intelligence-inspection.md) 定义所选详情及其有限的来源和输出边界。[ADR 0149](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/adr/0149-read-only-finding-intelligence-preview.md) 定义不保存发现变更的预览，以及预览结果如何与应用提案保持一致。
