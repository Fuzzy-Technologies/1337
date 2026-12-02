---
layout: guide
lang: zh-CN
title: 离线标准映射
translations: "/standards/"
---

<a id="offline-standards-mappings"></a>

# 离线标准映射

`fuzzy1337.standards_mapping` 是一个采用第 1 版结构的实验性库，用于描述框架间的关系。它将上游分类项、控制项、依据、来源版本和评审归属与安全对象标识及原始证据分开保存。映射本身不证明通过认证或满足某项控制要求。

<a id="portable-contract"></a>

## 可移植契约

`StandardIdentity(family, catalog_version, external_id)` 保留精确的上游内容版本和条目标识符。内置候选系列为 `cwe`、`capec`、`attack`、`owasp-top10`、`owasp-asvs` 和 `nist-csf`。`atlas` 及将来的国家、监管或厂商标准系列可使用同一契约，无需改动核心标识。名称用于描述，库不会验证外部目录是否存在。

`MappingSource` 要求提供发布者、来源版本、HTTPS URL、来源定位信息和含时区偏移的采集时间。发布方固定了来源字节时，可用 `artifact_sha256` 保存这些实际字节的摘要。`None` 表示来源字节未固定。URL 不得含用户信息、查询、空白、反斜杠或无效端口，可用片段定位来源章节。URL 仅作为元数据保存，系统不会访问它。调用方负责确保来源归属字段真实且不含秘密信息。

`StandardsMapping` 声明两个不同的端点及一种有类型的关系，可选 `classified-by`、`related-attack-pattern`、`related-technique` 或 `relevant-control`。每项关系保留依据及 1 至 16 条互异的引文。其 SHA-256 内容引用以 `mapping:` 开头，涵盖上述全部字段。关系的方向或类型均不授予权限，也不表示控制要求已满足或已观察到利用行为。

未经评审的关系状态为 `candidate`。`MappingReview` 保存提供的 `approved` 或 `rejected` 决定、评审者、时间、外部决定引用和精确的内容引用。评审不得早于任何所引来源的采集时间。内容变更会使原评审失效。转换至 UTC 后超出有效范围时会报验证错误。验证只能证明记录在结构和时序上仍有效。调用方负责确认评审者身份、评审权限与决定。自动化流程不得代造人工批准。

`MappingPack` 声明映射包标识、版本和至多 1024 项映射。映射包引用绑定精确的内容和评审决定。发布变更后的内容或决定时，生产方要递增包版本。`ToBytes` 和 `FromBytes` 使用确定性的 UTF-8 JSON，大小上限为 1 MiB。导入拒绝未知结构或字段、重复键、非有限值、无效类型、重复标识及被篡改的引用。映射和引文内容等价时，排列顺序不会改变字节结果。`FromDict` 采用同样的有类型结构和记录数上限，字节大小上限适用于字节交换边界。模块不会写文件或执行在线同步。

<a id="finding-associations"></a>

## 与发现关联

负责发现的子系统传入其规范对象引用，以及带精确目录版本的显式分类项。`BindFindingMappings` 返回不可变的绑定，关联精确匹配的来源和所选映射包的摘要。默认只选择已批准的映射。使用 `include_candidates=True` 可在评审或探索性报告中如实显示候选状态，被拒绝的关系仍不会纳入。选择过程不会沿其他映射传递，也不会推断反向关系。调用方必须验证引用对象存在且确为发现。

`BindFindingObjectMappings` 直接接受规范的 `SecurityObject`，无需传入不透明引用。它先通过 `Finding.FromObject` 契约验证发现的结构和指纹，再按相同规则精确选择已批准的映射。对象是否属于该模型、分类项是否正确及原始证据是否完整，仍由调用方核验。调用方也须显式提供带版本的分类项。两个绑定函数均不改变发现状态或发布模型观察记录。

```python
from fuzzy1337.standards_mapping import (
    BindFindingMappings, CandidateBaseline, MappingPack, StandardIdentity,
)

pack = MappingPack.FromBytes(CandidateBaseline().ToBytes())
classifier = StandardIdentity("cwe", "4.20", "CWE-89")
synthetic_finding = "object:" + "a" * 64
assert BindFindingMappings(pack, synthetic_finding, classifier) == ()
candidates = BindFindingMappings(
    pack, synthetic_finding, classifier, include_candidates=True,
)
assert len(candidates) == 4
```

示例使用一个不透明的合成引用，无法据此确认真实发现或由证据支持的合规结果。

<a id="baseline-provenance-and-review-scope"></a>

## 基线来源与评审范围

`CandidateBaseline()` 创建五项待评审关系。这是一份有意限于特定范围、保留历史状态且带版本的基线。引文的来源字节未固定，也没有记录评审批准。以下关系并未穷尽框架间的映射。

| 来源标识                 | 目标标识                         | 关系                     | 依据                                |
| -------------------- | ---------------------------- | ---------------------- | --------------------------------- |
| CWE 4.20 / CWE-89    | OWASP Top 10 2021 / A03:2021 | classified-by          | 该类别的官方 CWE 列表                     |
| CWE 4.20 / CWE-89    | OWASP ASVS 4.0.3 / V5.3.4    | relevant-control       | 官方要求中的 CWE 列                      |
| CWE 4.20 / CWE-89    | CAPEC 3.9 / CAPEC-66         | related-attack-pattern | 官方的 Related Weaknesses 条目         |
| CWE 4.20 / CWE-89    | NIST CSF 2.0 / ID.RA-01      | relevant-control       | 1337 根据上下文作出的解释。单项发现不足以满足该成果要求    |
| CAPEC 3.9 / CAPEC-66 | ATT&CK 19 / T1190            | related-technique      | 1337 根据上下文作出的解释。公开暴露与利用行为均需另外提供证据 |

主要来源如下。

- [MITRE CWE-89，目录版本 4.20](https://cwe.mitre.org/data/definitions/89.html)。
- [OWASP Top 10 2021 A03](https://top10.owasp.org/2021/A03_2021-Injection/)。
- [OWASP ASVS 4.0.3 V5.3](https://github.com/OWASP/ASVS/blob/v4.0.3/4.0/en/0x13-V5-Validation-Sanitization-Encoding.md)。
- [MITRE CAPEC-66，目录版本 3.9](https://capec.mitre.org/data/definitions/66.html)。
- [NIST CSF 2.0，附录 A，印刷页码 18](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf)。
- [MITRE ATT&CK 19 T1190，技术版本 2.8](https://attack.mitre.org/versions/v19/techniques/T1190/)。

候选修订仍保留最初的状态，既无 ATLAS 关联，也无评审决定。`ReviewedBaseline()` 提供新增的 `0.2.0` 版，包含六项选定关系、七项原始来源的固定摘要、一项基于上下文的 ATLAS 关联，以及由外部记录的内容决定。此函数只读取一个大小受限的已安装包资源，并核验精确的包内容引用和批准状态。资源缺失或发生变化时会明确失败，不会回退到候选基线或获取来源。

[经评审的来源记录](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/STANDARDS_MAPPING_BASELINE.md) 区分发布者明确提供的对照关系与 1337 根据上下文作出的解释，并保留精确的来源定位信息、内容引用、采集摘要和评审归属。参见 [ADR 0063](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/adr/0063-reviewed-standards-baseline.md)。这份有限的历史基线不代表完整或自动更新的框架覆盖情况。来源摘要无法认证发布者，也不能核验安全证据。

今后显式感知版本的情报桥接组件可以独立使用这一契约。它不会导入尚未完成的 Intel 实现，也不会改变安全对象标识。
