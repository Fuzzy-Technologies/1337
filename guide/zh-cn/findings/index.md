---
layout: guide
lang: zh-CN
title: 规范化发现
translations: "/findings/"
---

<a id="canonical-findings"></a>

# 规范化发现

`fuzzy1337.findings` 是一项实现了 [ADR 0027](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/adr/0027-canonical-evidence-linked-findings.md) 的**实验性**库契约。发现是现有[安全对象模型](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/docs/SECURITY_MODEL.md)中的有类型对象，由同一工作区管理，并由同一个 `LocalModelStore` 保存。该契约提供规范化、去重、证据关联和处置状态转换。扫描、目标修复和执行授权由其他组件负责，此契约不提供 CLI。

<a id="identity-and-normalized-fields"></a>

## 标识与规范化字段

`Finding(subject_reference, check_id, location_key, summary, provenance, ...)` 表示一条带来源归属的解释。`subject_reference` 必须标识同一工作区模型中已存在的非发现对象。负责摄取的第一方组件提供规范的 `check_id` 和 `location_key`。提供方的标识符需要显式映射，不可直接按同义处理。

`Fingerprint()` 对包含 `namespace: "finding"`、`subject_reference`、`check_id` 和 `location_key` 的规范 UTF-8 JSON 计算哈希，返回小写 SHA-256 摘要。`ToObject(workspace_id)` 将该指纹用作 `ObjectKind.FINDING` 的自然键，取得现有安全对象模型的 `object:<sha256>` 引用。主体、检查、位置和工作区保持各自独立。提供方名称、摘要、严重性、置信度、处置状态、采集时间和证据字节均不改变标识。

| 字段   | 契约                                                           |
| ---- | ------------------------------------------------------------ |
| 摘要   | 非空、单行的规范化解释                                                  |
| 严重性  | `unknown`、`informational`、`low`、`medium`、`high` 或 `critical` |
| 置信度  | `[0, 1]` 范围内的有限数值。拒绝布尔值和数字字符串                                |
| 状态   | `open`、`confirmed`、`dismissed` 或 `resolved`                  |
| 状态原因 | 必须说明已判定状态或带来源归属的重新开启决定                                       |
| 修复建议 | 可选的摘要、有序建议步骤及规范引用文本                                          |
| 来源归属 | 现有的 `ModelProvenance` 记录及有类型的证据引用                            |

置信度是带来源归属的估计值。核心组件不负责计算这一概率，在规范化过程中也不会提高置信度或提升终态。修复建议仅作为参考数据，不会执行。字段不可变，并受现有 64 KiB 属性大小上限约束。原始字节保留在证据存储中，每条已保存的发现须至少关联一项证据引用。操作员更新发现时可复用该对象已保留的证据。

`ToAttributes()` 生成独立的第 1 版发现属性结构，见 [`contracts/finding.schema.json`](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/contracts/finding.schema.json)。`FromAttributes()` 和安全对象模型的通用读取流程均会重新计算指纹，并拒绝未知或缺失字段、不受支持的版本、无类型值及不匹配的标识。JSON Schema 验证字段结构。运行时还会检查指纹、属性总大小、主体是否属于同一工作区、证据关联和处置状态转换。[`contracts/examples/finding.json`](https://github.com/Fuzzy-Technologies/1337/blob/65ebb200ed4b6024598707f4e45e8bef663d1c3b/contracts/examples/finding.json) 是一个预期标识已知的属性样例。完整的证据关联还需要相应的工作区。

现有模型封装仍使用第 1 版。以前有效的快照仍然有效，不包含发现的快照保留原有序列化形式。旧实现会拒绝新的对象类型，以免按错误的类型悄然解释。

<a id="detector-ingestion-and-deduplication"></a>

## 检测结果的摄取和去重

`ApplyFindings(state, findings)` 接收由带证据关联、未经判定且状态为 `open` 的检测结果组成的有序元组，并返回新的不可变 `ModelState` 和 `ModelDelta`。指纹相同的结果更新同一个规范对象。不同采集的来源归属及实际传入的属性文档仍以 `finding-detection` 观察记录保留。现有安全对象模型的补丁观察记录也会保留。当前元数据按新解释的传入顺序更新。精确重放已记录的检测时，较新的元数据和人工判定会保留，也不会产生新修订。重新发现同一结果时，保留操作员已有的处置状态。本次未检出也不会自动将发现标为已解决。

`ApplyVerifiedFindings(state, findings, workspace_root)` 先验证工作区归属，再通过 `LocalEvidenceStore.Read` 检查每项传入制品。制品缺失、损坏、大小不符或不安全时，在生成任何模型更新之前即失败。批次内共用的制品只读取一次。此函数不写入数据。使用 `LocalModelStore.Save` 保存返回的状态转换，并传入返回的前一修订号。范围、策略及执行器权限仍由上游组件管理。

纯函数 `ApplyFindings` 验证证据引用时不会读取字节。只有引用不足以证明完整性。摄取本地采集证据时，应使用有字节核验的入口。重新打开模型状态不会逐一复核原始制品，缺失证据仍会产生明确的证据存储错误。

现有 SDK 的 `NormalizedFinding` 是与提供方无关的封装。负责摄取的第一方组件把其中的类型、主体、严重性、置信度和位置映射到规范契约。`ModelState.ApplyAdapterResult` 继续消费观察和补充信息，发现封装保持原样。提供方无权自行选定工作区中的规范标识，也不能另建存储。

<a id="explicit-disposition-transitions"></a>

## 显式处置状态转换

`TransitionFinding(state, reference, status, provenance, reason)` 应用一项显式且带来源归属的操作员决定。之前的采集及证据历史继续保留，新补丁只记录这次决定提供的归属信息。必须说明原因，来源归属本身不授予权限。`finding-disposition` 观察记录按主体、请求的状态、原因和来源归属来识别该决定，与可变的检测元数据无关。精确重放该决定时，更晚的人工判定和元数据会保留，也不会产生新修订。有意重复作出决定时，要提供新的归属信息，例如新的 `run_reference` 或观察时间。

- 新发现的初始状态为 `open`。
- 处于 `open` 或 `confirmed` 的发现可转为 `open`、`confirmed`、`dismissed` 或 `resolved`。
- 处于 `dismissed` 或 `resolved` 的发现可维持现有处置或显式重新开启。改为其他处置前须先重新开启。
- 摄取检测结果不能进行人工判定，也不能自动重新开启发现。

通用的 `ModelState.Apply` 更新执行相同的生命周期和发现结构约束。已持久化且经过判定的发现仍可读取。`Findings(state, status=None)` 从同一快照投影出有类型的发现，并可按状态筛选。此操作不创建第二份权威状态、数据库或提供方缓存。

<a id="focused-verification"></a>

## 专项验证

```bash
uv run --locked --extra dev pytest -o addopts='' \
  tests/unit/test_findings.py \
  tests/contract/test_finding_contract.py \
  tests/integration/test_finding_persistence.py
```

测试覆盖纯契约和实际的工作区、证据与模型持久化，还包括提供方结果去重、处置状态保留、搬移后的工作区、执行失败归属、拒绝基于过期修订的写入，以及缺失或损坏的证据。测试不执行浏览器检查、扫描器或外部网络测试。
