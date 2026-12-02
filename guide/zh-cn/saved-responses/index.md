---
layout: guide
lang: zh-CN
title: 审查已保存的响应
translations: "/saved-responses/"
---

<a id="saved-response-review"></a>

# 审查已保存的响应

`1337 response` 审查和比较显式选择的已保存输入。每项操作输出一份 JSON 结果，可供本地检查或 CI 使用。输出注明输入依据，并保留仍无法判断的观察记录。

<a id="review-an-original-response-against-a-retained-fallback"></a>

## 将原始响应与已保留的回退响应比较

选择两份已确认的 `owned-content-response` 回执，分别来自操作员已经确认资源缺失的不同路径。再选择一份来自第三条路径的候选回执。该回执须来自同一工作区及源，且记录的范围引用须相同。

```sh
1337 response review-fallback "$WORKSPACE" \
  --missing-receipt "$MISSING_FIRST" --missing-receipt "$MISSING_SECOND" \
  --candidate-receipt "$CANDIDATE"
```

SDK 核验三项原始采集及其与已保存模型和工作区的关联。比较使用精确的正文摘要、大小和经过核验的媒体类型。候选响应与基线匹配时返回 `matches-fallback`。基线符合比较条件而候选响应不同时返回 `differs-from-fallback`，用于描述已保存响应的差异。对照响应正文为空或基线不一致时，返回 `unassessed` 并说明原因。结果标明这三份回执和已核验的修订。

<a id="review-supplied-posture-facts"></a>

## 审查提供的安全属性

提供一个预先脱敏的 UTF-8 JSON 观察文件。有效结果包含 `source_kind: operator-supplied` 和该文件精确的 SHA-256。输入上限为 512 KiB。

```sh
1337 response review-posture "$OBSERVATION_FILE"
```

<a id="redirect"></a>

### 重定向

重定向配置要求以下五个字段。

```json
{
  "schema_version": 1,
  "profile": "redirect",
  "source_url": "https://example.invalid/account",
  "status": 302,
  "location_values": ["/login"]
}
```

SDK 解释一份已保存响应中的 HTTP 状态码和选定的 Location 值。结果给出 Location 字段数量和固定分类，涵盖值缺失或含义不明确、目的地格式有误或不受支持、同源或跨源跳转，以及 HTTPS 降级。跨源结果只描述所记录的跳转，审查仅会读取所选观察记录。参见 [Location 字段定义](https://www.rfc-editor.org/rfc/rfc9110.html#name-location)。

<a id="session-cookies-and-credential-forms"></a>

### 会话 Cookie 和凭据表单

提供操作员选中的至多 128 个 Cookie 的预先脱敏属性。`secure` 或 `http_only` 的值未知时，使用 JSON `null`。`same_site` 可为 `strict`、`lax`、`none`、`omitted`、`invalid` 或 `unknown`，`applicability` 可为 `applicable`、`expired`、`unrelated` 或 `unknown`。只有在操作员明确知道 Cookie 用于其他目的（例如公共界面的显示偏好）时，才选 `unrelated`。无法确定其会话作用或适用性时，使用 `unknown`。此示例在 Cookie 属性之外还提供一份完整的脱敏 HTML 文档。

```json
{
  "schema_version": 1,
  "profile": "session",
  "cookie_facts": [
    {"secure": true, "http_only": true, "same_site": "lax", "applicability": "applicable"}
  ],
  "document_url": "https://example.invalid/account",
  "html": "<form action=\"/account\" method=\"post\"><input name=\"password\" type=\"password\"></form>"
}
```

只审查 Cookie 时，`document_url` 和 `html` 均用 `null`。审查会报告每个所选 Cookie 的位置和状态。已过期、不相关或适用性未知的 Cookie 不产生策略观察记录。适用的 Cookie 若同时满足 `same_site: "none"` 和 `secure: false`，则会报告 `missing-secure` 和 `same-site-none-without-secure`。后者标识具体的属性组合。若 `secure` 为 `null`，则无法确定是否存在该组合。结果描述提供的属性，无法据此确认浏览器接受、发送或身份验证情况。表单依据所选标记进行解释。结果涵盖不安全传输、GET 表单中的密码控件，以及声明的操作地址使用不同协议方案、主机或有效端口等情况。对身份提供方而言，跨源操作可以符合预期。标记或行为含义不明确时，结果为未知。参见 [Set-Cookie 属性](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)、[HTML 表单规范](https://html.spec.whatwg.org/multipage/forms.html#the-form-element)和 [URL 源规则](https://url.spec.whatwg.org/#origin)。

<a id="cache-policy"></a>

### 缓存策略

提供第 1 版结构、`cache` 配置、显式选择的布尔值 `sensitive`，以及 `cache_control_values` 数组。每个字符串对应一项已保存的 Cache-Control 字段值。若观察到没有该字段，则使用空数组。审查会报告所支持的敏感响应策略观察结果，并将含义不明确或不受支持的指令保留为未知。参见 [HTTP 缓存指令](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2)。

<a id="compare-two-saved-observations"></a>

## 比较两份已保存的观察记录

从重定向、会话或缓存配置中选择同一配置下的基线和候选记录。两份记录采用相同的筛选标准，才能让汇总后的变化具有可比性。

```sh
1337 response compare-posture "$BASELINE" "$CANDIDATE"
```

添加 `--output-html comparison.html`，即可在现有目录内新建一份独立报告。报告显示比较双方及各部分的结果，标准输出仍给出同一份 JSON 结果。

命令重新评估两份原始观察文件，分别返回各自的 SHA-256。它比较重定向类别和数量、Cookie 与表单的汇总观察结果，或所支持的敏感响应缓存观察结果。Cookie 和表单摘要按状态和观察结果计数。重新排列条目不会改变摘要。比较描述的是所选集合的整体情况，结果不包含具体位置或标识。

对缓存观察记录进行比较时，两侧均须指定为敏感内容，并且策略已经得到评估，才能确定变化。每侧均报告原始的 `sensitive` 声明和策略评估状态。适用的一侧列出观察到的代码，各计一次。若没有适用代码，则返回空对象。策略未知或所选内容不敏感时，返回 `observations: null`。HTML 分开显示两个观察代码。重新排列指令或只更改 max-age 的值时，受支持的观察结果可能保持不变。比较只说明提供的策略，不验证缓存的实际行为。

每项请求的比较均报告各自的结果。

| 结果           | 含义                      |
| ------------ | ----------------------- |
| `changed`    | 双方可比较，且观察结果的摘要不同。       |
| `unchanged`  | 双方可比较，且观察结果的摘要一致。       |
| `unassessed` | 一方或双方缺少足够的受支持信息，无法完成比较。 |

含义不明确或格式有误的重定向，以及未知的 Cookie 或表单观察结果，会使相应的比较处于未评估状态。若两份输入均只有 Cookie，则省略表单比较。若仅一侧缺少表单输入，则该侧摘要为 `null`。只要一个可比较的部分发生变化，汇总结果即为 `changed`。若仍有未知项，无法确定结果未变，则为 `unassessed`。所有请求的比较一致时，结果为 `unchanged`。如 CI 策略要求完整覆盖，可检查各部分的独立结果。

退出码 0 表示所选操作完成。退出码 2 表示参数或观察数据无效，包括观察文件缺失或混用了不同配置。所选 HTML 目标文件已存在时也返回 2。退出码 4 表示尚未核验已保留记录的保全关系，或存储操作失败。发布 HTML 时若被中断则返回 130。发布失败时会报告 `output_published`。如果失败前已将完整报告链接到目标位置，该值仍可为 `true`。

可使用[已保存响应的扫描器工作流](../saved-web/)评估多个显式选定的输入，并保留脱敏后的发现和报告。
