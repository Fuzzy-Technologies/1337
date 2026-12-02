# 确定性报告格式

[`RenderHtml()`](#fuzzy1337.report_formats.RenderHtml) 接收 `ReportSnapshot`，
以 UTF-8 字节串返回可离线查看的独立 HTML 报告。同一快照会产生相同的输出。
报告呈现留存的发现项、执行结果和证据引用的元数据，并显示已记录的证据完整性状态。
要在报告中标明证据字节已通过验证，请传入
[`VerifyReportEvidence()`](fuzzy1337.reporting.md#fuzzy1337.reporting.VerifyReportEvidence)
返回的快照。需要保存报告时，将返回的字节写入文件。

输入类型无效或输出超过 32 MiB 时，引发 `ValueError`。

::: fuzzy1337.report_formats
