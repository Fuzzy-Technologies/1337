# Supplied session and credential-form posture

`AssessSessionCookiePosture` reviews the operator's pre-redacted session
cookie attribute facts, including the SameSite=None and Secure combination.
Rows distinguish applicable, expired, unrelated and unresolved cookie context.
`AssessCredentialFormPosture` reviews the static credential forms in the
supplied HTML document. Both return fixed statuses and observations with
positions. Supported form actions can identify a declared origin change.

::: fuzzy1337.web_session_posture
