# Saved response model persistence

Retain redacted scan evidence and information-level posture findings in a new
canonical workspace. The saved-input scope carries local provenance.
Pass the reduced result from `BuildSavedWebScan`. Persistence verifies the
complete schema, supported profile codes, input positions and unique digests,
and recomputed counts before creating the workspace. It uses the same validated
snapshot for retained bytes and the canonical model.

::: fuzzy1337.web_saved_scan_model
