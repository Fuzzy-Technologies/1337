# fuzzy1337.model

This Experimental schema-v1 foundation owns provider-neutral security objects,
typed relations, immutable observations, deterministic identities, incremental
deltas, and portable model persistence for an existing workspace.

`ModelState.ApplyAdapterResult` requires explicit first-party identity bindings and
provenance matching the executor-owned report. Scope and target references remain
opaque context; they never grant authority. Updates preserve attribution history.

The supported surface is documented in `docs/SECURITY_MODEL.md`; implementation
helpers remain Internal. This foundation does not infer reachability or risk.

## Open a saved model { #open-a-saved-model }

[`LocalModelStore.Open()`](#fuzzy1337.model.LocalModelStore.Open) reads
`state/model/model.json` (up to 8 MiB) from the existing workspace root supplied
as a `Path` when constructing the store. It validates the workspace metadata and
the model's workspace ID, then returns an immutable `ModelState` with the saved
model revision, objects, relations, and observations. This read-only operation
works even when cache and index directories are absent.

A saved empty model opens normally. A missing model file in a valid workspace
raises `FileNotFoundError`, a subclass of `OSError`. Missing workspace metadata
and other file read failures also raise `OSError`. `ValueError` covers a missing
workspace directory, unsafe storage paths, invalid workspace metadata, model
corruption, an unsupported model schema, oversized model data, or mismatched
workspace IDs.

Use the returned state to [inspect the saved revision in a report](fuzzy1337.reporting.md#inspect-a-saved-model-revision).

::: fuzzy1337.model
