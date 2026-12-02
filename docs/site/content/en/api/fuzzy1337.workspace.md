# fuzzy1337.workspace

This Experimental version 1 library owns portable workspace metadata and explicit
creation, reading, and revision-checked saving. Scope and object references remain
opaque context; they do not authorize execution or implement a domain model.
Lifecycle consumers use `WorkspaceStore`, `WorkspaceConfiguration`,
`WorkspaceState`, and `LocalWorkspaceStore.Create`, `.Open`, and `.Save`.
Other implementation helpers remain internal.

[`LocalWorkspaceStore.Open()`](#fuzzy1337.workspace.LocalWorkspaceStore.Open)
reads the existing `workspace.json` (up to 1 MiB) beneath the root directory
supplied as a `Path` when constructing the store. It returns an immutable
`WorkspaceState` with the validated workspace ID, saved revision, configuration,
and references. This read-only operation inspects metadata only. Cache and index
directories may be absent. Read the saved model separately with
[`LocalModelStore.Open()`](fuzzy1337.model.md#fuzzy1337.model.LocalModelStore.Open).

A missing workspace directory, unsafe storage paths, or invalid metadata raises
`ValueError`. A missing or unreadable `workspace.json` raises `OSError`.

::: fuzzy1337.workspace
