# Retained WebSocket session metadata

Select one previously acknowledged original in the workspace.

```text
1337 api review-websocket WORKSPACE --evidence sha256:MANIFEST --json
```

Schema version one accepts a closed JSON document containing an opaque local
`session_key`, `capture_state` and `frames` array.

```json
{
  "schema_version": 1,
  "session_key": "catalog-observation",
  "capture_state": "incomplete",
  "frames": [
    {"sequence": 3, "direction": "client-to-server", "frame_class": "ping"},
    {"sequence": 5, "direction": "server-to-client", "frame_class": "pong"}
  ]
}
```

Provide pre-redacted metadata. The profile admits only declared frame class,
direction and sequence. Its six frame classes are `continuation`, `text`,
`binary`, `close`, `ping` and `pong`. [RFC 6455, section 5.2](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.2)

Use an opaque key of up to 64 lowercase ASCII letters, digits, periods,
underscores and hyphens, beginning with a letter or digit. The review emits a
stable derived identity within the selected workspace and scope. Capture
state is a source declaration. A `complete` sequence is contiguous from `1`.
An `incomplete` sequence can be empty or have gaps. Both states require
increasing positive sequence values through `2^31 - 1`. The selection is
limited to 256 KiB and 1,024 frames. The view retains each original array
coordinate and leaves the original bytes intact.

The JSON `sequence_gaps` array lists one inclusive range for each gap between
two observed frames. Its `first_missing_sequence` and `last_missing_sequence`
fields bound the range. The `preceding_frame_pointer` and
`following_frame_pointer` identify the two source frames that bound it. The
array is empty when consecutive observations establish no gap. Sequence
positions outside the observed interval remain unknown.

Register the owned original using the existing evidence owner with role
`websocket-session-metadata`, media type `application/json` and source ID
`inventory.websocket-session`. The workspace must acknowledge its exact
manifest, blob reference and scope. The JSON result includes the original
manifest ID, SHA-256, byte length, and recorded source and tool versions.
The review is offline and read-only. Before publishing a result, the command
rechecks the workspace, scope and selected acquisition manifest.

The command returns `2` for invalid syntax, `4` for a failed source or
owner check and `130` on interruption. Refusal emits no session inventory.

When a session record contains malformed JSON or invalid UTF-8, the Python
review call raises a fixed `ValueError`. The exception chain omits the
decoder error, which may contain the original session metadata.
