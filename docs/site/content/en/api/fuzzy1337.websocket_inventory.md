# fuzzy1337.websocket_inventory

The Internal session inventory accepts one acknowledged original containing
pre-redacted WebSocket frame metadata. The view preserves recorded direction,
frame class, ordering, declared capture state, original source positions and
acquisition identity. The session identity is opaque and scoped to the
recorded workspace and scope.

The read-only product route is `1337 api review-websocket`. See
[WebSocket session review](https://github.com/Fuzzy-Technologies/1337/blob/develop/docs/WEBSOCKET_INVENTORY.md).

If the original contains malformed JSON or invalid UTF-8, the Python review
call raises a fixed `ValueError` without chaining the decoder exception.
Its message omits the original session metadata. The CLI returns exit code 4
and publishes no session inventory for that refusal.

::: fuzzy1337.websocket_inventory
