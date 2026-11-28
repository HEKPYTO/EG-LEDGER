# Classify — JSON-RPC observation

`parse_request` recognizes client `tools/call` with a string, number, or null
`id`, a tool name, and optional arguments (missing arguments become `{}`).
Every other method, batch, notification, or malformed frame is `Other` and
passes through without a receipt.

`classify_response` maps a response to a `Verdict`:

| Response | Outcome | dispatched | is_error |
|---|---|---|---|
| object `result` with absent/false `isError` | `ok` | true | false |
| object `result` with `isError=true` | `error` | true | true |
| object `result` with present non-boolean `isError` | `error` | true | true |
| object `error`, code `-32700`, `-32600`, `-32601`, `-32602` | `not_executed` | false | false |
| object `error`, any other code | `error` | true | true |
| unknown object shape | `error` | true | true |

Invalid JSON is not classified. An unknown outcome is never success.
`timeout_verdict` and `crash_verdict` supply the two runtime failure states.
`output_sha256` is SHA-256 of the canonical `result` or `error` object; absent
output hashes the empty byte string.
Server requests (`method`) are never responses. When both `result` and
`error` occur, the frame is classified from `error` and never as `ok`.
