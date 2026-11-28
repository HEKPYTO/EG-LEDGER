# Proxy — stdio MCP relay

`eg proxy` sits between a client and a stdio MCP server. It spawns the child
with a scrubbed environment, relays newline-framed bytes in both directions,
and appends receipts only for client `tools/call` observations.

Two relay threads own the byte pipes. They hand every complete frame to a
single event loop and wait up to 1 s for an acknowledgement before forwarding
it. That makes registration of a pending call happen before the child can
answer, schema tracking happen before the client sees a `tools/list` reply,
and shutdown cannot block on an unhandled acknowledgement.

- Responses correlate to pending calls by JSON-RPC `id`, first-in first-out.
- `tools/list` schema descriptors are tracked for `tool.schema_sha256`; an
  unknown tool hashes the empty byte string.
- `call.targets` holds up to 16 deduped `{name, path_sha256}` previews from
  `path`, `file_path`, `filepath`, `filename`, `target_path`, `destination`,
  `target`, `file`, `output_path`, and `source_path`; `path_sha256` is the
  SHA-256 of the full original path, which never reaches the log.
- Unknown methods, notifications, server requests, batches, and malformed
  frames pass through with no receipt.
- A deadline expiring emits `timeout`; a late response emits nothing.
- Child exit starts a 1 s grace instead of crashing pending calls at once.
  The proxy keeps draining child frames so a final response is recorded as
  `ok`; calls still pending at stdout EOF or grace expiry emit `crash`.
- Client EOF closes the child's stdin and waits up to 1 s for in-flight
  replies. Calls still pending after the grace period emit `crash`.
- `head_error()` is checked after every append. A stale head stops the proxy
  with internal error 70. A final signed head is written on clean and crash
  shutdown.

Exit codes: 0 clean, 2 protocol, frame, or proxy usage failure, 70 internal.
The key's public half is checked against the pinned public key before start.
