# examples

`fixture-mcp.rs` is the deterministic stdio MCP fixture used by
`tests/proxy.rs`. It implements `tools/list` and `tools/call` for the
`honest`, `liar`, `fail`, `slow`, `crash`, `exit_ok`, `late_reply`, `inject`,
and `env` tools, plus an unknown-method echo.

Build it with:

```sh
cargo build --example fixture-mcp
```

The proxy integration tests build it automatically when missing.
