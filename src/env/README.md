# Env — child environment scrub

`child_env()` returns the parent environment with every variable removed whose
name starts with `EG_`, `EG_LEDGER_`, or `EPISTEMIC_GUARD_`. `PATH` and `HOME`
are never removed. `scrub` applies the same rule to any iterator of key/value
pairs; `is_scrubbed` exposes the name predicate.

Matching is on the variable name only, case-sensitively. `EGGS` and
`MY_EG_TEST` are preserved. The proxy clears the child environment and then
applies the scrubbed values, so guarded variables cannot reach an MCP server.
