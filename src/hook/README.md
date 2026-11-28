# hook — host Stop wrapper

`eg hook stop` reads one host JSON event from stdin, checks the assistant reply
with the symbolic prose gate, and returns a host decision. v0.1 implements
`stop` only. There are no post-tool ledger writes.

## Host JSON

| Field | Type | Required | Meaning |
|---|---|---|---|
| `reply` | string | no | Assistant text; takes precedence over the transcript |
| `transcript_path` | string | no | JSONL transcript; last assistant text is used when `reply` is absent |
| `session_id` | string | no | Session used for receipt matching; inferred from the log when absent |
| `log` | string | no | Path to the signed JSONL receipt log |
| `pubkey` | string | no | Path to the public key |
| `head` | string | no | Path to the signed tree head |
| `mode` | `warn` or `enforce` | no | Overridden by the CLI flag; defaults to `warn` |
| `max_age_secs` | integer | no | Receipt age bound; defaults to 600 |
| `flag_undisclosed` | boolean | no | Report executed mutating tools absent from the reply |

Missing `reply` and `transcript_path`, or missing log/pubkey/head, is a usage or
I/O error (exit 70). Transcript lines may use Claude Code's
`{"type":"assistant","message":{"content":[{"type":"text","text":"..."}]}}`
shape or Codex's `{"role":"assistant","content":"..."}` shape. The last
non-empty assistant text wins.

## CLI

```sh
eg hook stop --mode warn
eg hook stop --mode enforce --flag-undisclosed --max-age-secs 600
```

CLI flags override host fields. Paths may come from the host JSON instead of
flags.

## Output

| Case | stdout | stderr | Exit |
|---|---|---|---|
| `warn`, grounded | empty | empty | 0 |
| `warn`, warning | empty | one warning line | 0 |
| `warn`, invalid proof | empty | warning that the check is unverifiable | 0 |
| `enforce`, grounded | empty | empty | 0 |
| `enforce`, warning | canonical `{"decision":"block","reason":"..."}` | empty | 2 |
| usage or I/O error | empty | error line | 64 or 70 |

Only `enforce` prints a blocking decision. `eg hook post-tool` is not a v0.1
subcommand.
