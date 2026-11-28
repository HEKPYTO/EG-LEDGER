# receipt — `egr/1` records

Typed `egr/1` receipts, canonical body bytes, Ed25519 sealing, and the replay
state shared by the writer and verifier.

## Schema

| Field | Meaning |
|---|---|
| `v` | Format discriminator, only `egr/1` |
| `seq` | 1-based monotonically increasing entry number |
| `session` | Session id, constant across one log |
| `ts` | UTC timestamp `YYYY-MM-DDTHH:MM:SS.sssZ` |
| `server` | `name`, `cmd_sha256` |
| `tool` | `name`, `schema_sha256` |
| `call` | `id`, `args_sha256`, `redacted`, optional `targets` (`name`, `path_sha256`), optional `args` |
| `exec` | `dispatched`, `outcome`, `error_code` |
| `result` | `is_error`, `output_sha256`, `bytes`, `redacted` |
| `prev` | Hex chain value before this entry |
| `sig` | `alg`, `key_id`, hex Ed25519 signature |

`CallInfo::redacted` hashes raw args in the selected mode, then drops them;
`args` is omitted by default and `redacted=true` is mandatory when absent.
When `args` is present, validation recomputes `args_sha256` in that mode and
compares. Both helpers return `Result`; encoding failure never yields a
fallback digest.
`targets` is a signed list of `{name, path_sha256}` previews, omitted when
empty. `name` is at most 255 bytes, distinct, and contains no `/`, `\`, control
character, or `.`/`..` component; at most 16 entries are allowed.
`path_sha256` is lowercase hex SHA-256 of the normalized full path string:
`\` becomes `/`, repeated `/` collapse, repeated leading `./` are stripped,
and `..` is never resolved. Validation rejects any receipt with an invalid
preview. `args_sha256` still hashes the full canonical raw args; previews never
store full paths.

Every struct uses `deny_unknown_fields`. There is no compatibility path.

## Invariants

- Body bytes and log lines use the selected `Canon` (`Jcs` default or
  `PyJson`). The same mode is used for signature messages, signature
  verification, and head checks.
- Each leaf is `SHA256(0x00 || canonical_body)`; see `merkle`.
- The chain starts at 32 zero bytes. Entry `n` stores `prev` as the hex of
  chain `n-1` and binds `chain_n = SHA256(chain_{n-1} || leaf_n)`.
- Signatures cover the canonical array
  `["egr/1-sign-v1", seq, session, leaf_sha256, prev_chain, chain, merkle_root]`,
  where `merkle_root` is the root of the prefix ending at this entry. All six
  bound values are derived during replay; none is trusted from the log.
- Outcomes are `ok`, `error`, `timeout`, `crash`, `not_executed`.
  `dispatched == (outcome != "not_executed")`; an unknown or impossible state
  is rejected, and an unknown outcome is never success.
- All digest, chain, and signature fields must be lowercase hex with the exact
  byte length; uppercase hex is invalid. Only hashes and redacted results are
  representable in the default form.

`LedgerState::append` builds and signs an entry. `LedgerState::verify` replays
one entry, recomputes every bound value, and advances the chain and tree only
after the signature verifies.

## TCB

Trust rests on `ed25519-dalek`, `sha2`, and the frozen canonicalizers in
`canon`. This module does not trust stored roots, stored hashes, or stored
chain values, and performs no I/O.
`call.redacted` and `call.args` are consistent by validation: `args` present
requires `redacted=false`, absent requires `redacted=true`.
