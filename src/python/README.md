# python — reference receipt-log verifier

Read-only verifier for `ReceiptLogEntry` JSONL produced by the reference Python
package. It uses the existing `canon`, `merkle`, and `verify` modules and needs
no Python runtime.

## Input

One canonical `pyjson` object per line, sorted by Unicode code point, compact
separators, `ensure_ascii=True`, and no trailing whitespace. Lines are capped at
1 MiB and must end with `\n`. Unknown fields are rejected. `aer1` is rejected
as unsupported. `operation_key`, `operation_input_sha256`, and
`cached_rpc_result` are parsed but carry no verification weight.

`--pubkey` accepts either a file containing 64 hex characters or a JSON object
with a `public_key_hex` string of 32 bytes. The decoded key is pinned for every
entry.

## Checks

| Check | Construction |
|---|---|
| Receipt signature | Ed25519 over `canonical_receipt_bytes(receipt)` |
| Signature encoding | `ed25519:<standard base64>`; non-canonical padding is rejected |
| Output digest | `sha256(receipt.output)` must equal `receipt.output_sha256` |
| Sequence | `seq` starts at 0 and increases by one per line |
| Session | Every `receipt.session_id` equals the first one and is non-empty |
| Call id | `receipt.call_id` is non-empty and unique in the log |
| Leaf | `sha256(0x00 || canonical_receipt_bytes || b"|" || signature_string)` |
| Chain | `sha256(prev_chain_hex_ascii || b":" || leaf_digest_bytes)` |
| `prev_chain_sha256` | Absent after the first entry; first entry defaults to `"0"*64` |
| Merkle root | RFC 6962 over leaf digests, checked for every prefix |
| Entry signature | Ed25519 over `canonical_log_entry_bytes(...)` with the derived leaf, previous chain, chain, and root |

`canonical_receipt_bytes` is the reference object with `call_id`, `tool`, `ok`,
`executed`, `error_code`, `args`, the recomputed `output_sha256`, and
`timestamp_utc`, plus non-empty optional fields. `canonical_log_entry_bytes` is
the sorted object with domain `epistemic-guard:receipt-log-entry:v1`, `seq`,
`session_id`, `leaf_sha256`, `prev_chain_sha256`, `chain_sha256`, and
`merkle_root`. Stored leaf, chain, root, and signature values are recomputed,
never trusted.

The chain binds the previous chain hex as ASCII and the raw 32-byte leaf
digest, matching the reference `MerkleReceiptLog.append`; it does not hash the
leaf's hex text.

## Status and exit codes

Without expectations, a structurally valid log is `unverified` (exit 1).
`--expect-size` and `--expect-chain` are the completeness anchors; both must
match for `verified` (exit 0). `--expect-root` is optional and is checked when
present, but a Merkle root alone is never a completeness claim. Any tamper,
mismatch, or malformed line is `invalid` (exit 2). Local I/O failure exits 70.
This verifier checks signatures, chain, leaves, and canonical bytes. It accepts
signed entries whose `ok`/`executed` combination would be impossible under
`egr/1`, and it does not validate `timestamp_utc` syntax or freshness. Those
fields are authenticated but not interpreted here; callers needing `egr/1`
semantics must use the Rust verifier and an external clock policy.
