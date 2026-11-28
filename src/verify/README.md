# verify — static log verification

`eg verify <log> --pubkey <pub.json> [--head <head.json>] [--canon jcs|pyjson]`
and the same-named library entry point.

## Replay

1. Load the public key file, capped at 1 MiB; reject malformed or oversized
   key files as invalid input.
2. Read bounded lines from the log. A missing final newline, an empty line, a
   line over 1 MiB, or a noncanonical byte sequence in the selected mode is
   invalid.
3. Parse each line with `deny_unknown_fields`, then replay it: format
   discriminator, first-seen session, 1-based sequence with no gaps or reuse,
   `prev` chain binding, canonical body, leaf, prefix Merkle root, signature,
   key id pin, redacted arguments, and field-level state rules.
4. With a head, read at most 1 MiB, then check canonical bytes in the same
   mode, head signature, key id, `size`, and `root` against the replayed state.
   Without a head, the result is unverified.

The mode is threaded through body bytes, args digests, signature messages,
leaves, chain values, and head checks. Default is `jcs`. A pyjson-produced log
whose bytes happen to be JCS-identical verifies in both modes; logs containing
escaped non-ASCII or divergent number formatting verify only in `pyjson`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Head verified against the replayed log |
| 1 | Replay valid but proof incomplete: no signed head |
| 2 | Tampered, malformed, truncated, or inconsistent input |
| 64 | Usage error from clap |
| 70 | Internal or file I/O failure |

A Merkle root alone never yields 0. A truncated tail against a pinned head
yields 2. Unknown outcomes, unknown key ids, noncanonical whitespace, and
wrong-mode logs yield 2. Signatures are checked in parallel after chain replay;
one failure invalidates the whole log.

## Invariants and TCB

Verification derives every signed value from the log and never trusts stored
roots, chain values, or digests. It performs no signing, spawns no process, and
uses no network. Trust rests on the canonicalizers, `sha2`, `ed25519-dalek`,
and the file permissions of the public key, which is public by design.
`verify_log_receipts` returns the parsed receipts from the same verified read;
`verify_log` keeps its report-only behavior. Prose facts use the former to
avoid a verify/load swap.
