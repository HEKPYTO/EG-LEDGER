# EG-LEDGER

EG-LEDGER is a Rust receipt ledger and verifier for MCP tool calls. It wraps a
stdio MCP server, classifies each `tools/call`, and records signed, canonical
receipts in a JSONL log. A static verifier replays the log, checks signatures,
chain order, and the signed tree head, and fails closed on unknown outcomes.

The differentiator is a language-agnostic ledger: verify logs produced by this
Rust proxy or by the reference Python package, on a machine with no Python
runtime. A Merkle root proves inclusion and order, not completeness; tail
truncation is detectable only against a pinned signed tree head.

## Features

- **EG-CJ/1 canonicalization** — RFC 8785 JCS, plus a byte-exact CPython
  `json.dumps` mode for Python-produced logs.
- **Signed receipts** — Ed25519, hash-chained JSONL, RFC 6962 Merkle leaves,
  signed tree heads.
- **Four-state classification** — success, failed, not executed, and an
  impossible state the verifier rejects.
- **Warn-first prose gate** — symbolic checks, no model runtime, opt-in
  enforcement.
- **Sensitive by default** — output hashes and redacted previews, not raw text.

## Prerequisites

- Rust 2024 (stable toolchain, `rustfmt`, `clippy`)
- CPython 3.10+ only for the vector regeneration script; the runtime has no
  Python dependency.

## Quick start

```sh
cargo test
eg keygen --key key.json --pubkey pub.json
eg verify receipts.jsonl --pubkey pub.json --head head.json
eg verify python.jsonl --pubkey pub.json --head head.json --canon pyjson
eg prose check --log receipts.jsonl --pubkey pub.json --head head.json \
  --reply 'I wrote notes.txt with write_file.'
eg hook stop --mode warn < hook-event.json
```

`eg verify` exits 0 with a matching signed head, 1 when the head is missing,
2 on tampered input. Proxy and memory subcommands arrive with later phases;
`eg prose check` and `eg hook stop` are available now. The canonicalization
library is usable now:

```rust
use eg_ledger::canon::{Canon, canonicalize};

let bytes = canonicalize(br#"{"b":1,"a":2}"#, Canon::Jcs)?;
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
python3 tools/gen_canon_vectors.py
```

## Documentation

- `src/canon/README.md` — canonicalization contract, modes, rejection rules.
- `src/receipt/README.md` — `egr/1` schema, canonical body, signing.
- `src/merkle/README.md` — RFC 6962 leaves, proofs, signed tree head.
- `src/verify/README.md` — replay rules and exit codes.
- `src/key/README.md` — key files, permissions, zeroization, key pinning.
- `src/log/README.md` — JSONL append and atomic head writes.
- `src/cli/README.md` — `eg` commands and exit codes.
- `src/prose/README.md` — symbolic gate, verdicts, local calibration.
- `src/hook/README.md` — host JSON schema and Stop decision output.

## License

Apache-2.0. See `LICENSE`.
