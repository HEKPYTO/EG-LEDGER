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
- **Python receipt-log verifier** — `eg verify-python` checks reference `ReceiptLogEntry` JSONL without a Python runtime.
- **Signed receipts** — Ed25519, hash-chained JSONL, RFC 6962 Merkle leaves,
  signed tree heads.
- **Four-state classification** — success, failed, not executed, and an
  impossible state the verifier rejects.
- **Warn-first prose gate** — symbolic checks, no model runtime, opt-in
  enforcement.
- **Sensitive by default** — output hashes and signed `{name, path_sha256}` previews, not raw paths or text.

## Prerequisites

- Rust 2024 (stable toolchain, `rustfmt`, `clippy`)
- CPython 3.10+ only for the vector regeneration script; the runtime has no
  Python dependency.

## Quick start

```sh
cargo test
eg keygen --key key.json --pubkey pub.json
eg proxy --log receipts.jsonl --key key.json --pubkey pub.json --head head.json \
  -- npx -y @modelcontextprotocol/server-filesystem .
eg verify receipts.jsonl --pubkey pub.json --head head.json
eg verify python.jsonl --pubkey pub.json --head head.json --canon pyjson
eg verify-python python.jsonl --pubkey pubkey.hex --expect-size 3 \
  --expect-root 806b75a217cd3e3d4f6aa5ec183437a66d6999ffef357f3f4efbe1b4074200c8 \
  --expect-chain 3f08ed97e079ebadf9566193f2039ee00828371ea41660a99924fdc8bbb24e43
eg prose check --log receipts.jsonl --pubkey pub.json --head head.json \
  --reply 'I wrote notes.txt with write_file.'
eg hook stop --mode warn < hook-event.json
```

`eg proxy` defaults to a signed head every 256 receipts, a 30 s per-call
timeout, and a 16 MiB newline frame cap. It refuses to start when the key's
public half does not match the pinned pubkey or when the log is not empty.

`eg verify` exits 0 with a matching signed head, 1 when the head is missing,
2 on tampered input. `eg proxy` exits 0 on clean or crash shutdown, 2 on
protocol, frame, or proxy usage failure, and 70 on internal failure.
`eg prose check` and `eg hook stop` are available now.

`eg verify-python` reads a raw 64-hex public-key file or a JSON object with
`public_key_hex`. It exits 0 only when `--expect-size` and `--expect-chain`
both match; `--expect-root` is checked but cannot anchor completeness alone.
Without those anchors it exits 1; tamper or mismatch exits 2. Logs with `aer1`
are rejected as unsupported; the other optional outer fields carry no
verification weight.

The canonicalization library is usable now:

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
python3 tools/gen_python_log.py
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
- `src/frame/README.md` — newline framing and the byte cap.
- `src/env/README.md` — child environment scrub rules.
- `src/classify/README.md` — JSON-RPC request and response classification.
- `src/proxy/README.md` — relay, correlation, timeouts, and shutdown.
- `src/python/README.md` — Python-format receipt log checks and exit semantics.

## License

Apache-2.0. See `LICENSE`.
