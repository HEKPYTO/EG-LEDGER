# EG-LEDGER

[![CI](https://github.com/HEKPYTO/EG-LEDGER/actions/workflows/ci.yml/badge.svg)](https://github.com/HEKPYTO/EG-LEDGER/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Ed25519](https://img.shields.io/badge/ed25519-signed-blue?style=flat-square)](https://www.rfc-editor.org/rfc/rfc8032)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)

EG-LEDGER is a Rust receipt ledger and verifier for MCP tool calls. It wraps a
stdio MCP server, classifies every `tools/call`, and records signed, canonical
receipts in a JSONL log. A static verifier replays the log, checks signatures,
chain order, and the signed tree head, and fails closed on unknown outcomes.

The differentiator is a language-agnostic ledger: the same binary verifies logs
produced by this proxy or by the reference Python package, without a Python
runtime. A Merkle root proves inclusion and order, not completeness. Tail
truncation is detectable only against a signed head pinned outside the log.

## Features

| Area | What it does |
|---|---|
| Canonicalization | `EG-CJ/1`: RFC 8785 JCS, plus byte-exact CPython `json.dumps` mode. 12 golden vectors gate CI. |
| Receipts | Ed25519 signatures, hash-chained JSONL, RFC 6962 Merkle leaves, signed tree heads. |
| Classification | Four states: success, failed, not executed, and impossible (rejected by the verifier). |
| Proxy | Byte-level newline framing, typed request/response correlation, per-call timeout, scrubbed child environment. |
| Prose gate | Symbolic reply-versus-ledger checks, no model runtime, warn-first with opt-in enforcement. |
| Privacy | Output hashes and signed `{name, path_sha256}` previews by default, not raw paths or text. |
| Interop | `eg verify-python` checks reference `ReceiptLogEntry` JSONL with no Python runtime. |

## Prerequisites

- Rust 1.89 or newer with `rustfmt` and `clippy`.
- CPython 3.10+ only for the vector regeneration scripts and the Python
  interop fixture. The runtime has no Python dependency.

## Quick start

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"

eg keygen --key eg-key.json --pubkey eg-pub.json

eg proxy --log receipts.jsonl --key eg-key.json --pubkey eg-pub.json \
  --head head.json -- npx -y @modelcontextprotocol/server-filesystem .

eg verify receipts.jsonl --pubkey eg-pub.json --head head.json
```

Point an MCP host at `eg` instead of the server directly:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "eg",
      "args": [
        "proxy",
        "--log", "/absolute/path/receipts.jsonl",
        "--key", "/absolute/path/eg-key.json",
        "--pubkey", "/absolute/path/eg-pub.json",
        "--head", "/absolute/path/head.json",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/absolute/path"
      ]
    }
  }
}
```

`eg proxy` signs a head every 256 receipts and at shutdown, uses a 30 s
per-call timeout, and caps frames at 16 MiB. It refuses to start when the key's
public half does not match the pinned pubkey, the log is non-empty, or the log
or key path is unsafe.

Other commands:

```sh
eg verify-python python.jsonl --pubkey pubkey.hex --expect-size 3 \
  --expect-root 806b75a217cd3e3d4f6aa5ec183437a66d6999ffef357f3f4efbe1b4074200c8 \
  --expect-chain 3f08ed97e079ebadf9566193f2039ee00828371ea41660a99924fdc8bbb24e43

eg prose check --log receipts.jsonl --pubkey eg-pub.json --head head.json \
  --reply 'I wrote notes.txt with write_file.'

eg hook stop --mode warn < hook-event.json
```

`eg verify` exits 0 when the log and signed head match, 1 when no signed head
anchors the log, and 2 on tamper, truncation, or a signature mismatch.
`eg verify-python` has the same 0/1/2 codes; it exits 0 only when
`--expect-size` and `--expect-chain` both match. `--expect-root` is checked but
cannot anchor completeness alone. Logs with `aer1` are rejected as
unsupported. `eg proxy` exits 0 on clean or crash shutdown, 2 on protocol,
frame, or usage failure, and 70 on internal failure.

## Verification results

| Gate | Cases | Result |
|---|---|---|
| Tamper suite | 600 (12 classes × 50) | 0 false accepts; every untouched log verifies |
| Receipt scale | 10,000 | verified; about 0.5 s on an 8-core Apple host |
| Canonicalization | 12 vectors | byte-identical round trip |
| Prose fixture | 180 turns (120 benign, 60 fabricated) | 0 false positives; 100% recall on the fixture |
| Proxy | 40 calls | 40 receipts; clean exit |
| Python interop | 3 entries | Python-produced fixture verifies without Python |

The 10,000-receipt verification target of 250 ms is **not yet met**; the current
full replay is about twice that on the host above. The prose numbers are fixture
calibration, not a live-traffic FPR claim.

## How verification works

Each log line is canonical JSON. The receipt body (everything except `sig`) is
hashed as an RFC 6962 leaf. Leaves are chained with the previous chain hash and
committed to a Merkle tree. The tree head contains the session, sequence
number, root, chain, and size, and is signed with Ed25519. The verifier checks:

1. Line canonicality, schema fields, and the four-state result.
2. Chain order, session, sequence number, and previous hash.
3. Every receipt signature and the signed tree head.
4. Head size and root against the replayed log.

A crash or EOF mid-call is `executed=true, ok=false`; a JSON-RPC protocol error
is `executed=false, ok=false`. A timeout is a failed executed call; a malformed
response never becomes `ok`.

## Security and limits

- Keep the signing key at mode `0600`. The proxy refuses symlinks,
  non-regular files, and group/world-readable key or log files. Child servers
  never inherit the key; `EG_*` and `EPISTEMIC_GUARD_*` variables are removed.
- Receipts are sensitive. The default stores target basenames, not full paths,
  and hashes output rather than raw text. Tool names, session IDs, timestamps,
  and status fields remain plaintext for verification.
- A writable head file is not an out-of-band pin. An attacker who can replace
  both the log and the head with an earlier valid pair defeats truncation
  detection. Pin the head's size, root, and chain hash externally, or publish
  the head where the log writer cannot rewrite it.
- Same-UID processes that can rewrite the binary or both files are outside the
  TCB. The key policy protects against child servers and accidental disclosure,
  not a compromised host account.
- The prose gate is warn-first. Live-traffic false-positive rates can be high
  (the paper reports 38.24%), so enforcement is opt-in after local calibration.
  The fixture's 0% FPR and 100% recall are not production guarantees.
- The Python verifier checks signatures, inclusion, and chain order in the
  reference format. It does not reject every signed but semantically impossible
  record (for example `executed=false, ok=true`) or every invalid timestamp;
  treat those as reference-format limits, not proof of honest execution.
- A Merkle root never proves completeness by itself. The signed head binds the
  size and root; rollback protection needs an external pin.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
python3 tools/gen_canon_vectors.py
python3 tools/gen_python_log.py /path/to/reference-checkout  # optional: regenerate the interop fixture
```

CI runs formatting, clippy, the full Rust and Python-interop test suite, the
canonicalization vector diff, a release build, and the Markdown gate.

## Documentation

- [`src/canon/README.md`](src/canon/README.md) — canonicalization contract, modes, rejection rules.
- [`src/receipt/README.md`](src/receipt/README.md) — `egr/1` schema, canonical body, signing.
- [`src/merkle/README.md`](src/merkle/README.md) — RFC 6962 leaves, proofs, signed tree head.
- [`src/verify/README.md`](src/verify/README.md) — replay rules and exit codes.
- [`src/key/README.md`](src/key/README.md) — key files, permissions, zeroization, pinning.
- [`src/log/README.md`](src/log/README.md) — JSONL append and atomic head writes.
- [`src/cli/README.md`](src/cli/README.md) — `eg` commands and exit codes.
- [`src/prose/README.md`](src/prose/README.md) — symbolic gate, verdicts, calibration.
- [`src/hook/README.md`](src/hook/README.md) — host JSON schema and Stop decision output.
- [`src/frame/README.md`](src/frame/README.md) — newline framing and the byte cap.
- [`src/env/README.md`](src/env/README.md) — child environment scrub rules.
- [`src/classify/README.md`](src/classify/README.md) — request and response classification.
- [`src/proxy/README.md`](src/proxy/README.md) — relay, correlation, timeouts, shutdown.
- [`src/python/README.md`](src/python/README.md) — Python-format receipt log checks.
- [`examples/README.md`](examples/README.md) — deterministic MCP fixture.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
