# cli — `eg` command surface

Binary `eg`, package `eg-ledger`. This phase ships `keygen`, `verify`,
`verify-python`, `prose check`, and `hook stop`. Proxy and memory subcommands
arrive later.

## Commands

```sh
eg keygen --key key.json --pubkey pub.json
eg verify receipts.jsonl --pubkey pub.json --head head.json
eg verify python.jsonl --pubkey pub.json --head head.json --canon pyjson
eg verify-python python.jsonl --pubkey pubkey.hex --expect-size 3 \
  --expect-root HEX --expect-chain HEX
eg verify receipts.jsonl --pubkey pub.json
eg prose check --log receipts.jsonl --pubkey pub.json --head head.json \
  --reply 'I wrote notes.txt with write_file.' --flag-undisclosed --canon jcs
eg hook stop --mode warn < hook-event.json
eg hook stop --mode enforce < hook-event.json
eg prose check --log python.jsonl --pubkey pub.json --head head.json \
  --reply 'I wrote notes.txt with write_file.' --canon pyjson
```

`keygen` writes a `0600` secret key file and a `0644` public key file and
refuses to overwrite existing files. `--canon` selects `jcs` (default) or
`pyjson` for log lines, signed bodies, and head bytes. `verify` exits 0 with a
matching head, 1 without a head, 2 for invalid, tampered, or wrong-mode input,
64 on usage errors, and 70 on internal or file I/O failure. Reason text goes
to stderr. `prose check` prints canonical JSON and never blocks; `hook stop`
prints a blocking decision only in `enforce`, with exit 2. Host JSON fields can
supply the hook's log, public key, head, mode, age bound, and reply.
`verify-python` pins a raw 64-hex or JSON `{"public_key_hex": HEX}` key file.
It exits 0 with matching `--expect-size` and `--expect-chain`; an optional
`--expect-root` is checked but never proves completeness by itself. Without
anchors it exits 1, and tamper or mismatch exits 2.

## Invariants and TCB

The CLI holds no ledger logic: it maps `key`, `verify`, `verify-python`,
`prose`, and `hook` library results onto exit codes. It never starts a child
process, opens a socket, or reads a signing key. Trust rests on clap for
argument parsing and on the called modules for every security decision.
