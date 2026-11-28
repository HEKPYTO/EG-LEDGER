# cli — `eg` command surface

Binary `eg`, package `eg-ledger`. The subcommand enum is ready for the proxy,
hook, and memory phases; this phase ships only keygen and verify.

## Commands

```sh
eg keygen --key key.json --pubkey pub.json
eg verify receipts.jsonl --pubkey pub.json --head head.json
eg verify python.jsonl --pubkey pub.json --head head.json --canon pyjson
eg verify receipts.jsonl --pubkey pub.json
```

`keygen` writes a `0600` secret key file and a `0644` public key file and
refuses to overwrite existing files. `--canon` selects `jcs` (default) or
`pyjson` for log lines, signed bodies, and head bytes. `verify` exits 0 with a
matching head, 1 without a head, 2 for invalid, tampered, or wrong-mode input,
64 on usage errors, and 70 on internal or file I/O failure. Reason text goes
to stderr.

## Invariants and TCB

The CLI holds no ledger logic: it maps `key` and `verify` library results onto
exit codes. It never starts a child process, opens a socket, or reads a key
during verification. Trust rests on clap for argument parsing and on the
called modules for every security decision.
