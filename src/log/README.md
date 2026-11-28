# log — JSONL append and signed head writes

Append-only receipt storage for the ledger writer.

## Invariants

- `LogWriter::new` takes `try_lock_exclusive` on the log and holds the lock for
  the writer's lifetime. A second writer fails with `Locked`. There is no
  per-append lock.
- The writer refuses a non-empty log (`ExistingLog`), a symlink or other
  non-regular file including a FIFO, and an existing file with any group or
  world permission bit (`UnsafePermissions`).
- Each append prepares a signed receipt and its commitment, checks the
  canonical line length against 1 MiB (`MAX_LINE_BYTES`), writes one line with
  `O_APPEND`, and only then commits sequence, chain, and tree state. Preparation
  uses `Tree::root_after`, which clones only the O(log n) stack, never the leaf
  list. A failed or oversized append cannot advance the sequence or tree.
- Receipt appends do not fsync. `write_head` syncs the log first, then writes
  the head to a unique temporary file in the same directory, syncs it, and
  renames it over the head path. A head never attests unwritten entries.
- The head is written every `interval` entries. `DEFAULT_HEAD_INTERVAL` is
  256; zero disables periodic writes. An explicit `write_head` always works.
- `LogWriter::new_with_canon` selects the canonicalization mode for lines,
  signatures, and head bytes. `new` selects JCS.

A failed periodic head write does not undo the receipt. The receipt stays
durable, `head_error()` reports the failure, and the head is stale. The caller
must stop: a stale head can no longer prove completeness. A later periodic
head attempt retries and clears the error on success.

## TCB

Durability relies on OS append, advisory file locking, and `fsync`. Atomicity
of the head relies on same-filesystem `rename`. The writer holds the signing
key from `key`, and inherits its file-permission and zeroization policy. The
verifier never uses this module to read logs.
The log path is opened with `O_NOFOLLOW` and re-checked through the descriptor.
A failed append poisons the writer: later appends fail closed even if the file
is replaced. A writable head path is not an out-of-band pin: its owner can
rollback or rewrite it. The owner must pin size, root, and chain externally
for a completeness claim.
