# merkle — RFC 6962 tree and signed head

Incremental Merkle tree over receipt leaves, inclusion proofs, and the signed
tree head sidecar.

## Construction

- Leaf: `SHA256(0x00 || canonical_body)`.
- Internal node: `SHA256(0x01 || left || right)`.
- Empty root: `SHA256("")`.
- For `n > 1` leaves, split at `k = 2^floor(log2(n-1))`, the largest power of
  two strictly less than `n`. Left covers the first `k` leaves, right the rest.
  A single leaf is its own subtree; odd nodes are never duplicated.

`Tree::append` merges equal-level nodes in O(log n) and returns the root of
the prefix ending at that leaf. `Tree::inclusion_proof` returns `None` when
`index >= count` and otherwise produces the sibling path used by
`verify_proof`. Proof verification recomputes the path from the leaf and
compares with the supplied root; it never trusts proof metadata.

## Head sidecar

Canonical JSON object, encoded in the selected `Canon`:

| Field | Meaning |
|---|---|
| `v` | `egr/1-head` |
| `size` | Number of leaves in the tree |
| `root` | Hex Merkle root over exactly `size` leaves |
| `key_id` | Signing key identifier |
| `alg` | `Ed25519` |
| `sig` | Hex Ed25519 signature |

The signed payload is the canonical array
`["egr/1-head-v1", size, root]` in the same mode. `TreeHead::verify` checks
version, algorithm, key id pin, exactly 64 lowercase hex root characters,
hex signature, canonical bytes, and signature. The verifier separately checks
`size` and `root` against the replayed log.

`LogWriter::write_head` syncs the log before writing the head, then publishes
the head with a synced temp file and rename. A head never attests entries that
are not durable.

## Invariants and TCB

A root proves inclusion and order of the leaves it covers, never completeness.
Tail truncation is detectable only against a pinned signed head. Digest
lengths and hex are checked before use. Trust rests on `sha2`,
`ed25519-dalek`, and the frozen canonicalizers; the tree stores no untrusted
state from the log.
