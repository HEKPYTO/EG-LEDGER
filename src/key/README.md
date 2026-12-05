# key — Ed25519 key files and key policy

Key generation, strict file policy, signing, and public-key loading.

## File format

Key file, created `0600`:

```json
{"v":"egr/1-key","key_id":"k1","seed":"<hex 32 bytes>"}
```

Public file, created `0644`:

```json
{"v":"egr/1-pubkey","key_id":"k1","pubkey":"<hex 32 bytes>"}
```

Both use `deny_unknown_fields` and reject an empty `key_id`, wrong version, or
wrong key length. `write_new` uses `create_new`, so an existing file is never
overwritten.

## Invariants

- `KeyPair::load` uses `symlink_metadata` and rejects symlinks, non-regular
  files, and any group or world permission bit on the key file.
- File bytes, seed hex, and parsed seed string are held in `Zeroizing` wrappers
  where they contain secret material. `write_new` wraps the encoded seed, its
  quoted JSON string, and the key JSON bytes in `Zeroizing`. No extra secret
  copy is made.
- The seed lives in `Zeroizing<[u8; 32]>`; `SigningKey` uses the zeroizing
  feature of `ed25519-dalek`.
- `KeyPair::sign` pins `key_id`: signing under a different id fails before any
  signature is produced.
- Public keys verify signatures only for their own `key_id`; an unknown id is
  a verification failure, never a success.
- `PublicKey::load` reads at most 1 MiB; larger files are invalid public keys.

## TCB

Randomness comes from the OS RNG through `getrandom::SysRng`. File permissions
are the only protection for the seed at rest; the process must run on a Unix
filesystem that enforces them. No HSM, passphrase, Windows ACL, or key
rotation is part of this scope.
Key and public-key files are opened with `O_NOFOLLOW` and re-checked through
the opened descriptor. Reads are bounded at 1 MiB for the private key; the
seed is `Zeroizing`, and `ed25519_dalek::SigningKey` implements
`ZeroizeOnDrop` in the pinned 3.0.0 release.
