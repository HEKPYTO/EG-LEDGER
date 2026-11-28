# tools — developer utilities

`gen_canon_vectors.py` regenerates the canonicalization vectors under
`tests/vectors/canon/`.

`gen_python_log.py` regenerates `tests/fixtures/python/` from a local
reference checkout passed as its first argument. It creates a virtualenv under
`target/` with `pydantic` and `cryptography`, then writes the JSONL log,
public-key hex, and expected head. Rust tests only read the committed files.
