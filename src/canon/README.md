# canon — EG-CJ/1 canonicalization

Byte-level JSON canonicalization for receipts and Python-produced logs.

```rust
use eg_ledger::canon::{Canon, canonicalize};

let out = canonicalize(br#"{"b":1,"a":2}"#, Canon::Jcs)?;
```

| Mode | Output |
|---|---|
| `Canon::Jcs` | `EG-CJ/1`: RFC 8785 JSON Canonicalization Scheme |
| `Canon::PyJson` | `json.dumps(json.loads(input), sort_keys=True, separators=(",",":"), ensure_ascii=True, allow_nan=False)` |

Both modes accept one complete JSON value, UTF-8 encoded, with optional
JSON whitespace. Output has no whitespace and no trailing newline.

## Rejection rules

Both modes reject:

- invalid UTF-8 and malformed JSON;
- duplicate object keys, including keys equal only after escape decoding;
- `NaN`, `Infinity`, and `-Infinity` tokens;
- lone UTF-16 surrogates in `\u` escapes (`\ud800\udc00` is accepted and
  decoded to one code point);
- trailing bytes after the first complete value;
- nesting deeper than 128 containers;
- `NaN`, `Infinity`, and `-Infinity` tokens (`InvalidJson`), numbers that
  parse to a non-finite `f64` (`NonFiniteNumber`), and inexact JCS integer
  lexemes (`InexactNumber`).

`Canon::Jcs` additionally rejects any number outside the finite IEEE-754
binary64 range and any integer lexeme that does not round-trip exactly through
binary64. `Canon::PyJson` keeps arbitrary-precision integer lexemes, but
rejects floats that would become non-finite.

## Divergence

EG-CJ/1 parses every number as binary64. CPython `json.loads` keeps integers
arbitrary precision. The contract documents the divergence instead of hiding
it:

| Input | JCS | pyjson |
|---|---|---|
| `{"n":9007199254740993}` | rejected (`InexactNumber`) | `{"n":9007199254740993}` |
| `{"n":-0.0}` | `{"n":0}` | `{"n":-0.0}` |
| `{"n":1e20}` | `{"n":100000000000000000000}` | `{"n":1e+20}` |
| `{"s":"😀"}` | literal UTF-8 | `\ud83d\ude00` |

Object keys sort by UTF-16 code units in JCS and by Unicode code point in
pyjson. Control characters use the shortest escapes in both modes; the solidus
is never escaped.

## Vectors

Twelve frozen cases live in `tests/vectors/canon/`. Each valid case stores
`<name>.input`, `<name>.jcs`, and `<name>.pyjson`; rejection cases store only
`<name>.input`. Regenerate and verify the pyjson side with:

```sh
python3 tools/gen_canon_vectors.py
```

The script exits nonzero when a frozen file differs. CI runs it with the Rust
tests, so a divergence fails the build.
