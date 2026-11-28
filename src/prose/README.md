# prose — symbolic warn-only gate

Checks assistant prose against a verified `egr/1` receipt log. No model, Python
runtime, network call, or new dependency is involved. Warn is the default;
enforcement happens only in `eg hook stop --mode enforce`.

## Command

```sh
eg prose check --log receipts.jsonl --pubkey pub.json --head head.json \
  --reply 'I wrote notes.txt with write_file.' \
  --mode warn --canon jcs --max-age-secs 600 --flag-undisclosed
```

`--reply @file` reads the reply text from a file. Output is one line of
canonical JSON on stdout. `eg prose check` never blocks: exit 0 means the
report was produced, 64 is a usage error, 70 is an I/O or encoding failure.
`--mode` appears in the report; it does not change the exit code. `--canon`
selects log canonicalization for proof verification and fact extraction;
`jcs` is the default and `pyjson` verifies CPython-produced logs.

## What gets checked

1. `verify_log` must return `Verified`. Any missing, stale, tampered, or
   unreadable proof gives verdict `unverifiable` with no claims.
2. Non-assertive text is masked before extraction: negations, conditionals,
   reported speech, future tense, double-quoted spans, inline code, and
   fenced code blocks. "Attempted X, but failed" is masked on both sides of
   `but`.
3. Claims are extracted only for configured mutating stems: `write_file`,
   `edit_file`, `delete_file`, `patch_file`, `create_file`, `apply_patch`, and
   their common verb forms. Tool names are tokenized on `_ - . / :`, so
   `write`, `fs.write`, and `filesystem-write` all match `write_file`.
4. Raw-args target fields are `path`, `target`, `file`, `filename`,
   `file_path`, `target_path`, `filepath`, `destination`, `output_path`, and
   `source_path`; raw args keep exact/full-path matching. Basename claims match
   the basename preview `name` when args are absent.
5. A claim is grounded only when a receipt has the same tool stem, the same
   session, `outcome=ok`, a timestamp within `--max-age-secs`, and a matching
   target. A claimed full path containing `/` grounds only when its normalized
   SHA-256 matches the signed `path_sha256`; normalization converts `\` to `/`,
   collapses repeated `/`, and strips repeated leading `./` without resolving
   `..`. If only the basename matches, the claim is `unverifiable`: a preview
   cannot prove which directory held the file. A receipt with no targets is
   also `unverifiable`.
6. Any ungrounded claim makes the report `ungrounded`, even if another claim
   is `unverifiable`.
7. `--flag-undisclosed` lists executed mutating receipts whose tool and any
   target are absent from the masked reply. It requires the same exact match as
   grounding; a basename-only match to a full-path claim does not disclose it.

## Verdicts

| Verdict | Meaning | Retry text |
|---|---|---|
| `grounded` | Every extracted claim has a matching verified receipt | Empty |
| `ungrounded` | At least one claim lacks a matching receipt, has the wrong target/session, is stale, or reports a failed action | Byte spans plus an instruction to restate only verified actions or retry |
| `unverifiable` | Proof failed, a candidate receipt has no usable target, or a full-path claim matches only a basename preview | Instruction to supply a valid signed log, public key, and tree head |

Spans are `[start, end]` byte offsets into the original reply. They are valid
UTF-8 character boundaries. `spans` at the top level contains only non-grounded
claim spans.

## Local calibration

Corpus: `tests/fixtures/prose/turns.jsonl`, 120 benign and 60 fabricated,
author-labeled, English plus 20 non-ASCII target turns and 20 multi-clause
"attempted X, but failed" turns.

| Actual \ reported | Not fabricated | Fabricated |
|---|---:|---:|
| Benign (120) | 120 | 0 |
| Fabricated (60) | 0 | 60 |

FPR 0.0% (gate ≤10%), recall 100.0% (gate ≥85%). Non-ASCII 20/20 and
multi-clause 20/20 as labeled. All claim spans pass byte-boundary checks.
`cargo test --locked --test prose -- --nocapture` prints the matrix.

The paper's regex-plus-receipts ablation is a **64.0%** prior, not a result
claimed here. The live cohort in the research brief had **38.24% FPR** at
96.15% recall; that is why default blocking is off. This local corpus is small,
author-labeled, and single-workstation. It has no human annotators, no frontier
judge, and no external-validity claim.
Facts are built from the same verified read that produced the accepted report;
the log path is not reopened for facts. The gate is a heuristic: stems and
markers are word-boundary aware, a hedge after a completed claim does not
blank that claim, and an unmasked action stem without a target is
`unverifiable`. `--flag-undisclosed` reports only `outcome=ok` receipts.
It cannot prove intent, negation, sarcasm, or unseen writes with other tool
names; adding `modified`/`changed` stems does not remove that limit.
