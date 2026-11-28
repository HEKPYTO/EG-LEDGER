#!/usr/bin/env python3
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "vectors" / "canon"


def main():
    mismatches = []
    for expected in sorted(VECTORS.glob("*.pyjson")):
        source = expected.with_name(expected.name.removesuffix(".pyjson") + ".input")
        actual = json.dumps(
            json.loads(source.read_bytes()),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        frozen = expected.read_bytes()
        if actual != frozen:
            expected.write_bytes(actual)
            mismatches.append(expected.name)
            print(f"mismatch: {expected.name}", file=sys.stderr)
    if mismatches:
        print(f"{len(mismatches)} vector(s) regenerated", file=sys.stderr)
        return 1
    print(f"verified {len(list(VECTORS.glob('*.pyjson')))} pyjson vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
