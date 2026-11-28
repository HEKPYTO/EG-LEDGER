from pathlib import Path
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import types

ROOT = Path(__file__).resolve().parent.parent
if len(sys.argv) < 2:
    raise SystemExit("usage: gen_python_log.py <reference-checkout>")
REFERENCE = Path(sys.argv[1]).resolve()
VENV = ROOT / "target" / "python-fixture-venv"
FIXTURES = ROOT / "tests" / "fixtures" / "python"

GENESIS = "0" * 64
SESSION = "py-session-fixture"

def ensure_venv():
    python = VENV / "bin" / "python"
    marker = VENV / "fixture-ready"
    if not python.exists():
        VENV.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([sys.executable, "-m", "venv", str(VENV)], check=True)
    if not marker.exists():
        subprocess.run(
            [str(python), "-m", "pip", "install", "--quiet", "pydantic", "cryptography"],
            check=True,
        )
        marker.touch()
    return python


def reexec(python):
    if Path(sys.executable).absolute() != python.absolute():
        os.execv(str(python), [str(python), str(Path(__file__).resolve()), *sys.argv[1:]])


def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(leaves):
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = list(leaves)
    while len(level) > 1:
        level = [
            node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ]
    return level[0].hex()


def make_receipt(tool_receipt_type, index, output, args, effect, signer):
    receipt = tool_receipt_type(
        tool="read_file",
        ok=True,
        executed=True,
        error_code="",
        call_id=f"py-call-{index}",
        args=args,
        output=output,
        output_sha256="",
        tool_definition_sha256=hashlib.sha256(b"read_file-schema").hexdigest(),
        endpoint_id="fs-local",
        evidence_tier="tool_verified",
        effect_observation=effect,
        timestamp_utc=f"2026-11-28T00:00:0{index}.000Z",
        session_id=SESSION,
        signature="",
    )
    return signer.sign_receipt(receipt)

def load_reference_module(name):
    package = sys.modules.get("epistemic_guard")
    if package is None:
        package = types.ModuleType("epistemic_guard")
        package.__path__ = [str(REFERENCE / "src" / "epistemic_guard")]
        sys.modules["epistemic_guard"] = package
    path = REFERENCE / "src" / "epistemic_guard" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"epistemic_guard.{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main():
    reexec(ensure_venv())
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    load_reference_module("exceptions")
    schemas = load_reference_module("schemas")
    provenance = load_reference_module("provenance")
    DomainSigner = provenance.DomainSigner
    canonical_receipt_bytes = provenance.canonical_receipt_bytes
    Provenance = schemas.Provenance
    ToolReceipt = schemas.ToolReceipt

    seed = hashlib.sha256(b"eg-python-fixture-signer-v1").digest()
    private = Ed25519PrivateKey.from_private_bytes(seed)
    signer = DomainSigner(Provenance.TOOL_VERIFIED, private)
    public_key_hex = signer.public_key_bytes.hex()

    cases = [
        ("output-one", {"path": "notes.txt", "n": 1}, None),
        ("café/文件", {"path": "文档.txt", "ok": True}, {"changed": [1, 2]}),
        ("output-three", {"path": "notes.txt", "ratio": 0.5}, None),
    ]

    leaves = []
    chain = GENESIS
    lines = []
    for index, (output, args, effect) in enumerate(cases):
        receipt = make_receipt(ToolReceipt, index, output, args, effect, signer)
        canonical_receipt = canonical_receipt_bytes(receipt)
        leaf = leaf_hash(canonical_receipt + b"|" + receipt.signature.encode("utf-8"))
        leaf_hex = leaf.hex()
        chain_hex = hashlib.sha256(chain.encode("ascii") + b":" + leaf).hexdigest()
        leaves.append(leaf)
        root = merkle_root(leaves)
        entry_signature = signer.sign_log_entry(
            seq=index,
            session_id=receipt.session_id,
            leaf_sha256=leaf_hex,
            prev_chain_sha256=chain,
            chain_sha256=chain_hex,
            merkle_root=root,
        )
        entry = {
            "seq": index,
            "receipt": receipt.model_dump(exclude_none=True),
            "public_key_hex": public_key_hex,
            "leaf_sha256": leaf_hex,
            "chain_sha256": chain_hex,
            "merkle_root": root,
            "entry_signature": entry_signature,
        }
        lines.append(
            json.dumps(entry, sort_keys=True, separators=(",", ":"), allow_nan=False)
        )
        chain = chain_hex

    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "receipts.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (FIXTURES / "pubkey.hex").write_text(public_key_hex + "\n", encoding="utf-8")
    (FIXTURES / "expected_head.json").write_text(
        json.dumps(
            {
                "size": len(lines),
                "root": merkle_root(leaves),
                "chain_sha256": chain,
                "public_key_hex": public_key_hex,
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
