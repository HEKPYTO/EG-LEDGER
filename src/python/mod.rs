use crate::canon::{Canon, canonicalize};
use crate::log::MAX_LINE_BYTES;
use crate::merkle::{Hash, Tree, empty_root};
use crate::verify::{VerifyReport, VerifyStatus};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

const ED25519_PREFIX: &str = "ed25519:";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const LOG_DOMAIN: &str = "epistemic-guard:receipt-log-entry:v1";
const MAX_PUBKEY_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expectations {
    pub size: Option<u64>,
    pub root: Option<String>,
    pub chain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonError {
    Io,
    Invalid,
    Encoding,
}

impl fmt::Display for PythonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Io => "python log I/O failed",
            Self::Invalid => "invalid python log input",
            Self::Encoding => "python log encoding failed",
        };
        f.write_str(message)
    }
}

impl Error for PythonError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolReceipt {
    tool: String,
    ok: bool,
    executed: bool,
    error_code: String,
    call_id: String,
    args: Value,
    output: String,
    output_sha256: String,
    tool_definition_sha256: String,
    endpoint_id: String,
    evidence_tier: String,
    #[serde(default)]
    effect_observation: Option<Value>,
    timestamp_utc: String,
    session_id: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptLogEntry {
    seq: u64,
    receipt: ToolReceipt,
    public_key_hex: String,
    leaf_sha256: String,
    chain_sha256: String,
    merkle_root: String,
    entry_signature: String,
    prev_chain_sha256: Option<String>,
    aer1: Option<Value>,
    #[serde(rename = "operation_key")]
    _operation_key: Option<String>,
    #[serde(rename = "operation_input_sha256")]
    _operation_input_sha256: Option<String>,
    #[serde(rename = "cached_rpc_result")]
    _cached_rpc_result: Option<Value>,
}

struct State {
    session: String,
    previous: String,
    call_ids: HashSet<String>,
    tree: Tree,
    count: u64,
}

enum LineRead {
    Line,
    Eof,
    TooLarge,
    Truncated,
}

pub fn verify_python_log(
    log_path: &Path,
    pubkey_path: &Path,
    anchors: &Expectations,
) -> Result<VerifyReport, PythonError> {
    let public = match load_public_key(pubkey_path) {
        Ok(public) => public,
        Err(_) => return Ok(invalid("invalid public key file")),
    };
    let key_hex = hex::encode(public.to_bytes());
    let file = File::open(log_path).map_err(|_| PythonError::Io)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut state: Option<State> = None;

    loop {
        line.clear();
        match read_line(&mut reader, &mut line)? {
            LineRead::Line => {}
            LineRead::Eof => break,
            LineRead::TooLarge => return Ok(invalid("oversized log line")),
            LineRead::Truncated => return Ok(invalid("unterminated log line")),
        }
        let canonical = match canonicalize(&line, Canon::PyJson) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(invalid("invalid canonical JSON")),
        };
        if canonical != line {
            return Ok(invalid("noncanonical log line"));
        }
        let entry: ReceiptLogEntry = match serde_json::from_slice(&line) {
            Ok(entry) => entry,
            Err(_) => return Ok(invalid("invalid receipt log entry")),
        };
        if entry.aer1.is_some() {
            return Ok(invalid("unsupported aer1 field"));
        }

        if state.is_none() {
            let previous = entry.prev_chain_sha256.as_deref().unwrap_or(GENESIS);
            if !is_lower_hex(previous, 32) || entry.receipt.session_id.is_empty() {
                return Ok(invalid("invalid initial chain or session"));
            }
            state = Some(State {
                session: entry.receipt.session_id.clone(),
                previous: previous.to_string(),
                call_ids: HashSet::new(),
                tree: Tree::new(),
                count: 0,
            });
        }
        let ledger = state.as_mut().expect("state initialized");

        if entry.seq != ledger.count
            || (ledger.count > 0 && entry.prev_chain_sha256.is_some())
            || !is_lower_hex(&entry.public_key_hex, 32)
            || entry.public_key_hex != key_hex
            || entry.receipt.session_id != ledger.session
            || ledger.call_ids.contains(&entry.receipt.call_id)
        {
            return Ok(invalid(
                "receipt log sequence, key, session, or call id mismatch",
            ));
        }

        let output_sha = match validate_receipt(&entry.receipt) {
            Ok(sha) => sha,
            Err(_) => return Ok(invalid("invalid tool receipt")),
        };
        let receipt_bytes = match receipt_bytes(&entry.receipt, &output_sha) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(invalid("receipt canonicalization failed")),
        };
        let receipt_signature = match decode_signature(&entry.receipt.signature) {
            Ok(signature) => signature,
            Err(_) => return Ok(invalid("invalid receipt signature")),
        };
        if public
            .verify(&receipt_bytes, &Signature::from_bytes(&receipt_signature))
            .is_err()
        {
            return Ok(invalid("receipt signature verification failed"));
        }

        let leaf = leaf_hash(&receipt_bytes, &entry.receipt.signature);
        let leaf_hex = hex::encode(leaf);
        if entry.leaf_sha256 != leaf_hex {
            return Ok(invalid("leaf hash mismatch"));
        }
        let chain_hex = chain_hash(&ledger.previous, &leaf);
        if entry.chain_sha256 != chain_hex {
            return Ok(invalid("chain hash mismatch"));
        }
        let root = ledger.tree.root_after(leaf);
        let root_hex = hex::encode(root);
        if entry.merkle_root != root_hex {
            return Ok(invalid("merkle root mismatch"));
        }
        let entry_bytes = match log_entry_bytes(
            ledger.count,
            &ledger.session,
            &leaf_hex,
            &ledger.previous,
            &chain_hex,
            &root_hex,
        ) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(invalid("log entry canonicalization failed")),
        };
        let entry_signature = match decode_signature(&entry.entry_signature) {
            Ok(signature) => signature,
            Err(_) => return Ok(invalid("invalid log entry signature")),
        };
        if public
            .verify(&entry_bytes, &Signature::from_bytes(&entry_signature))
            .is_err()
        {
            return Ok(invalid("log entry signature verification failed"));
        }

        ledger.call_ids.insert(entry.receipt.call_id);
        ledger.tree.append(leaf);
        ledger.previous = chain_hex;
        ledger.count += 1;
    }

    match state {
        Some(ledger) => Ok(finish(
            ledger.count,
            ledger.tree.root(),
            &ledger.previous,
            anchors,
        )),
        None => Ok(finish(0, empty_root(), GENESIS, anchors)),
    }
}

fn validate_receipt(receipt: &ToolReceipt) -> Result<String, PythonError> {
    let output_sha = hex::encode(Sha256::digest(receipt.output.as_bytes()));
    if receipt.output_sha256 != output_sha
        || receipt.call_id.is_empty()
        || !receipt.args.is_object()
    {
        return Err(PythonError::Invalid);
    }
    let allowed = receipt
        .args
        .as_object()
        .expect("object checked")
        .values()
        .all(|value| matches!(value, Value::String(_) | Value::Bool(_) | Value::Number(_)));
    if !allowed {
        return Err(PythonError::Invalid);
    }
    if receipt
        .effect_observation
        .as_ref()
        .is_some_and(|value| !value.is_object())
    {
        return Err(PythonError::Invalid);
    }
    Ok(output_sha)
}

fn receipt_bytes(receipt: &ToolReceipt, output_sha: &str) -> Result<Vec<u8>, PythonError> {
    let mut object = Map::new();
    object.insert("args".into(), receipt.args.clone());
    object.insert("call_id".into(), Value::String(receipt.call_id.clone()));
    object.insert(
        "error_code".into(),
        Value::String(receipt.error_code.clone()),
    );
    object.insert("executed".into(), Value::Bool(receipt.executed));
    object.insert("ok".into(), Value::Bool(receipt.ok));
    object.insert("output_sha256".into(), Value::String(output_sha.into()));
    object.insert(
        "timestamp_utc".into(),
        Value::String(receipt.timestamp_utc.clone()),
    );
    object.insert("tool".into(), Value::String(receipt.tool.clone()));
    if !receipt.session_id.is_empty() {
        object.insert(
            "session_id".into(),
            Value::String(receipt.session_id.clone()),
        );
    }
    if !receipt.tool_definition_sha256.is_empty() {
        object.insert(
            "tool_definition_sha256".into(),
            Value::String(receipt.tool_definition_sha256.clone()),
        );
    }
    if !receipt.endpoint_id.is_empty() {
        object.insert(
            "endpoint_id".into(),
            Value::String(receipt.endpoint_id.clone()),
        );
    }
    if !receipt.evidence_tier.is_empty() {
        object.insert(
            "evidence_tier".into(),
            Value::String(receipt.evidence_tier.clone()),
        );
    }
    if let Some(effect) = &receipt.effect_observation {
        object.insert("effect_observation".into(), effect.clone());
    }
    let raw = serde_json::to_vec(&Value::Object(object)).map_err(|_| PythonError::Encoding)?;
    canonicalize(&raw, Canon::PyJson).map_err(|_| PythonError::Encoding)
}

fn log_entry_bytes(
    seq: u64,
    session: &str,
    leaf: &str,
    previous: &str,
    chain: &str,
    root: &str,
) -> Result<Vec<u8>, PythonError> {
    let value = serde_json::json!({
        "domain": LOG_DOMAIN,
        "seq": seq,
        "session_id": session,
        "leaf_sha256": leaf,
        "prev_chain_sha256": previous,
        "chain_sha256": chain,
        "merkle_root": root,
    });
    let raw = serde_json::to_vec(&value).map_err(|_| PythonError::Encoding)?;
    canonicalize(&raw, Canon::PyJson).map_err(|_| PythonError::Encoding)
}

fn leaf_hash(receipt_bytes: &[u8], signature: &str) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0u8]);
    hasher.update(receipt_bytes);
    hasher.update(b"|");
    hasher.update(signature.as_bytes());
    hasher.finalize().into()
}

fn chain_hash(previous: &str, leaf: &Hash) -> String {
    let mut hasher = Sha256::new();
    hasher.update(previous.as_bytes());
    hasher.update(b":");
    hasher.update(leaf);
    hex::encode(hasher.finalize())
}

fn decode_signature(value: &str) -> Result<[u8; 64], PythonError> {
    let encoded = value
        .strip_prefix(ED25519_PREFIX)
        .ok_or(PythonError::Invalid)?;
    let bytes = encoded.as_bytes();
    if bytes.len() != 88 || !bytes.ends_with(b"==") {
        return Err(PythonError::Invalid);
    }
    let mut out = [0u8; 64];
    let mut index = 0;
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in &bytes[..86] {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(PythonError::Invalid),
        };
        accumulator = (accumulator << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out[index] = ((accumulator >> bits) & 0xFF) as u8;
            index += 1;
        }
    }
    if index != 64 || bits != 4 || accumulator & 0x0F != 0 {
        return Err(PythonError::Invalid);
    }
    Ok(out)
}

fn load_public_key(path: &Path) -> Result<VerifyingKey, PythonError> {
    let text = read_bounded(path, MAX_PUBKEY_BYTES)?;
    let text = std::str::from_utf8(&text).map_err(|_| PythonError::Invalid)?;
    let trimmed = text.trim();
    let owned: String;
    let hex_value = if trimmed.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed).map_err(|_| PythonError::Invalid)?;
        let object = value.as_object().ok_or(PythonError::Invalid)?;
        owned = object
            .get("public_key_hex")
            .and_then(Value::as_str)
            .ok_or(PythonError::Invalid)?
            .trim()
            .to_string();
        owned.as_str()
    } else {
        trimmed
    };
    let mut bytes = [0u8; 32];
    if !is_hex(hex_value, 32) {
        return Err(PythonError::Invalid);
    }
    hex::decode_to_slice(hex_value, &mut bytes).map_err(|_| PythonError::Invalid)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| PythonError::Invalid)
}

fn finish(count: u64, root: Hash, chain: &str, anchors: &Expectations) -> VerifyReport {
    let root_hex = hex::encode(root);
    if let Some(size) = anchors.size
        && size != count
    {
        return invalid("entry count mismatch");
    }
    if let Some(expected) = &anchors.root {
        let expected = match normalize_hex(expected, 32) {
            Some(value) => value,
            None => return invalid("invalid expected root"),
        };
        if expected != root_hex {
            return invalid("expected root mismatch");
        }
    }
    if let Some(expected) = &anchors.chain {
        let expected = match normalize_hex(expected, 32) {
            Some(value) => value,
            None => return invalid("invalid expected chain"),
        };
        if expected != chain {
            return invalid("expected chain mismatch");
        }
    }
    if anchors.size.is_some() && anchors.chain.is_some() {
        VerifyReport {
            status: VerifyStatus::Verified,
            reason: None,
        }
    } else {
        unverified("missing pinned entry count and chain")
    }
}

fn read_line(reader: &mut BufReader<File>, line: &mut Vec<u8>) -> Result<LineRead, PythonError> {
    loop {
        let available = reader.fill_buf().map_err(|_| PythonError::Io)?;
        if available.is_empty() {
            return Ok(if line.is_empty() {
                LineRead::Eof
            } else {
                LineRead::Truncated
            });
        }
        match available.iter().position(|byte| *byte == b'\n') {
            Some(position) => {
                if line.len() + position + 1 > MAX_LINE_BYTES {
                    return Ok(LineRead::TooLarge);
                }
                line.extend_from_slice(&available[..position + 1]);
                reader.consume(position + 1);
                line.pop();
                return Ok(LineRead::Line);
            }
            None => {
                if line.len() + available.len() >= MAX_LINE_BYTES {
                    return Ok(LineRead::TooLarge);
                }
                line.extend_from_slice(available);
                let length = available.len();
                reader.consume(length);
            }
        }
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, PythonError> {
    let file = File::open(path).map_err(|_| PythonError::Io)?;
    let mut bytes = Vec::new();
    let length = file
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| PythonError::Io)?;
    if length > limit {
        return Err(PythonError::Invalid);
    }
    Ok(bytes)
}

fn normalize_hex(value: &str, bytes: usize) -> Option<String> {
    let text = value.trim();
    if text.len() != bytes * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

fn is_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn invalid(reason: &'static str) -> VerifyReport {
    VerifyReport {
        status: VerifyStatus::Invalid,
        reason: Some(reason),
    }
}

fn unverified(reason: &'static str) -> VerifyReport {
    VerifyReport {
        status: VerifyStatus::Unverified,
        reason: Some(reason),
    }
}
