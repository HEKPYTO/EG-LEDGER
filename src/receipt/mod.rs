use crate::canon::{Canon, canonicalize};
use crate::key::{KeyPair, PublicKey};
use crate::merkle::{self, Hash, Tree};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fmt;

pub const VERSION: &str = "egr/1";
pub const GENESIS: Hash = [0u8; 32];
const SIGN_DOMAIN: &str = "egr/1-sign-v1";
const ALG: &str = "Ed25519";
const OUTCOMES: [&str; 5] = ["ok", "error", "timeout", "crash", "not_executed"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    InvalidField,
    ChainMismatch,
    Signature,
    Encoding,
    Signing,
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidField => "invalid receipt field",
            Self::ChainMismatch => "receipt breaks sequence or chain",
            Self::Signature => "receipt signature verification failed",
            Self::Encoding => "receipt encoding failed",
            Self::Signing => "receipt signing failed",
        };
        f.write_str(message)
    }
}

impl Error for ReceiptError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerInfo {
    pub name: String,
    pub cmd_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolInfo {
    pub name: String,
    pub schema_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPreview {
    pub name: String,
    pub path_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallInfo {
    pub id: String,
    pub args_sha256: String,
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<TargetPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Value>,
}

impl CallInfo {
    pub fn redacted(
        id: impl Into<String>,
        raw_args: &Value,
        targets: Vec<TargetPreview>,
        mode: Canon,
    ) -> Result<Self, ReceiptError> {
        Ok(Self {
            id: id.into(),
            args_sha256: args_digest(raw_args, mode)?,
            redacted: true,
            targets,
            args: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecInfo {
    pub dispatched: bool,
    pub outcome: String,
    pub error_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultInfo {
    pub is_error: bool,
    pub output_sha256: String,
    pub bytes: u64,
    pub redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub v: String,
    pub seq: u64,
    pub session: String,
    pub ts: String,
    pub server: ServerInfo,
    pub tool: ToolInfo,
    pub call: CallInfo,
    pub exec: ExecInfo,
    pub result: ResultInfo,
    pub prev: String,
    pub sig: Signature,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ReceiptInput {
    pub ts: String,
    pub server: ServerInfo,
    pub tool: ToolInfo,
    pub call: CallInfo,
    pub exec: ExecInfo,
    pub result: ResultInfo,
}

#[derive(Clone, Copy, Debug)]
pub struct Commitment {
    pub seq: u64,
    pub leaf: Hash,
    pub chain: Hash,
}

pub struct Prepared {
    pub receipt: Receipt,
    pub commitment: Commitment,
}

#[derive(Clone, Debug)]
pub struct SignedReceipt {
    pub key_id: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone)]
pub struct LedgerState {
    pub session: String,
    pub seq: u64,
    pub chain: Hash,
    pub tree: Tree,
    pub mode: Canon,
}

impl Receipt {
    pub fn body_bytes(&self, mode: Canon) -> Result<Vec<u8>, ReceiptError> {
        let mut value = serde_json::to_value(self).map_err(|_| ReceiptError::Encoding)?;
        value
            .as_object_mut()
            .ok_or(ReceiptError::Encoding)?
            .remove("sig");
        let bytes = serde_json::to_vec(&value).map_err(|_| ReceiptError::Encoding)?;
        canonicalize(&bytes, mode).map_err(|_| ReceiptError::Encoding)
    }

    pub fn line_bytes(&self, mode: Canon) -> Result<Vec<u8>, ReceiptError> {
        let bytes = serde_json::to_vec(self).map_err(|_| ReceiptError::Encoding)?;
        canonicalize(&bytes, mode).map_err(|_| ReceiptError::Encoding)
    }
}

pub fn args_digest(raw_args: &Value, mode: Canon) -> Result<String, ReceiptError> {
    let bytes = serde_json::to_vec(raw_args).map_err(|_| ReceiptError::Encoding)?;
    let bytes = canonicalize(&bytes, mode).map_err(|_| ReceiptError::Encoding)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

pub fn path_digest(path: &str) -> String {
    let normalized = normalize_path(path);
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

fn normalize_path(path: &str) -> String {
    let slashed = path.replace('\\', "/");
    let mut collapsed = String::with_capacity(slashed.len());
    let mut previous_slash = false;
    for ch in slashed.chars() {
        if ch == '/' {
            if previous_slash {
                continue;
            }
            previous_slash = true;
        } else {
            previous_slash = false;
        }
        collapsed.push(ch);
    }
    let mut start = 0;
    while collapsed.as_bytes()[start..].starts_with(b"./") {
        start += 2;
    }
    collapsed[start..].to_string()
}

pub fn chain_hash(previous: &Hash, leaf: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(previous);
    hasher.update(leaf);
    hasher.finalize().into()
}

pub fn signing_payload(
    seq: u64,
    session: &str,
    leaf: &Hash,
    previous: &Hash,
    chain: &Hash,
    root: &Hash,
    mode: Canon,
) -> Result<Vec<u8>, ReceiptError> {
    let value = serde_json::json!([
        SIGN_DOMAIN,
        seq,
        session,
        hex::encode(leaf),
        hex::encode(previous),
        hex::encode(chain),
        hex::encode(root)
    ]);
    let bytes = serde_json::to_vec(&value).map_err(|_| ReceiptError::Encoding)?;
    canonicalize(&bytes, mode).map_err(|_| ReceiptError::Encoding)
}

pub fn validate(receipt: &Receipt, mode: Canon) -> Result<(), ReceiptError> {
    if receipt.v != VERSION
        || receipt.sig.alg != ALG
        || receipt.sig.key_id.is_empty()
        || receipt.session.is_empty()
        || receipt.server.name.is_empty()
        || receipt.tool.name.is_empty()
        || receipt.call.id.is_empty()
    {
        return Err(ReceiptError::InvalidField);
    }
    if receipt.call.redacted == receipt.call.args.is_some() {
        return Err(ReceiptError::InvalidField);
    }
    if !valid_targets(&receipt.call.targets) {
        return Err(ReceiptError::InvalidField);
    }
    if !OUTCOMES.contains(&receipt.exec.outcome.as_str()) {
        return Err(ReceiptError::InvalidField);
    }
    if receipt.exec.dispatched != (receipt.exec.outcome != "not_executed") {
        return Err(ReceiptError::InvalidField);
    }
    if receipt.exec.outcome == "ok"
        && (receipt.result.is_error || !receipt.exec.error_code.is_empty())
    {
        return Err(ReceiptError::InvalidField);
    }
    if receipt.exec.outcome == "error" && !receipt.result.is_error {
        return Err(ReceiptError::InvalidField);
    }
    if !receipt.result.redacted {
        return Err(ReceiptError::InvalidField);
    }
    match &receipt.call.args {
        Some(args) => {
            if !args.is_object() || args_digest(args, mode)? != receipt.call.args_sha256 {
                return Err(ReceiptError::InvalidField);
            }
        }
        None => {
            if !receipt.call.redacted {
                return Err(ReceiptError::InvalidField);
            }
        }
    }
    if !valid_timestamp(&receipt.ts) {
        return Err(ReceiptError::InvalidField);
    }
    if !is_hex(&receipt.server.cmd_sha256, 32)
        || !is_hex(&receipt.tool.schema_sha256, 32)
        || !is_hex(&receipt.call.args_sha256, 32)
        || !is_hex(&receipt.result.output_sha256, 32)
        || !is_hex(&receipt.prev, 32)
        || !is_hex(&receipt.sig.sig, 64)
    {
        return Err(ReceiptError::InvalidField);
    }
    Ok(())
}

fn valid_timestamp(timestamp: &str) -> bool {
    let bytes = timestamp.as_bytes();
    if bytes.len() != 24 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        let digit = byte.is_ascii_digit();
        let valid = match index {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'.',
            23 => *byte == b'Z',
            _ => digit,
        };
        if !valid {
            return false;
        }
    }
    let month = digits(bytes, 5);
    let day = digits(bytes, 8);
    let hour = digits(bytes, 11);
    let minute = digits(bytes, 14);
    let second = digits(bytes, 17);
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

fn digits(bytes: &[u8], start: usize) -> u8 {
    (bytes[start] - b'0') * 10 + (bytes[start + 1] - b'0')
}

fn is_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_targets(targets: &[TargetPreview]) -> bool {
    let mut seen = HashSet::new();
    targets.len() <= 16
        && targets.iter().all(|target| {
            !target.name.is_empty()
                && target.name != "."
                && target.name != ".."
                && !target.name.contains(['/', '\\'])
                && !target.name.chars().any(char::is_control)
                && target.name.len() <= 255
                && is_hex(&target.path_sha256, 32)
                && seen.insert(target.name.as_str())
        })
}

impl LedgerState {
    pub fn new(session: impl Into<String>) -> Self {
        Self::new_with_canon(session, Canon::Jcs)
    }

    pub fn new_with_canon(session: impl Into<String>, mode: Canon) -> Self {
        Self {
            session: session.into(),
            seq: 0,
            chain: GENESIS,
            tree: Tree::new(),
            mode,
        }
    }

    pub fn prepare(&self, input: ReceiptInput, key: &KeyPair) -> Result<Prepared, ReceiptError> {
        let seq = self.seq + 1;
        let previous = self.chain;
        let mut receipt = Receipt {
            v: VERSION.into(),
            seq,
            session: self.session.clone(),
            ts: input.ts,
            server: input.server,
            tool: input.tool,
            call: input.call,
            exec: input.exec,
            result: input.result,
            prev: hex::encode(previous),
            sig: Signature {
                alg: ALG.into(),
                key_id: key.key_id.clone(),
                sig: "00".repeat(64),
            },
        };
        validate(&receipt, self.mode)?;
        let body = receipt.body_bytes(self.mode)?;
        let leaf = merkle::leaf_hash(&body);
        let root = self.tree.root_after(leaf);
        let chain = chain_hash(&previous, &leaf);
        let payload = signing_payload(
            seq,
            &self.session,
            &leaf,
            &previous,
            &chain,
            &root,
            self.mode,
        )?;
        let signature = key
            .sign(&key.key_id, &payload)
            .map_err(|_| ReceiptError::Signing)?;
        receipt.sig.sig = hex::encode(signature);
        Ok(Prepared {
            receipt,
            commitment: Commitment { seq, leaf, chain },
        })
    }

    pub fn commit(&mut self, commitment: Commitment) {
        self.tree.append(commitment.leaf);
        self.seq = commitment.seq;
        self.chain = commitment.chain;
    }

    pub fn append(&mut self, input: ReceiptInput, key: &KeyPair) -> Result<Receipt, ReceiptError> {
        let prepared = self.prepare(input, key)?;
        self.commit(prepared.commitment);
        Ok(prepared.receipt)
    }

    pub fn verify(&mut self, receipt: &Receipt, public: &PublicKey) -> Result<(), ReceiptError> {
        let (commitment, signed) = self.build(receipt)?;
        public
            .verify(&signed.key_id, &signed.payload, &signed.signature)
            .map_err(|_| ReceiptError::Signature)?;
        self.commit(commitment);
        Ok(())
    }

    pub fn prepare_for_verify(&mut self, receipt: &Receipt) -> Result<SignedReceipt, ReceiptError> {
        let (commitment, signed) = self.build(receipt)?;
        self.commit(commitment);
        Ok(signed)
    }

    fn build(&self, receipt: &Receipt) -> Result<(Commitment, SignedReceipt), ReceiptError> {
        validate(receipt, self.mode)?;
        if receipt.seq != self.seq + 1
            || receipt.session != self.session
            || receipt.prev != hex::encode(self.chain)
        {
            return Err(ReceiptError::ChainMismatch);
        }
        let body = receipt.body_bytes(self.mode)?;
        let leaf = merkle::leaf_hash(&body);
        let root = self.tree.root_after(leaf);
        let chain = chain_hash(&self.chain, &leaf);
        let payload = signing_payload(
            receipt.seq,
            &self.session,
            &leaf,
            &self.chain,
            &chain,
            &root,
            self.mode,
        )?;
        let signature = hex::decode(&receipt.sig.sig).map_err(|_| ReceiptError::InvalidField)?;
        Ok((
            Commitment {
                seq: receipt.seq,
                leaf,
                chain,
            },
            SignedReceipt {
                key_id: receipt.sig.key_id.clone(),
                payload,
                signature,
            },
        ))
    }

    pub fn root(&self) -> Hash {
        self.tree.root()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon::Canon;
    use crate::key::KeyPair;
    use serde_json::json;

    fn signed_receipt() -> Receipt {
        let mut ledger = LedgerState::new_with_canon("s1", Canon::Jcs);
        let args = json!({"path":"notes.txt"});
        let input = ReceiptInput {
            ts: "2026-11-28T00:00:00.000Z".into(),
            server: ServerInfo {
                name: "fs".into(),
                cmd_sha256: "00".repeat(32),
            },
            tool: ToolInfo {
                name: "write_file".into(),
                schema_sha256: "00".repeat(32),
            },
            call: CallInfo::redacted("1", &args, Vec::new(), Canon::Jcs).unwrap(),
            exec: ExecInfo {
                dispatched: true,
                outcome: "ok".into(),
                error_code: String::new(),
            },
            result: ResultInfo {
                is_error: false,
                output_sha256: "00".repeat(32),
                bytes: 0,
                redacted: true,
            },
        };
        ledger.append(input, &KeyPair::generate()).unwrap()
    }

    #[test]
    fn call_redaction_and_args_stay_consistent() {
        let mut receipt = signed_receipt();
        assert_eq!(validate(&receipt, Canon::Jcs), Ok(()));
        receipt.call.redacted = false;
        assert_eq!(
            validate(&receipt, Canon::Jcs),
            Err(ReceiptError::InvalidField)
        );

        let mut receipt = signed_receipt();
        receipt.call.redacted = false;
        receipt.call.args = Some(json!({"path":"notes.txt"}));
        receipt.call.args_sha256 =
            args_digest(receipt.call.args.as_ref().unwrap(), Canon::Jcs).unwrap();
        assert_eq!(validate(&receipt, Canon::Jcs), Ok(()));
        receipt.call.redacted = true;
        assert_eq!(
            validate(&receipt, Canon::Jcs),
            Err(ReceiptError::InvalidField)
        );
    }
}
