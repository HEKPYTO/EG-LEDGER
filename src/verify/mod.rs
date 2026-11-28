use crate::canon::{Canon, canonicalize};
use crate::key::PublicKey;
use crate::log::MAX_LINE_BYTES;
use crate::merkle::{TreeHead, empty_root};
use crate::receipt::{LedgerState, Receipt, SignedReceipt};
use std::error::Error;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStatus {
    Verified,
    Unverified,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub status: VerifyStatus,
    pub reason: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Io,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("verification I/O failed")
    }
}

impl Error for VerifyError {}

pub fn verify_log(
    log_path: &Path,
    pubkey_path: &Path,
    head_path: Option<&Path>,
    mode: Canon,
) -> Result<VerifyReport, VerifyError> {
    Ok(verify_log_receipts(log_path, pubkey_path, head_path, mode)?.0)
}

pub fn verify_log_receipts(
    log_path: &Path,
    pubkey_path: &Path,
    head_path: Option<&Path>,
    mode: Canon,
) -> Result<(VerifyReport, Vec<Receipt>), VerifyError> {
    let public = match PublicKey::load(pubkey_path) {
        Ok(public) => public,
        Err(_) => return Ok((invalid("invalid public key file"), Vec::new())),
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(log_path)
        .map_err(|_| VerifyError::Io)?;
    if !file.metadata().map_err(|_| VerifyError::Io)?.is_file() {
        return Ok((invalid("invalid log file"), Vec::new()));
    }
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut state: Option<LedgerState> = None;
    let mut receipts = Vec::new();
    let mut signed: Vec<SignedReceipt> = Vec::new();

    loop {
        line.clear();
        match read_line(&mut reader, &mut line)? {
            LineRead::Line => {}
            LineRead::Eof => break,
            LineRead::TooLarge => return Ok((invalid("oversized log line"), Vec::new())),
            LineRead::Truncated => return Ok((invalid("unterminated log line"), Vec::new())),
        }
        let canonical = match canonicalize(&line, mode) {
            Ok(bytes) => bytes,
            Err(_) => return Ok((invalid("invalid canonical JSON"), Vec::new())),
        };
        if canonical != line {
            return Ok((invalid("noncanonical log line"), Vec::new()));
        }
        let receipt: Receipt = match serde_json::from_slice(&line) {
            Ok(receipt) => receipt,
            Err(_) => return Ok((invalid("invalid receipt"), Vec::new())),
        };
        let ledger =
            state.get_or_insert_with(|| LedgerState::new_with_canon(receipt.session.clone(), mode));
        let prepared = match ledger.prepare_for_verify(&receipt) {
            Ok(prepared) => prepared,
            Err(_) => return Ok((invalid("receipt verification failed"), Vec::new())),
        };
        signed.push(prepared);
        receipts.push(receipt);
    }

    if !signed.is_empty() {
        let key_ids: Vec<&str> = signed.iter().map(|item| item.key_id.as_str()).collect();
        let payloads: Vec<&[u8]> = signed.iter().map(|item| item.payload.as_slice()).collect();
        let signatures: Vec<&[u8]> = signed
            .iter()
            .map(|item| item.signature.as_slice())
            .collect();
        if public
            .verify_many(&key_ids, &payloads, &signatures)
            .is_err()
        {
            return Ok((invalid("receipt verification failed"), Vec::new()));
        }
    }

    let report = match (state, head_path) {
        (None, None) => unverified("missing signed tree head"),
        (None, Some(path)) => check_head(path, &public, 0, empty_root(), mode)?,
        (Some(_), None) => unverified("missing signed tree head"),
        (Some(ledger), Some(path)) => check_head(path, &public, ledger.seq, ledger.root(), mode)?,
    };
    Ok((report, receipts))
}

enum LineRead {
    Line,
    Eof,
    TooLarge,
    Truncated,
}

fn read_line(reader: &mut BufReader<File>, line: &mut Vec<u8>) -> Result<LineRead, VerifyError> {
    loop {
        let available = reader.fill_buf().map_err(|_| VerifyError::Io)?;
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

fn check_head(
    path: &Path,
    public: &PublicKey,
    size: u64,
    root: [u8; 32],
    mode: Canon,
) -> Result<VerifyReport, VerifyError> {
    let bytes = match read_bounded(path) {
        Ok(bytes) => bytes,
        Err(()) => return Ok(invalid("invalid tree head")),
    };
    let canonical = match canonicalize(&bytes, mode) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(invalid("invalid tree head")),
    };
    if canonical != bytes {
        return Ok(invalid("noncanonical tree head"));
    }
    let head: TreeHead = match serde_json::from_slice(&bytes) {
        Ok(head) => head,
        Err(_) => return Ok(invalid("invalid tree head")),
    };
    if head.verify(public, mode).is_err() {
        return Ok(invalid("invalid tree head signature"));
    }
    if head.size != size || head.root != hex::encode(root) {
        return Ok(invalid("tree head mismatch"));
    }
    Ok(VerifyReport {
        status: VerifyStatus::Verified,
        reason: None,
    })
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

pub fn exit_code(report: &VerifyReport) -> u8 {
    match report.status {
        VerifyStatus::Verified => 0,
        VerifyStatus::Unverified => 1,
        VerifyStatus::Invalid => 2,
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, ()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut bytes = Vec::new();
    let length = file
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if length > MAX_LINE_BYTES {
        return Err(());
    }
    Ok(bytes)
}
