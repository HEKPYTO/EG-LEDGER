#![allow(dead_code)]

use eg_ledger::canon::{Canon, canonicalize};
use eg_ledger::key::{KeyPair, PublicKey};
use eg_ledger::log::{LogWriter, MAX_LINE_BYTES};
use eg_ledger::receipt::{
    CallInfo, ExecInfo, Receipt, ReceiptInput, ResultInfo, ServerInfo, ToolInfo, args_digest,
};
use eg_ledger::verify::{VerifyReport, verify_log};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct Fixture {
    pub dir: PathBuf,
    pub key_path: PathBuf,
    pub pub_path: PathBuf,
    pub log_path: PathBuf,
    pub head_path: PathBuf,
    pub key: KeyPair,
    pub mode: Canon,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        Self::new_with_canon(name, Canon::Jcs)
    }

    pub fn new_pyjson(name: &str) -> Self {
        Self::new_with_canon(name, Canon::PyJson)
    }

    pub fn new_with_canon(name: &str, mode: Canon) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("eg-test-{name}-{stamp}-{unique}"));
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("key.json");
        let pub_path = dir.join("pub.json");
        let key = KeyPair::generate_with_id("k1");
        key.write_new(&key_path, &pub_path).unwrap();
        Self {
            dir: dir.clone(),
            key_path,
            pub_path,
            log_path: dir.join("receipts.jsonl"),
            head_path: dir.join("head.json"),
            key,
            mode,
        }
    }

    pub fn input(&self, seq: u64, path: &str) -> ReceiptInput {
        let args = json!({"path": path});
        ReceiptInput {
            ts: "2026-11-28T00:00:00.000Z".into(),
            server: ServerInfo {
                name: "fs".into(),
                cmd_sha256: hex::encode(Sha256::digest(b"fs")),
            },
            tool: ToolInfo {
                name: "write_file".into(),
                schema_sha256: hex::encode(Sha256::digest(b"schema")),
            },
            call: CallInfo::redacted(seq.to_string(), &args, Vec::new(), self.mode).unwrap(),
            exec: ExecInfo {
                dispatched: true,
                outcome: "ok".into(),
                error_code: String::new(),
            },
            result: ResultInfo {
                is_error: false,
                output_sha256: hex::encode(Sha256::digest(b"output")),
                bytes: 42,
                redacted: true,
            },
        }
    }

    pub fn input_with_args(&self, seq: u64, args: serde_json::Value) -> ReceiptInput {
        let mut input = self.input(seq, "notes.txt");
        input.call = CallInfo {
            id: seq.to_string(),
            args_sha256: args_digest(&args, self.mode).unwrap(),
            redacted: false,
            targets: Vec::new(),
            args: Some(args),
        };
        input
    }

    pub fn build(&self, count: usize) -> Vec<Receipt> {
        let mut writer = LogWriter::new_with_canon(
            &self.log_path,
            &self.head_path,
            2,
            self.key.clone(),
            "session-1",
            self.mode,
        )
        .unwrap();
        let mut receipts = Vec::new();
        for seq in 1..=count as u64 {
            let mut input = self.input(seq, "notes.txt");
            if self.mode == Canon::PyJson {
                input.server.name = "café/文件".into();
            }
            receipts.push(writer.append(input).unwrap());
        }
        writer.write_head().unwrap();
        receipts
    }

    pub fn lines(&self) -> Vec<Vec<u8>> {
        let raw = fs::read(&self.log_path).unwrap();
        assert!(raw.is_empty() || raw.ends_with(b"\n"));
        raw.split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| line.to_vec())
            .collect()
    }

    pub fn write_lines(&self, lines: &[Vec<u8>]) {
        let mut raw = Vec::new();
        for line in lines {
            raw.extend_from_slice(line);
            raw.push(b'\n');
        }
        fs::write(&self.log_path, raw).unwrap();
    }

    pub fn verify(&self, with_head: bool) -> VerifyReport {
        verify_paths(
            &self.log_path,
            &self.pub_path,
            with_head.then_some(self.head_path.as_path()),
            self.mode,
        )
    }

    pub fn other_pubkey(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        KeyPair::generate_with_id("k1")
            .write_new(&self.dir.join(format!("{name}.key")), &path)
            .unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub fn verify_paths(log: &Path, pubkey: &Path, head: Option<&Path>, mode: Canon) -> VerifyReport {
    verify_log(log, pubkey, head, mode).unwrap()
}

pub fn edit_line(line: &[u8], edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    edit_line_with_mode(line, edit, Canon::Jcs)
}

pub fn edit_line_with_mode(
    line: &[u8],
    edit: impl FnOnce(&mut serde_json::Value),
    mode: Canon,
) -> Vec<u8> {
    let mut value: serde_json::Value = serde_json::from_slice(line).unwrap();
    edit(&mut value);
    canonicalize(&serde_json::to_vec(&value).unwrap(), mode).unwrap()
}

pub fn read_json(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

pub fn write_json(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

pub fn load_public(path: &Path) -> PublicKey {
    PublicKey::load(path).unwrap()
}

pub fn oversized_line() -> Vec<u8> {
    vec![b'x'; MAX_LINE_BYTES + 1]
}
