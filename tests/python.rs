mod common;

use common::Fixture;
use ed25519_dalek::SigningKey;
use eg_ledger::canon::{Canon, canonicalize};
use eg_ledger::python::{Expectations, verify_python_log};
use eg_ledger::verify::{VerifyReport, VerifyStatus};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
struct Expected {
    size: u64,
    root: String,
    chain_sha256: String,
    public_key_hex: String,
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/python")
}

fn expected() -> Expected {
    let bytes = fs::read(fixture_dir().join("expected_head.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn expectations() -> Expectations {
    let head = expected();
    Expectations {
        size: Some(head.size),
        root: Some(head.root),
        chain: Some(head.chain_sha256),
    }
}

fn fixture_lines() -> Vec<Vec<u8>> {
    let raw = fs::read(fixture_dir().join("receipts.jsonl")).unwrap();
    assert!(raw.ends_with(b"\n"));
    raw.split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| line.to_vec())
        .collect()
}

fn join_lines(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut raw = Vec::new();
    for line in lines {
        raw.extend_from_slice(line);
        raw.push(b'\n');
    }
    raw
}

fn verify_bytes(lines: &[Vec<u8>], key_hex: &str, anchors: &Expectations) -> VerifyReport {
    let fixture = Fixture::new("python-tamper");
    let log = fixture.dir.join("receipts.jsonl");
    let key = fixture.dir.join("pubkey.hex");
    fs::write(&log, join_lines(lines)).unwrap();
    fs::write(&key, key_hex).unwrap();
    verify_python_log(&log, &key, anchors).unwrap()
}

fn verify_fixture(anchors: &Expectations) -> VerifyReport {
    verify_python_log(
        &fixture_dir().join("receipts.jsonl"),
        &fixture_dir().join("pubkey.hex"),
        anchors,
    )
    .unwrap()
}

fn edit_line(line: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(line).unwrap();
    edit(&mut value);
    let raw = serde_json::to_vec(&value).unwrap();
    canonicalize(&raw, Canon::PyJson).unwrap()
}

fn line_value(line: &[u8]) -> Value {
    serde_json::from_slice(line).unwrap()
}

fn other_key_hex() -> String {
    let key = SigningKey::generate(&mut UnwrapErr(SysRng));
    hex::encode(key.verifying_key().to_bytes())
}

fn eg() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eg"))
}

#[test]
fn golden_python_fixture_verifies_with_pinned_expectations() {
    let report = verify_fixture(&expectations());
    assert_eq!(report.status, VerifyStatus::Verified);
    assert_eq!(report.reason, None);
}

#[test]
fn json_public_key_file_is_accepted() {
    let fixture = Fixture::new("python-json-key");
    let key = fixture.dir.join("pub.json");
    let document = json!({"public_key_hex": expected().public_key_hex});
    fs::write(&key, document.to_string()).unwrap();
    let report =
        verify_python_log(&fixture_dir().join("receipts.jsonl"), &key, &expectations()).unwrap();
    assert_eq!(report.status, VerifyStatus::Verified);
}
#[test]
fn golden_python_fixture_is_unverified_without_expectations() {
    let report = verify_fixture(&Expectations::default());
    assert_eq!(report.status, VerifyStatus::Unverified);
}

#[test]
fn root_expectation_alone_does_not_claim_completeness() {
    let anchors = Expectations {
        size: None,
        root: Some(expected().root),
        chain: None,
    };
    let report = verify_fixture(&anchors);
    assert_eq!(report.status, VerifyStatus::Unverified);
}

#[test]
fn payload_edit_is_invalid() {
    let lines = fixture_lines();
    let tampered = edit_line(&lines[0], |value| {
        value["receipt"]["output"] = json!("tampered output");
    });
    let report = verify_bytes(
        &[tampered, lines[1].clone(), lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn signature_swap_is_invalid() {
    let lines = fixture_lines();
    let first = line_value(&lines[0])["receipt"]["signature"].clone();
    let second = line_value(&lines[1])["receipt"]["signature"].clone();
    let first_tampered = edit_line(&lines[0], |value| {
        value["receipt"]["signature"] = second;
    });
    let second_tampered = edit_line(&lines[1], |value| {
        value["receipt"]["signature"] = first;
    });
    let report = verify_bytes(
        &[first_tampered, second_tampered, lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn reorder_is_invalid() {
    let lines = fixture_lines();
    let report = verify_bytes(
        &[lines[1].clone(), lines[0].clone(), lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn truncation_with_expectation_is_invalid() {
    let lines = fixture_lines();
    let report = verify_bytes(&lines[..2], &expected().public_key_hex, &expectations());
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn wrong_key_is_invalid() {
    let report = verify_bytes(&fixture_lines(), &other_key_hex(), &expectations());
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn root_mismatch_is_invalid() {
    let mut anchors = expectations();
    anchors.root = Some("ff".repeat(32));
    let report = verify_fixture(&anchors);
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn duplicate_call_id_is_invalid() {
    let lines = fixture_lines();
    let call_id = line_value(&lines[0])["receipt"]["call_id"]
        .as_str()
        .unwrap()
        .to_string();
    let tampered = edit_line(&lines[1], |value| {
        value["receipt"]["call_id"] = json!(call_id);
    });
    let report = verify_bytes(
        &[lines[0].clone(), tampered, lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn aer1_field_is_invalid() {
    let lines = fixture_lines();
    let tampered = edit_line(&lines[0], |value| {
        value["aer1"] = json!({"id":"aer1-1","output_hash":"0".repeat(64)});
    });
    let report = verify_bytes(
        &[tampered, lines[1].clone(), lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn noncanonical_line_is_invalid() {
    let lines = fixture_lines();
    let mut bad = lines[0].clone();
    bad.insert(1, b' ');
    let report = verify_bytes(
        &[bad, lines[1].clone(), lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn prev_chain_sha256_on_later_entry_is_invalid() {
    let lines = fixture_lines();
    let tampered = edit_line(&lines[1], |value| {
        value["prev_chain_sha256"] = json!("0".repeat(64));
    });
    let report = verify_bytes(
        &[lines[0].clone(), tampered, lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn entry_signature_edit_is_invalid() {
    let lines = fixture_lines();
    let tampered = edit_line(&lines[0], |value| {
        value["entry_signature"] = json!(format!("ed25519:{}", "A".repeat(88)));
    });
    let report = verify_bytes(
        &[tampered, lines[1].clone(), lines[2].clone()],
        &expected().public_key_hex,
        &expectations(),
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
}

#[test]
fn verify_python_cli_exit_codes_cover_valid_unverified_and_tampered() {
    let head = expected();
    let log = fixture_dir().join("receipts.jsonl");
    let pubkey = fixture_dir().join("pubkey.hex");

    let valid = eg()
        .arg("verify-python")
        .arg(&log)
        .arg("--pubkey")
        .arg(&pubkey)
        .arg("--expect-size")
        .arg(head.size.to_string())
        .arg("--expect-root")
        .arg(&head.root)
        .arg("--expect-chain")
        .arg(&head.chain_sha256)
        .status()
        .unwrap();
    assert_eq!(valid.code(), Some(0));

    let unverified = eg()
        .arg("verify-python")
        .arg(&log)
        .arg("--pubkey")
        .arg(&pubkey)
        .status()
        .unwrap();
    assert_eq!(unverified.code(), Some(1));

    let tampered = eg()
        .arg("verify-python")
        .arg(&log)
        .arg("--pubkey")
        .arg(&pubkey)
        .arg("--expect-size")
        .arg(head.size.to_string())
        .arg("--expect-root")
        .arg("ff".repeat(32))
        .arg("--expect-chain")
        .arg(&head.chain_sha256)
        .status()
        .unwrap();
    assert_eq!(tampered.code(), Some(2));
}
