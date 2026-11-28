mod common;

use common::{
    Fixture, edit_line, edit_line_with_mode, load_public, oversized_line, read_json, verify_paths,
    write_json,
};
use eg_ledger::canon::Canon;
use eg_ledger::verify::VerifyStatus;
use serde_json::json;

const CLASSES: [&str; 12] = [
    "payload_edit",
    "signature_swap",
    "seq_reuse",
    "reorder",
    "tail_truncation",
    "head_mismatch",
    "wrong_key",
    "unknown_key_id",
    "nan",
    "duplicate_keys",
    "non_ascii_path",
    "oversized_frame",
];

#[test]
fn twelve_classes_fifty_receipts_each_never_false_accept() {
    for trial in 0..50u64 {
        let fixture = Fixture::new(&format!("t{trial}"));
        let receipts = fixture.build(3);
        let clean: Vec<Vec<u8>> = receipts
            .iter()
            .map(|receipt| receipt.line_bytes(Canon::Jcs).unwrap())
            .collect();
        let clean_head = read_json(&fixture.head_path);
        assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);

        let other_pub = fixture.other_pubkey("other.json");

        for class in CLASSES {
            let mut lines = fixture.lines();
            let mut head = read_json(&fixture.head_path);
            match class {
                "payload_edit" => {
                    lines[1] = edit_line(&lines[1], |v| {
                        v["result"]["bytes"] = json!(43);
                    });
                }
                "signature_swap" => {
                    let a = lines[0].clone();
                    let b = lines[1].clone();
                    let sig_a = signature_of(&a);
                    let sig_b = signature_of(&b);
                    lines[0] = edit_line(&a, |v| v["sig"] = sig_b);
                    lines[1] = edit_line(&b, |v| v["sig"] = sig_a);
                }
                "seq_reuse" => lines.push(lines[0].clone()),
                "reorder" => lines.swap(0, 1),
                "tail_truncation" => {
                    lines.pop();
                }
                "head_mismatch" => {
                    head = edit_line(&head, |v| {
                        v["root"] = json!("00".repeat(32));
                    });
                }
                "wrong_key" => {}
                "unknown_key_id" => {
                    lines[1] = edit_line(&lines[1], |v| {
                        v["sig"]["key_id"] = json!("k9");
                    });
                }
                "nan" => {
                    let raw = String::from_utf8(lines[1].clone()).unwrap();
                    lines[1] = raw
                        .replacen("\"bytes\":42", "\"bytes\":NaN", 1)
                        .into_bytes();
                }
                "duplicate_keys" => {
                    let raw = String::from_utf8(lines[1].clone()).unwrap();
                    lines[1] = raw
                        .replacen("\"seq\":", "\"seq\":2,\"seq\":", 1)
                        .into_bytes();
                }
                "non_ascii_path" => {
                    lines[1] = edit_line(&lines[1], |v| {
                        v["call"]["args"] = json!({"path": "café/文件.txt"});
                    });
                }
                "oversized_frame" => lines.push(oversized_line()),
                _ => unreachable!(),
            }
            fixture.write_lines(&lines);
            write_json(&fixture.head_path, &head);

            let report = if class == "wrong_key" {
                verify_paths(
                    &fixture.log_path,
                    &other_pub,
                    Some(&fixture.head_path),
                    Canon::Jcs,
                )
            } else {
                fixture.verify(true)
            };
            assert_eq!(
                report.status,
                VerifyStatus::Invalid,
                "class {class} trial {trial}"
            );
            fixture.write_lines(&clean);
            write_json(&fixture.head_path, &clean_head);
        }
    }
}

fn signature_of(line: &[u8]) -> serde_json::Value {
    let value: serde_json::Value = serde_json::from_slice(line).unwrap();
    value["sig"].clone()
}

#[test]
fn pubkey_loader_rejects_unknown_key_id() {
    let fixture = Fixture::new("pub");
    fixture.build(1);
    let report = verify_paths(
        &fixture.log_path,
        &fixture.other_pubkey("other.json"),
        Some(&fixture.head_path),
        Canon::Jcs,
    );
    assert_eq!(report.status, VerifyStatus::Invalid);
    assert_eq!(load_public(&fixture.pub_path).key_id, "k1");
}

#[test]
fn noncanonical_whitespace_line_is_invalid() {
    let fixture = Fixture::new("whitespace");
    fixture.build(2);
    let mut lines = fixture.lines();
    let raw = String::from_utf8(lines[0].clone()).unwrap();
    lines[0] = raw.replacen("{", "{ ", 1).into_bytes();
    fixture.write_lines(&lines);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn missing_and_invalid_head_are_invalid() {
    let fixture = Fixture::new("headgaps");
    fixture.build(2);
    std::fs::remove_file(&fixture.head_path).unwrap();
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
    write_json(&fixture.head_path, b"{}");
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
    let head = read_json(&fixture.dir.join("head.json"));
    let changed = edit_line(&head, |v| {
        v["key_id"] = json!("k9");
    });
    write_json(&fixture.head_path, &changed);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn head_with_wrong_key_id_is_invalid() {
    let fixture = Fixture::new("headkey");
    fixture.build(2);
    let head = edit_line(&read_json(&fixture.head_path), |v| {
        v["key_id"] = json!("k9");
    });
    write_json(&fixture.head_path, &head);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn pyjson_tamper_is_invalid() {
    let fixture = Fixture::new_pyjson("pyjson-tamper");
    fixture.build(3);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);
    let mut lines = fixture.lines();
    lines[2] = edit_line_with_mode(
        &lines[2],
        |v| {
            v["call"]["redacted"] = json!(false);
        },
        Canon::PyJson,
    );
    fixture.write_lines(&lines);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}
