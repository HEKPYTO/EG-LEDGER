mod common;

use common::{Fixture, edit_line};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn eg() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eg"))
}

#[test]
fn keygen_writes_0600_key_and_0644_pubkey() {
    let fixture = Fixture::new("cli-keygen");
    let key = fixture.dir.join("fresh-key.json");
    let public = fixture.dir.join("fresh-pub.json");
    let status = eg()
        .args(["keygen", "--key"])
        .arg(&key)
        .arg("--pubkey")
        .arg(&public)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&public).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[test]
fn verify_exit_codes_cover_valid_unverified_and_tampered() {
    let fixture = Fixture::new("cli-verify");
    fixture.build(2);

    let valid = eg()
        .arg("verify")
        .arg(&fixture.log_path)
        .arg("--pubkey")
        .arg(&fixture.pub_path)
        .arg("--head")
        .arg(&fixture.head_path)
        .status()
        .unwrap();
    assert_eq!(valid.code(), Some(0));

    let unverified = eg()
        .arg("verify")
        .arg(&fixture.log_path)
        .arg("--pubkey")
        .arg(&fixture.pub_path)
        .status()
        .unwrap();
    assert_eq!(unverified.code(), Some(1));

    let lines = fixture.lines();
    fixture.write_lines(&[edit_line(&lines[0], |v| {
        v["result"]["bytes"] = json!(99);
    })]);
    let tampered = eg()
        .arg("verify")
        .arg(&fixture.log_path)
        .arg("--pubkey")
        .arg(&fixture.pub_path)
        .arg("--head")
        .arg(&fixture.head_path)
        .status()
        .unwrap();
    assert_eq!(tampered.code(), Some(2));
}

#[test]
fn verify_canon_flag_selects_pyjson() {
    let fixture = Fixture::new_pyjson("cli-pyjson");
    fixture.build(2);

    let pyjson = eg()
        .arg("verify")
        .arg(&fixture.log_path)
        .arg("--pubkey")
        .arg(&fixture.pub_path)
        .arg("--head")
        .arg(&fixture.head_path)
        .arg("--canon")
        .arg("pyjson")
        .status()
        .unwrap();
    assert_eq!(pyjson.code(), Some(0));

    let jcs = eg()
        .arg("verify")
        .arg(&fixture.log_path)
        .arg("--pubkey")
        .arg(&fixture.pub_path)
        .arg("--head")
        .arg(&fixture.head_path)
        .status()
        .unwrap();
    assert_eq!(jcs.code(), Some(2));
}

#[test]
fn usage_error_has_exit_code_64() {
    let status = eg().status().unwrap();
    assert_eq!(status.code(), Some(64));
}
