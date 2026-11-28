mod common;

use common::{Fixture, edit_line, edit_line_with_mode, read_json, verify_paths, write_json};
use eg_ledger::canon::Canon;
use eg_ledger::key::{KeyError, KeyPair, PublicKey};
use eg_ledger::log::{LogError, LogWriter, MAX_LINE_BYTES};
use eg_ledger::merkle::{self, Tree, TreeHead};
use eg_ledger::receipt::{
    CallInfo, Receipt, ReceiptError, TargetPreview, args_digest, chain_hash, path_digest, validate,
};
use eg_ledger::verify::{VerifyStatus, verify_log};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};

#[test]
fn leaf_and_node_hash_use_rfc6962_domain_prefixes() {
    let body = br#"{"a":1}"#;
    let leaf = merkle::leaf_hash(body);
    let mut prefixed = vec![0u8];
    prefixed.extend_from_slice(body);
    assert_eq!(leaf.as_slice(), Sha256::digest(&prefixed).as_slice());

    let node = merkle::node_hash(&leaf, &leaf);
    let mut prefixed = vec![1u8];
    prefixed.extend_from_slice(&leaf);
    prefixed.extend_from_slice(&leaf);
    assert_eq!(node.as_slice(), Sha256::digest(&prefixed).as_slice());
}

#[test]
fn incremental_tree_matches_recursive_root_and_inclusion_proofs() {
    let leaves: Vec<[u8; 32]> = (0..7)
        .map(|i| Sha256::digest([i as u8; 1]).into())
        .collect();
    let mut tree = Tree::new();
    for leaf in &leaves {
        tree.append(*leaf);
    }
    assert_eq!(tree.count(), 7);
    assert_eq!(tree.root(), merkle::root_from_leaves(&leaves));
    for (index, leaf) in leaves.iter().enumerate() {
        let proof = tree.inclusion_proof(index as u64).unwrap();
        assert!(merkle::verify_proof(&tree.root(), leaf, &proof));
        let mut wrong = *leaf;
        wrong[0] ^= 1;
        assert!(!merkle::verify_proof(&tree.root(), &wrong, &proof));
    }
    assert!(tree.inclusion_proof(7).is_none());
    assert!(tree.inclusion_proof(u64::MAX).is_none());
}

#[test]
fn chain_hash_binds_order_and_genesis_is_zero() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    let mut joined = Vec::new();
    joined.extend_from_slice(&[0u8; 32]);
    joined.extend_from_slice(&a);
    assert_eq!(
        chain_hash(&[0u8; 32], &a).as_slice(),
        Sha256::digest(&joined).as_slice()
    );
    assert_ne!(chain_hash(&a, &b), chain_hash(&b, &a));
}

#[test]
fn key_file_rejects_group_or_world_readable() {
    let fixture = Fixture::new("perms");
    fs::set_permissions(&fixture.key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        KeyPair::load(&fixture.key_path),
        Err(KeyError::UnsafePermissions)
    ));
    fs::set_permissions(&fixture.key_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(KeyPair::load(&fixture.key_path).unwrap().key_id, "k1");
}

#[test]
fn key_file_rejects_symlinks() {
    let fixture = Fixture::new("symlink");
    let link = fixture.dir.join("link.json");
    symlink(&fixture.key_path, &link).unwrap();
    assert!(matches!(
        KeyPair::load(&link),
        Err(KeyError::UnsafePermissions)
    ));
}

#[test]
fn key_id_pin_blocks_signing_with_other_id() {
    let fixture = Fixture::new("pin");
    assert_eq!(
        fixture.key.sign("k9", b"payload").unwrap_err(),
        KeyError::KeyIdMismatch
    );
    assert_eq!(fixture.key.sign("k1", b"payload").unwrap().len(), 64);
}

#[test]
fn head_signature_binds_size_and_root() {
    let fixture = Fixture::new("head");
    let receipts = fixture.build(3);
    let root = merkle::root_from_leaves(
        &receipts
            .iter()
            .map(|r| merkle::leaf_hash(&r.body_bytes(Canon::Jcs).unwrap()))
            .collect::<Vec<_>>(),
    );
    let head = TreeHead::sign(3, root, "k1", &fixture.key, Canon::Jcs).unwrap();
    let public = PublicKey::load(&fixture.pub_path).unwrap();
    assert!(head.verify(&public, Canon::Jcs).is_ok());

    let bytes = edit_line(&head.canonical_bytes(Canon::Jcs).unwrap(), |v| {
        v["size"] = json!(4);
    });
    let changed: TreeHead = serde_json::from_slice(&bytes).unwrap();
    assert!(changed.verify(&public, Canon::Jcs).is_err());

    let bytes = edit_line(&head.canonical_bytes(Canon::Jcs).unwrap(), |v| {
        v["sig"] = json!("00".repeat(64));
    });
    let changed: TreeHead = serde_json::from_slice(&bytes).unwrap();
    assert!(changed.verify(&public, Canon::Jcs).is_err());
}

#[test]
fn canonical_line_rejects_unknown_fields() {
    let fixture = Fixture::new("canon");
    let receipts = fixture.build(1);
    let line = receipts[0].line_bytes(Canon::Jcs).unwrap();
    assert_eq!(
        read_json(&fixture.log_path),
        [line.clone(), b"\n".to_vec()].concat()
    );
    let bytes = edit_line(&line, |v| {
        v["extra"] = json!(1);
    });
    assert!(serde_json::from_slice::<Receipt>(&bytes).is_err());
}

#[test]
fn sequence_gap_unknown_outcome_and_inconsistent_state_are_invalid() {
    let fixture = Fixture::new("state");
    fixture.build(2);
    let original = fixture.lines();

    fixture.write_lines(&[edit_line(&original[0], |v| {
        v["seq"] = json!(9);
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);

    fixture.write_lines(&[edit_line(&original[0], |v| {
        v["exec"]["outcome"] = json!("impossible");
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);

    fixture.write_lines(&[edit_line(&original[0], |v| {
        v["exec"]["dispatched"] = json!(false);
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);

    fixture.write_lines(&[edit_line(&original[0], |v| {
        v["exec"]["outcome"] = json!("error");
        v["exec"]["dispatched"] = json!(false);
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);

    fixture.write_lines(&[edit_line(&original[0], |v| {
        v["exec"]["outcome"] = json!("not_executed");
        v["exec"]["dispatched"] = json!(true);
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn prev_chain_tamper_is_invalid() {
    let fixture = Fixture::new("prev");
    fixture.build(2);
    let lines = fixture.lines();
    fixture.write_lines(&[edit_line(&lines[1], |v| {
        v["prev"] = json!("11".repeat(32));
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn missing_head_is_unverified() {
    let fixture = Fixture::new("nohead");
    fixture.build(2);
    assert_eq!(fixture.verify(false).status, VerifyStatus::Unverified);
    write_json(&fixture.head_path, b"{}");
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn signature_byte_tamper_is_invalid() {
    let fixture = Fixture::new("sig");
    fixture.build(2);
    let lines = fixture.lines();
    fixture.write_lines(&[edit_line(&lines[0], |v| {
        let mut signature = hex::decode(v["sig"]["sig"].as_str().unwrap()).unwrap();
        signature[0] ^= 1;
        v["sig"]["sig"] = json!(hex::encode(signature));
    })]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn pyjson_log_verifies_only_under_pyjson_mode() {
    let fixture = Fixture::new_pyjson("pyjson");
    fixture.build(3);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);
    let under_jcs = verify_paths(
        &fixture.log_path,
        &fixture.pub_path,
        Some(&fixture.head_path),
        Canon::Jcs,
    );
    assert_eq!(under_jcs.status, VerifyStatus::Invalid);

    let mut lines = fixture.lines();
    lines[1] = edit_line_with_mode(
        &lines[1],
        |v| {
            v["result"]["bytes"] = json!(43);
        },
        Canon::PyJson,
    );
    fixture.write_lines(&lines);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
}

#[test]
fn non_ascii_raw_args_with_matching_digest_verifies() {
    let fixture = Fixture::new("nonascii");
    let args = json!({"path": "café/文件.txt"});
    let mut writer = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        2,
        fixture.key.clone(),
        "session-1",
    )
    .unwrap();
    writer
        .append(fixture.input_with_args(1, args.clone()))
        .unwrap();
    writer.write_head().unwrap();
    assert_eq!(
        CallInfo::redacted("1", &args, Vec::new(), Canon::Jcs)
            .unwrap()
            .args_sha256,
        args_digest(&args, Canon::Jcs).unwrap()
    );
    assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);
}
#[test]
fn receipt_validation_rejects_target_with_separator() {
    let fixture = Fixture::new("target-separator");
    let mut receipts = fixture.build(1);
    receipts[0].call.targets = vec![TargetPreview {
        name: "secret/notes.txt".into(),
        path_sha256: path_digest("/secret/notes.txt"),
    }];
    assert_eq!(
        validate(&receipts[0], Canon::Jcs),
        Err(ReceiptError::InvalidField)
    );
    receipts[0].call.targets = vec![TargetPreview {
        name: "notes.txt".into(),
        path_sha256: "ABC".into(),
    }];
    assert_eq!(
        validate(&receipts[0], Canon::Jcs),
        Err(ReceiptError::InvalidField)
    );
    fs::remove_dir_all(&fixture.dir).unwrap();
}

#[test]
fn log_writer_refuses_locked_nonempty_and_unsafe_files() {
    let fixture = Fixture::new("logsafe");
    let mut writer = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        2,
        fixture.key.clone(),
        "session-1",
    )
    .unwrap();
    let second = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        2,
        fixture.key.clone(),
        "session-1",
    );
    assert!(matches!(second, Err(LogError::Locked)));
    assert_eq!(writer.append(fixture.input(1, "notes.txt")).unwrap().seq, 1);
    drop(writer);

    let reopened = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        2,
        fixture.key.clone(),
        "session-1",
    );
    assert!(matches!(reopened, Err(LogError::ExistingLog)));

    fs::set_permissions(&fixture.log_path, fs::Permissions::from_mode(0o644)).unwrap();
    let unsafe_open = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        2,
        fixture.key.clone(),
        "session-1",
    );
    assert!(matches!(unsafe_open, Err(LogError::UnsafePermissions)));
}

#[test]
fn oversized_append_does_not_advance_sequence() {
    let fixture = Fixture::new("oversize");
    let mut writer = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        2,
        fixture.key.clone(),
        "session-1",
    )
    .unwrap();
    let args = json!({"blob": "x".repeat(MAX_LINE_BYTES)});
    let mut input = fixture.input(1, "notes.txt");
    input.call = CallInfo {
        id: "1".into(),
        args_sha256: args_digest(&args, Canon::Jcs).unwrap(),
        redacted: false,
        targets: Vec::new(),
        args: Some(args),
    };
    assert!(matches!(writer.append(input), Err(LogError::FrameTooLarge)));
    assert_eq!(writer.seq(), 0);
    assert_eq!(writer.count(), 0);
    let receipt = writer.append(fixture.input(1, "notes.txt")).unwrap();
    assert_eq!(receipt.seq, 1);
    assert_eq!(writer.seq(), 1);
}

#[test]
fn pyjson_raw_args_digest_uses_selected_mode() {
    let fixture = Fixture::new_pyjson("pyjson-args");
    let args = json!({"path": "café/文件.txt"});
    let mut writer = LogWriter::new_with_canon(
        &fixture.log_path,
        &fixture.head_path,
        0,
        fixture.key.clone(),
        "session-1",
        Canon::PyJson,
    )
    .unwrap();
    let receipt = writer
        .append(fixture.input_with_args(1, args.clone()))
        .unwrap();
    writer.write_head().unwrap();
    assert_eq!(
        receipt.call.args_sha256,
        args_digest(&args, Canon::PyJson).unwrap()
    );
    assert_ne!(
        receipt.call.args_sha256,
        args_digest(&args, Canon::Jcs).unwrap()
    );
    assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);
    let under_jcs = verify_paths(
        &fixture.log_path,
        &fixture.pub_path,
        Some(&fixture.head_path),
        Canon::Jcs,
    );
    assert_eq!(under_jcs.status, VerifyStatus::Invalid);
}

#[test]
fn ten_thousand_receipts_round_trip() {
    let fixture = Fixture::new("bulk");
    let mut writer = LogWriter::new_with_canon(
        &fixture.log_path,
        &fixture.head_path,
        0,
        fixture.key.clone(),
        "session-1",
        Canon::Jcs,
    )
    .unwrap();
    for seq in 1..=10_000u64 {
        writer.append(fixture.input(seq, "notes.txt")).unwrap();
    }
    assert_eq!(writer.seq(), 10_000);
    writer.write_head().unwrap();
    assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);
}

#[test]
fn failed_head_write_and_lock_preserve_sequence() {
    let fixture = Fixture::new("headfail");
    let mut writer = LogWriter::new_with_canon(
        &fixture.log_path,
        &fixture.head_path,
        0,
        fixture.key.clone(),
        "session-1",
        Canon::Jcs,
    )
    .unwrap();
    writer.append(fixture.input(1, "notes.txt")).unwrap();
    let second = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        0,
        fixture.key.clone(),
        "session-1",
    );
    assert!(second.is_err());

    fs::create_dir(&fixture.head_path).unwrap();
    assert!(matches!(writer.write_head(), Err(LogError::Io)));
    assert_eq!(writer.seq(), 1);
    assert_eq!(writer.append(fixture.input(2, "notes.txt")).unwrap().seq, 2);
    assert_eq!(writer.seq(), 2);
}

#[test]
fn timestamp_rejects_out_of_range_components() {
    let fixture = Fixture::new("timestamp");
    let receipts = fixture.build(1);
    let mut receipt = receipts[0].clone();
    for timestamp in [
        "2026-13-28T00:00:00.000Z",
        "2026-11-32T00:00:00.000Z",
        "2026-11-28T24:00:00.000Z",
        "2026-11-28T00:60:00.000Z",
        "2026-11-28T00:00:60.000Z",
    ] {
        receipt.ts = timestamp.into();
        assert_eq!(
            validate(&receipt, Canon::Jcs),
            Err(eg_ledger::receipt::ReceiptError::InvalidField)
        );
    }
}

#[test]
fn head_root_requires_lowercase_hex() {
    let fixture = Fixture::new("headhex");
    let head = TreeHead::sign(1, [0xab; 32], "k1", &fixture.key, Canon::Jcs).unwrap();
    let public = PublicKey::load(&fixture.pub_path).unwrap();
    assert!(head.verify(&public, Canon::Jcs).is_ok());

    let mut upper = head.clone();
    upper.root = upper.root.to_uppercase();
    assert!(upper.verify(&public, Canon::Jcs).is_err());

    let mut short = head;
    short.root.truncate(62);
    assert!(short.verify(&public, Canon::Jcs).is_err());
}

#[test]
fn uppercase_receipt_hex_is_invalid() {
    let fixture = Fixture::new("upperhex");
    fixture.build(1);
    let lines = fixture.lines();
    let variants = [
        edit_line(&lines[0], |v| v["prev"] = json!("AA".repeat(32))),
        edit_line(&lines[0], |v| v["sig"]["sig"] = json!("AA".repeat(64))),
        edit_line(&lines[0], |v| {
            v["call"]["args_sha256"] = json!("AA".repeat(32))
        }),
        edit_line(&lines[0], |v| {
            v["server"]["cmd_sha256"] = json!("AA".repeat(32))
        }),
        edit_line(&lines[0], |v| {
            v["tool"]["schema_sha256"] = json!("AA".repeat(32))
        }),
        edit_line(&lines[0], |v| {
            v["result"]["output_sha256"] = json!("AA".repeat(32))
        }),
    ];
    for line in variants {
        fixture.write_lines(&[line]);
        assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
    }
}

#[test]
fn head_failure_keeps_receipt_and_records_stale_head() {
    let fixture = Fixture::new("headstale");
    let mut writer = LogWriter::new(
        &fixture.log_path,
        &fixture.head_path,
        1,
        fixture.key.clone(),
        "session-1",
    )
    .unwrap();
    fs::create_dir(&fixture.head_path).unwrap();
    let receipt = writer.append(fixture.input(1, "notes.txt")).unwrap();
    assert_eq!(receipt.seq, 1);
    assert_eq!(writer.seq(), 1);
    assert!(matches!(writer.head_error(), Some(LogError::Io)));
}

#[test]
fn oversized_public_key_and_head_files_are_invalid() {
    let fixture = Fixture::new("bigfiles");
    fixture.build(1);
    let public = read_json(&fixture.pub_path);
    let head = read_json(&fixture.head_path);

    write_json(&fixture.pub_path, &vec![b'x'; MAX_LINE_BYTES + 1]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
    write_json(&fixture.pub_path, &public);

    write_json(&fixture.head_path, &vec![b'x'; MAX_LINE_BYTES + 1]);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Invalid);
    write_json(&fixture.head_path, &head);
    assert_eq!(fixture.verify(true).status, VerifyStatus::Verified);
}
#[test]
fn public_key_and_log_symlinks_are_refused() {
    let fixture = Fixture::new("log-symlink");
    let link = fixture.dir.join("link.jsonl");
    symlink(&fixture.log_path, &link).unwrap();
    assert!(matches!(
        LogWriter::new(&link, &fixture.head_path, 2, fixture.key.clone(), "s1"),
        Err(LogError::UnsafePermissions)
    ));

    let pub_link = fixture.dir.join("link-pub.json");
    symlink(&fixture.pub_path, &pub_link).unwrap();
    assert!(matches!(
        PublicKey::load(&pub_link),
        Err(KeyError::UnsafePermissions)
    ));
}

#[test]
fn log_refuses_fifo_and_private_key_refuses_oversize() {
    let fixture = Fixture::new("fifo");
    let fifo = fixture.dir.join("fifo");
    let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    assert!(matches!(
        LogWriter::new(&fifo, &fixture.head_path, 2, fixture.key.clone(), "s1"),
        Err(LogError::UnsafePermissions)
    ));
    assert!(matches!(
        KeyPair::load(&fifo),
        Err(KeyError::UnsafePermissions)
    ));
    assert!(matches!(
        PublicKey::load(&fifo),
        Err(KeyError::UnsafePermissions)
    ));
    assert_eq!(
        verify_log(&fifo, &fixture.pub_path, None, Canon::Jcs)
            .unwrap()
            .status,
        VerifyStatus::Invalid
    );

    let oversized = fixture.dir.join("oversized-key.json");
    fs::write(&oversized, vec![b'x'; (1 << 20) + 1]).unwrap();
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        KeyPair::load(&oversized),
        Err(KeyError::InvalidKeyFile)
    ));
}
