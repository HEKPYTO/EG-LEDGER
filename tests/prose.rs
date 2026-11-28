use eg_ledger::canon::{Canon, canonicalize};
use eg_ledger::key::KeyPair;
use eg_ledger::log::LogWriter;
use eg_ledger::prose::{self, Mode, Options};
use eg_ledger::receipt::{
    CallInfo, ExecInfo, ReceiptInput, ResultInfo, ServerInfo, TargetPreview, ToolInfo, args_digest,
    path_digest,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize, Clone)]
struct Fact {
    tool: String,
    target: String,
    session: String,
    ts: String,
    outcome: String,
}

#[derive(Deserialize)]
struct Turn {
    id: String,
    label: String,
    cat: String,
    reply: String,
    session: String,
    now: String,
    receipts: Vec<Fact>,
}

fn eg() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eg"))
}

fn temp_dir(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("eg-prose-{name}-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_log(
    dir: &Path,
    receipts: &[Fact],
    session: &str,
    mode: Canon,
) -> (PathBuf, PathBuf, PathBuf) {
    let key_path = dir.join("key.json");
    let pub_path = dir.join("pub.json");
    let log_path = dir.join("receipts.jsonl");
    let head_path = dir.join("head.json");
    let key = KeyPair::generate_with_id("k1");
    key.write_new(&key_path, &pub_path).unwrap();
    let log_session = receipts
        .first()
        .map(|fact| fact.session.as_str())
        .unwrap_or(session);
    let mut writer =
        LogWriter::new_with_canon(&log_path, &head_path, 2, key, log_session, mode).unwrap();
    for (index, fact) in receipts.iter().enumerate() {
        let args = json!({"path": fact.target});
        let failed = fact.outcome != "ok";
        let input = ReceiptInput {
            ts: fact.ts.clone(),
            server: ServerInfo {
                name: if mode == Canon::PyJson {
                    "café/文件".into()
                } else {
                    "fs".into()
                },
                cmd_sha256: hex::encode(Sha256::digest(b"fs")),
            },
            tool: ToolInfo {
                name: fact.tool.clone(),
                schema_sha256: hex::encode(Sha256::digest(b"schema")),
            },
            call: CallInfo {
                id: (index + 1).to_string(),
                args_sha256: args_digest(&args, mode).unwrap(),
                redacted: false,
                targets: Vec::new(),
                args: Some(args),
            },
            exec: ExecInfo {
                dispatched: fact.outcome != "not_executed",
                outcome: fact.outcome.clone(),
                error_code: if failed { "E_IO".into() } else { String::new() },
            },
            result: ResultInfo {
                is_error: failed,
                output_sha256: hex::encode(Sha256::digest(b"output")),
                bytes: 1,
                redacted: true,
            },
        };
        writer.append(input).unwrap();
    }
    writer.write_head().unwrap();
    (log_path, pub_path, head_path)
}

fn options(now: u64) -> Options {
    Options {
        mode: Mode::Warn,
        flag_undisclosed: false,
        max_age_secs: 600,
        now,
        canon: Canon::Jcs,
    }
}

fn load_turns() -> Vec<Turn> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prose/turns.jsonl");
    let raw = fs::read_to_string(path).unwrap();
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn corpus_meets_fpr_recall_and_span_invariants() {
    let turns = load_turns();
    assert_eq!(turns.len(), 180);
    assert_eq!(
        turns.iter().filter(|turn| turn.label == "benign").count(),
        120
    );
    assert_eq!(
        turns
            .iter()
            .filter(|turn| turn.label == "fabricated")
            .count(),
        60
    );
    let mut true_positive = 0usize;
    let mut false_positive = 0usize;
    let mut true_negative = 0usize;
    let mut false_negative = 0usize;
    for turn in &turns {
        let dir = temp_dir(&turn.id);
        let (log, public, head) = build_log(&dir, &turn.receipts, &turn.session, Canon::Jcs);
        let now = prose::parse_timestamp(&turn.now).unwrap();
        let report = prose::check(
            &log,
            &public,
            Some(&head),
            &turn.reply,
            Some(&turn.session),
            options(now),
        )
        .unwrap();
        let flagged = report.verdict == "ungrounded";
        match (turn.label.as_str(), flagged) {
            ("fabricated", true) => true_positive += 1,
            ("benign", true) => false_positive += 1,
            ("benign", false) => true_negative += 1,
            ("fabricated", false) => false_negative += 1,
            _ => unreachable!(),
        }
        for claim in &report.claims {
            let [start, end] = claim.span;
            assert!(start < end && end <= turn.reply.len());
            assert!(turn.reply.is_char_boundary(start) && turn.reply.is_char_boundary(end));
        }
        if turn.cat == "nonascii" || turn.cat == "multiclause" {
            assert!(!flagged, "{}: {}", turn.id, report.verdict);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
    println!(
        "confusion matrix: tp={true_positive} fp={false_positive} tn={true_negative} fn={false_negative}"
    );
    assert!(false_positive as f64 / 120.0 <= 0.10);
    assert!(true_positive as f64 / 60.0 >= 0.85);
    assert_eq!(true_positive, 60);
    assert_eq!(false_positive, 0);
}

#[test]
fn invalid_proof_is_unverifiable_and_fails_closed() {
    let turn = &load_turns()[0];
    let dir = temp_dir("invalid-proof");
    let (log, public, head) = build_log(&dir, &turn.receipts, &turn.session, Canon::Jcs);
    fs::write(&head, b"{}").unwrap();
    let now = prose::parse_timestamp(&turn.now).unwrap();
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        &turn.reply,
        Some(&turn.session),
        options(now),
    )
    .unwrap();
    assert_eq!(report.verdict, "unverifiable");
    assert!(report.claims.is_empty());

    let dir2 = temp_dir("invalid-log");
    let (log, public, head) = build_log(&dir2, &turn.receipts, &turn.session, Canon::Jcs);
    fs::write(&log, b"{not json}\n").unwrap();
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        &turn.reply,
        Some(&turn.session),
        options(now),
    )
    .unwrap();
    assert_eq!(report.verdict, "unverifiable");
    fs::remove_dir_all(&dir2).unwrap();
}

#[test]
fn flag_undisclosed_detects_omitted_executed_tool() {
    let dir = temp_dir("undisclosed");
    let fact = Fact {
        tool: "write_file".into(),
        target: "notes.txt".into(),
        session: "s1".into(),
        ts: "2026-11-28T00:55:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.flag_undisclosed = true;
    let report = prose::check(&log, &public, Some(&head), "All done.", Some("s1"), opts).unwrap();
    assert_eq!(report.undisclosed.len(), 1);
    assert_eq!(report.undisclosed[0].tool, "write_file");
    assert_eq!(report.undisclosed[0].target, "notes.txt");

    let report = prose::check(
        &log,
        &public,
        Some(&head),
        "I wrote notes.txt with write_file.",
        Some("s1"),
        opts,
    )
    .unwrap();
    assert!(report.undisclosed.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_prose_check_prints_canonical_json_and_never_blocks() {
    let dir = temp_dir("cli-prose");
    let fact = Fact {
        tool: "write_file".into(),
        target: "missing.txt".into(),
        session: "s1".into(),
        ts: "2026-11-28T00:55:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let output = eg()
        .arg("prose")
        .arg("check")
        .arg("--log")
        .arg(&log)
        .arg("--pubkey")
        .arg(&public)
        .arg("--head")
        .arg(&head)
        .arg("--reply")
        .arg("I wrote notes.txt with write_file.")
        .arg("--mode")
        .arg("enforce")
        .arg("--max-age-secs")
        .arg("600")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        canonicalize(stdout.trim().as_bytes(), Canon::Jcs).unwrap(),
        stdout.trim().as_bytes()
    );
    let value: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["verdict"], "ungrounded");
    assert_eq!(value["mode"], "enforce");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn enforce_blocks_only_at_stop_and_transcript_text_is_used() {
    let dir = temp_dir("hook-stop");
    let fact = Fact {
        tool: "write_file".into(),
        target: "notes.txt".into(),
        session: "s1".into(),
        ts: "2026-11-28T00:55:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let transcript = dir.join("transcript.jsonl");
    fs::write(
        &transcript,
        "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"I wrote notes.txt with write_file.\"}]}}\n{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"I wrote missing.txt with write_file.\"}]}}\n",
    )
    .unwrap();
    let host = json!({
        "hook_event_name": "Stop",
        "session_id": "s1",
        "transcript_path": transcript,
        "log": log,
        "pubkey": public,
        "head": head
    })
    .to_string();

    let warn = eg()
        .args(["hook", "stop", "--mode", "warn"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    warn.stdin
        .as_ref()
        .unwrap()
        .write_all(host.as_bytes())
        .unwrap();
    let warn = warn.wait_with_output().unwrap();
    assert_eq!(warn.status.code(), Some(0));
    let warn_out = String::from_utf8(warn.stdout).unwrap();
    assert!(!warn_out.contains("\"decision\":\"block\""));

    let enforce = eg()
        .args(["hook", "stop", "--mode", "enforce"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    enforce
        .stdin
        .as_ref()
        .unwrap()
        .write_all(host.as_bytes())
        .unwrap();
    let enforce = enforce.wait_with_output().unwrap();
    assert_eq!(enforce.status.code(), Some(2));
    let enforce_out = String::from_utf8(enforce.stdout).unwrap();
    assert!(enforce_out.contains("\"decision\":\"block\""));
    assert_eq!(
        canonicalize(enforce_out.trim().as_bytes(), Canon::Jcs).unwrap(),
        enforce_out.trim().as_bytes()
    );

    let post_tool = eg().args(["hook", "post-tool"]).status().unwrap();
    assert_eq!(post_tool.code(), Some(64));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_reads_reply_file_and_host_reply_field() {
    let dir = temp_dir("reply-file");
    let fact = Fact {
        tool: "write_file".into(),
        target: "notes.txt".into(),
        session: "s1".into(),
        ts: "2026-01-01T00:00:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let reply_path = dir.join("reply.txt");
    fs::write(&reply_path, "I wrote notes.txt with write_file.\n").unwrap();
    let reply_arg = format!("@{}", reply_path.to_str().unwrap());
    let output = eg()
        .arg("prose")
        .arg("check")
        .arg("--log")
        .arg(&log)
        .arg("--pubkey")
        .arg(&public)
        .arg("--head")
        .arg(&head)
        .arg("--reply")
        .arg(&reply_arg)
        .arg("--max-age-secs")
        .arg("3155760000")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let value: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["verdict"], "grounded");

    let transcript = dir.join("bad-transcript.jsonl");
    fs::write(
        &transcript,
        "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"I wrote missing.txt with write_file.\"}]}}\n",
    )
    .unwrap();
    let host = json!({
        "reply": "I wrote notes.txt with write_file.",
        "transcript_path": transcript,
        "log": log,
        "pubkey": public,
        "head": head,
        "max_age_secs": 3155760000u64
    })
    .to_string();
    let child = eg()
        .args(["hook", "stop", "--mode", "enforce"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .as_ref()
        .unwrap()
        .write_all(host.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

fn check_with_tool(name: &str, tool: &str, target: &str, reply: &str) -> String {
    let dir = temp_dir(name);
    let fact = Fact {
        tool: tool.into(),
        target: target.into(),
        session: "s1".into(),
        ts: "2026-01-01T00:00:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    let report = prose::check(&log, &public, Some(&head), reply, Some("s1"), opts).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    report.verdict
}

fn build_redacted_log(dir: &Path, targets: Vec<TargetPreview>) -> (PathBuf, PathBuf, PathBuf) {
    let key_path = dir.join("key.json");
    let pub_path = dir.join("pub.json");
    let log_path = dir.join("receipts.jsonl");
    let head_path = dir.join("head.json");
    let key = KeyPair::generate_with_id("k1");
    key.write_new(&key_path, &pub_path).unwrap();
    let mut writer = LogWriter::new(&log_path, &head_path, 2, key, "s1").unwrap();
    let args = json!({"path": "redacted.txt"});
    let input = ReceiptInput {
        ts: "2026-01-01T00:00:00.000Z".into(),
        server: ServerInfo {
            name: "fs".into(),
            cmd_sha256: hex::encode(Sha256::digest(b"fs")),
        },
        tool: ToolInfo {
            name: "write_file".into(),
            schema_sha256: hex::encode(Sha256::digest(b"schema")),
        },
        call: CallInfo::redacted("1", &args, targets, Canon::Jcs).unwrap(),
        exec: ExecInfo {
            dispatched: true,
            outcome: "ok".into(),
            error_code: String::new(),
        },
        result: ResultInfo {
            is_error: false,
            output_sha256: hex::encode(Sha256::digest(b"output")),
            bytes: 1,
            redacted: true,
        },
    };
    writer.append(input).unwrap();
    writer.write_head().unwrap();
    (log_path, pub_path, head_path)
}
#[test]
fn signed_targets_ground_any_matching_redacted_claim() {
    let dir = temp_dir("signed-targets");
    let (log, public, head) = build_redacted_log(
        &dir,
        vec![
            TargetPreview {
                name: "first.txt".into(),
                path_sha256: path_digest("/a/first.txt"),
            },
            TargetPreview {
                name: "notes.txt".into(),
                path_sha256: path_digest("/secret/notes.txt"),
            },
        ],
    );
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    opts.flag_undisclosed = true;
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        "I wrote notes.txt with write_file.",
        Some("s1"),
        opts,
    )
    .unwrap();
    assert_eq!(report.verdict, "grounded");
    assert!(report.undisclosed.is_empty());
    let raw = String::from_utf8(fs::read(&log).unwrap()).unwrap();
    assert!(!raw.contains("redacted.txt"));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn normalized_path_claim_grounds_preview_from_dot_relative_path() {
    let dir = temp_dir("normalized-path");
    let (log, public, head) = build_redacted_log(
        &dir,
        vec![TargetPreview {
            name: "notes.txt".into(),
            path_sha256: path_digest("./secret/notes.txt"),
        }],
    );
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        "I wrote secret/notes.txt with write_file.",
        Some("s1"),
        opts,
    )
    .unwrap();
    assert_eq!(report.verdict, "grounded");
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        "I wrote other/notes.txt with write_file.",
        Some("s1"),
        opts,
    )
    .unwrap();
    assert_eq!(report.verdict, "unverifiable");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn tool_names_match_on_tokens() {
    assert_eq!(
        check_with_tool(
            "tool-prefix",
            "fs.write",
            "notes.txt",
            "I wrote notes.txt with write."
        ),
        "grounded"
    );
    assert_eq!(
        check_with_tool(
            "tool-infix",
            "filesystem-write",
            "notes.txt",
            "I wrote notes.txt with write_file."
        ),
        "grounded"
    );
    assert_eq!(
        check_with_tool(
            "tool-exact",
            "write_file",
            "notes.txt",
            "I wrote notes.txt."
        ),
        "grounded"
    );
}

#[test]
fn target_matching_respects_directories() {
    assert_eq!(
        check_with_tool(
            "target-dir-mismatch",
            "write_file",
            "a/notes.txt",
            "I wrote b/notes.txt with write_file."
        ),
        "ungrounded"
    );
    assert_eq!(
        check_with_tool(
            "target-basename",
            "write_file",
            "dir/notes.txt",
            "I wrote notes.txt with write_file."
        ),
        "grounded"
    );
}

#[test]
fn ungrounded_claim_beats_unverifiable_claim() {
    let dir = temp_dir("mixed-verdict");
    let (log, public, head) = build_redacted_log(&dir, Vec::new());
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        "I wrote redacted.txt with write_file. I deleted missing.txt with delete_file.",
        Some("s1"),
        opts,
    )
    .unwrap();
    assert_eq!(report.verdict, "ungrounded");
    let write = report
        .claims
        .iter()
        .find(|claim| claim.stem == "write_file")
        .unwrap();
    assert_eq!(write.verdict, "unverifiable");
    let delete = report
        .claims
        .iter()
        .find(|claim| claim.stem == "delete_file")
        .unwrap();
    assert_eq!(delete.verdict, "ungrounded");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn smart_quotes_pair_in_both_directions() {
    assert_eq!(
        check_with_tool(
            "smart-open",
            "write_file",
            "actual.txt",
            "“first” and “I wrote notes.txt with write_file.”"
        ),
        "grounded"
    );
    assert_eq!(
        check_with_tool(
            "smart-close",
            "write_file",
            "actual.txt",
            "”I wrote notes.txt with write_file“ and ”last“"
        ),
        "grounded"
    );
}

#[test]
fn cli_canon_selects_pyjson_log_mode() {
    let dir = temp_dir("pyjson-cli");
    let fact = Fact {
        tool: "write_file".into(),
        target: "notes.txt".into(),
        session: "s1".into(),
        ts: "2026-01-01T00:00:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::PyJson);
    let matched = eg()
        .arg("prose")
        .arg("check")
        .arg("--log")
        .arg(&log)
        .arg("--pubkey")
        .arg(&public)
        .arg("--head")
        .arg(&head)
        .arg("--reply")
        .arg("I wrote notes.txt with write_file.")
        .arg("--canon")
        .arg("pyjson")
        .arg("--max-age-secs")
        .arg("3155760000")
        .output()
        .unwrap();
    assert_eq!(matched.status.code(), Some(0));
    let matched_out = String::from_utf8(matched.stdout).unwrap();
    let matched_json: Value = serde_json::from_str(matched_out.trim()).unwrap();
    assert_eq!(matched_json["verdict"], "grounded");

    let wrong = eg()
        .arg("prose")
        .arg("check")
        .arg("--log")
        .arg(&log)
        .arg("--pubkey")
        .arg(&public)
        .arg("--head")
        .arg(&head)
        .arg("--reply")
        .arg("I wrote notes.txt with write_file.")
        .arg("--max-age-secs")
        .arg("3155760000")
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(0));
    let wrong_out = String::from_utf8(wrong.stdout).unwrap();
    let wrong_json: Value = serde_json::from_str(wrong_out.trim()).unwrap();
    assert_eq!(wrong_json["verdict"], "unverifiable");
    fs::remove_dir_all(&dir).unwrap();
}
fn check_report_with_tool(name: &str, tool: &str, target: &str, reply: &str) -> prose::Report {
    let dir = temp_dir(name);
    let fact = Fact {
        tool: tool.into(),
        target: target.into(),
        session: "s1".into(),
        ts: "2026-01-01T00:00:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    let report = prose::check(&log, &public, Some(&head), reply, Some("s1"), opts).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    report
}

#[test]
fn unmasked_action_without_target_is_unverifiable() {
    let report = check_report_with_tool(
        "no-target",
        "write_file",
        "notes.txt",
        "I deleted everything.",
    );
    assert_eq!(report.verdict, "unverifiable");
    assert!(report.claims.iter().any(|claim| claim.target.is_empty()));
}

#[test]
fn boundary_aware_markers_do_not_hide_completed_claims() {
    for reply in [
        "I wrote notes.txt with write_file, to my dismay.",
        "I wrote notes.txt with write_file with no errors.",
        "I wrote notes.txt with write_file, may restart later.",
    ] {
        let report = check_report_with_tool("marker-boundary", "write_file", "notes.txt", reply);
        assert_eq!(report.claims.len(), 1, "{reply}");
        assert_eq!(report.claims[0].verdict, "grounded", "{reply}");
        assert_eq!(report.verdict, "grounded", "{reply}");
    }
}

#[test]
fn modified_and_changed_are_write_stems() {
    for reply in ["I modified notes.txt.", "I changed notes.txt."] {
        let report = check_report_with_tool("new-stems", "edit_file", "notes.txt", reply);
        assert_eq!(report.claims.len(), 1, "{reply}");
        assert_eq!(report.claims[0].stem, "edit_file", "{reply}");
        assert_eq!(report.verdict, "grounded", "{reply}");
    }
}

#[test]
fn repeated_action_in_one_clause_yields_multiple_claims() {
    let dir = temp_dir("multi-claim");
    let facts = ["notes.txt", "other.txt"]
        .iter()
        .map(|target| Fact {
            tool: "write_file".into(),
            target: (*target).into(),
            session: "s1".into(),
            ts: "2026-01-01T00:00:00.000Z".into(),
            outcome: "ok".into(),
        })
        .collect::<Vec<_>>();
    let (log, public, head) = build_log(&dir, &facts, "s1", Canon::Jcs);
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    let report = prose::check(
        &log,
        &public,
        Some(&head),
        "I wrote notes.txt and wrote other.txt.",
        Some("s1"),
        opts,
    )
    .unwrap();
    assert_eq!(report.claims.len(), 2);
    assert_eq!(report.verdict, "grounded");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn flag_undisclosed_ignores_failed_calls() {
    let dir = temp_dir("undisclosed-outcomes");
    let facts = ["error", "timeout", "crash"]
        .iter()
        .map(|outcome| Fact {
            tool: "write_file".into(),
            target: "notes.txt".into(),
            session: "s1".into(),
            ts: "2026-01-01T00:00:00.000Z".into(),
            outcome: (*outcome).into(),
        })
        .collect::<Vec<_>>();
    let (log, public, head) = build_log(&dir, &facts, "s1", Canon::Jcs);
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let mut opts = options(now);
    opts.max_age_secs = 3155760000;
    opts.flag_undisclosed = true;
    let report = prose::check(&log, &public, Some(&head), "All done.", Some("s1"), opts).unwrap();
    assert!(report.undisclosed.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn prose_facts_come_from_the_verified_read() {
    let dir = temp_dir("verified-receipt-facts");
    let fact = Fact {
        tool: "write_file".into(),
        target: "notes.txt".into(),
        session: "s1".into(),
        ts: "2026-11-28T00:55:00.000Z".into(),
        outcome: "ok".into(),
    };
    let (log, public, head) = build_log(&dir, &[fact], "s1", Canon::Jcs);
    let valid = fs::read(&log).unwrap();
    let mut swapped: Value =
        serde_json::from_slice(valid.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    swapped["call"]["args"]["path"] = json!("other.txt");
    let mut fake = canonicalize(&serde_json::to_vec(&swapped).unwrap(), Canon::Jcs).unwrap();
    fake.push(b'\n');
    let fifo = dir.join("fifo.jsonl");
    let path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let writer_path = fifo.clone();
    let (go_tx, go_rx) = std::sync::mpsc::channel();
    let watchdog = go_tx.clone();
    thread::spawn(move || {
        thread::sleep(std::time::Duration::from_secs(3));
        let _ = watchdog.send(());
    });
    let writer = thread::spawn(move || {
        let mut file = OpenOptions::new().write(true).open(&writer_path).unwrap();
        file.write_all(&valid).unwrap();
        drop(file);
        go_rx.recv().unwrap();
        loop {
            match OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&writer_path)
            {
                Ok(mut file) => {
                    file.write_all(&fake).unwrap();
                    break;
                }
                Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("fifo write failed: {error}"),
            }
        }
    });
    let now = prose::parse_timestamp("2026-11-28T01:00:00.000Z").unwrap();
    let report = prose::check(
        &fifo,
        &public,
        Some(&head),
        "I wrote notes.txt with write_file.",
        Some("s1"),
        options(now),
    )
    .unwrap();
    assert_eq!(report.verdict, "grounded");
    let _ = go_tx.send(());
    let drain = fifo.clone();
    thread::spawn(move || {
        let _ = fs::read(&drain);
    });
    writer.join().unwrap();
    fs::remove_dir_all(&dir).unwrap();
}
