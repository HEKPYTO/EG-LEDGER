use eg_ledger::canon::{Canon, canonicalize};
use eg_ledger::verify::{VerifyStatus, verify_log};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static BUILD: Once = Once::new();
static NEXT: AtomicU64 = AtomicU64::new(0);

fn example_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("target/debug/examples/fixture-mcp")
}

fn fixture_bin() -> PathBuf {
    BUILD.call_once(|| {
        if !example_path().exists() {
            let status = Command::new("cargo")
                .args(["build", "--quiet", "--example", "fixture-mcp"])
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .status()
                .unwrap();
            assert!(status.success(), "fixture build failed");
        }
    });
    example_path()
}

fn eg() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eg"))
}

struct ProxyFixture {
    dir: PathBuf,
    key: PathBuf,
    pubkey: PathBuf,
    log: PathBuf,
    head: PathBuf,
}

impl ProxyFixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "eg-proxy-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.json");
        let pubkey = dir.join("pub.json");
        let status = eg()
            .args(["keygen", "--key"])
            .arg(&key)
            .arg("--pubkey")
            .arg(&pubkey)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
        Self {
            dir: dir.clone(),
            key,
            pubkey,
            log: dir.join("receipts.jsonl"),
            head: dir.join("head.json"),
        }
    }

    fn proxy(&self, extra: &[&str]) -> Command {
        self.proxy_with_pub(extra, &self.pubkey)
    }

    fn proxy_with_pub(&self, extra: &[&str], pubkey: &Path) -> Command {
        let mut command = eg();
        command
            .args(["proxy", "--log"])
            .arg(&self.log)
            .arg("--key")
            .arg(&self.key)
            .arg("--pubkey")
            .arg(pubkey)
            .arg("--head")
            .arg(&self.head)
            .args(extra)
            .arg("--")
            .arg(fixture_bin())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        command
    }

    fn receipts(&self) -> Vec<Value> {
        let bytes = fs::read(&self.log).unwrap_or_default();
        bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect()
    }
}

fn wait_code_before(child: &mut Child, seconds: u64) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("proxy did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_code(child: &mut Child) -> Option<i32> {
    wait_code_before(child, 10)
}

fn send(child: &mut Child, line: &str) {
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(line.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    child.stdin = Some(stdin);
}

fn read_reply(reader: &mut BufReader<ChildStdout>) -> Value {
    let mut line = String::new();
    assert!(reader.read_line(&mut line).unwrap() > 0);
    serde_json::from_str(line.trim()).unwrap()
}

fn cmd_sha256(path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.as_os_str().as_bytes());
    hex::encode(hasher.finalize())
}

fn tools_list(
    _fixture: &ProxyFixture,
    child: &mut Child,
    reader: &mut BufReader<ChildStdout>,
) -> Value {
    send(
        child,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    let reply = read_reply(reader);
    assert_eq!(reply["id"], 1);
    reply
}

fn schema_digest(tools: &Value, name: &str) -> String {
    let tool = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap();
    let bytes = serde_json::to_vec(tool).unwrap();
    let canonical = canonicalize(&bytes, Canon::Jcs).unwrap();
    hex::encode(Sha256::digest(canonical))
}

#[test]
fn forty_mixed_calls_yield_forty_verified_receipts() {
    let fixture = ProxyFixture::new("mixed");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let listed = tools_list(&fixture, &mut child, &mut reader);

    let tools = ["honest", "liar", "fail", "inject"];
    for index in 0..40 {
        let tool = tools[index % 4];
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{}","arguments":{{"path":"secret-path"}}}}}}"#,
            index + 2,
            tool
        );
        send(&mut child, &line);
        let reply = read_reply(&mut reader);
        assert_eq!(reply["id"], index + 2);
    }
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));

    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 40);
    for (index, receipt) in receipts.iter().enumerate() {
        let tool = tools[index % 4];
        assert_eq!(receipt["seq"], (index + 1) as u64);
        assert!(receipt["session"].as_str().unwrap().starts_with("s-"));
        assert_eq!(receipt["session"].as_str().unwrap().len(), 18);
        assert_eq!(receipt["ts"].as_str().unwrap().len(), 24);
        assert_eq!(receipt["server"]["cmd_sha256"], cmd_sha256(&fixture_bin()));
        assert_eq!(receipt["tool"]["name"], tool);
        assert_eq!(
            receipt["tool"]["schema_sha256"],
            schema_digest(&listed, tool)
        );
        assert_eq!(receipt["call"]["id"], (index + 2).to_string());
        assert_eq!(receipt["call"]["redacted"], true);
        assert!(receipt["call"].get("args").is_none());
        assert_eq!(receipt["result"]["redacted"], true);
        let failed = tool == "fail";
        assert_eq!(receipt["result"]["is_error"], failed);
        assert_eq!(
            receipt["exec"]["outcome"],
            if failed { "error" } else { "ok" }
        );
        assert_eq!(receipt["exec"]["dispatched"], true);
    }
    let report = verify_log(
        &fixture.log,
        &fixture.pubkey,
        Some(&fixture.head),
        Canon::Jcs,
    )
    .unwrap();
    assert_eq!(report.status, VerifyStatus::Verified);
}

#[test]
fn timeout_tool_gets_timeout_receipt() {
    let fixture = ProxyFixture::new("timeout");
    let mut child = fixture.proxy(&["--timeout-ms", "150"]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"slow","arguments":{"ms":5000}}}"#,
    );
    thread::sleep(Duration::from_millis(350));
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["call"]["id"], "10");
    assert_eq!(receipts[0]["exec"]["outcome"], "timeout");
    assert_eq!(
        receipts[0]["result"]["output_sha256"],
        hex::encode(Sha256::digest([]))
    );
    let report = verify_log(
        &fixture.log,
        &fixture.pubkey,
        Some(&fixture.head),
        Canon::Jcs,
    )
    .unwrap();
    assert_eq!(report.status, VerifyStatus::Verified);
}

#[test]
fn child_crash_mid_call_gets_crash_receipt() {
    let fixture = ProxyFixture::new("crash");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"crash","arguments":{}}}"#,
    );
    assert_eq!(wait_code(&mut child), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["call"]["id"], "11");
    assert_eq!(receipts[0]["exec"]["outcome"], "crash");
    assert_eq!(
        receipts[0]["result"]["output_sha256"],
        hex::encode(Sha256::digest([]))
    );
    let report = verify_log(
        &fixture.log,
        &fixture.pubkey,
        Some(&fixture.head),
        Canon::Jcs,
    )
    .unwrap();
    assert_eq!(report.status, VerifyStatus::Verified);
}

#[test]
fn client_eof_mid_call_gets_timeout_receipt() {
    let fixture = ProxyFixture::new("eof");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"slow","arguments":{"ms":5000}}}"#,
    );
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["exec"]["outcome"], "timeout");
}

#[test]
fn client_eof_allows_in_flight_reply() {
    let fixture = ProxyFixture::new("eof-grace");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"slow","arguments":{"ms":150}}}"#,
    );
    drop(child.stdin.take());
    assert_eq!(wait_code_before(&mut child, 4), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["exec"]["outcome"], "ok");
}

#[test]
fn child_exit_race_does_not_hang_proxy() {
    let fixture = ProxyFixture::new("race");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"honest","arguments":{}}}"#,
    );
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"crash","arguments":{}}}"#,
    );
    drop(child.stdin.take());
    assert_eq!(wait_code_before(&mut child, 4), Some(0));
}

#[test]
fn response_before_child_exit_is_not_recorded_as_crash() {
    for iteration in 0..20 {
        let fixture = ProxyFixture::new(&format!("exit-race-{iteration}"));
        let mut child = fixture.proxy(&[]).spawn().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        tools_list(&fixture, &mut child, &mut reader);
        send(
            &mut child,
            r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"exit_ok","arguments":{}}}"#,
        );
        let reply = read_reply(&mut reader);
        assert_eq!(reply["id"], 40);
        assert_eq!(wait_code_before(&mut child, 4), Some(0));
        let receipts = fixture.receipts();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0]["exec"]["outcome"], "ok");
    }
}

#[test]
fn late_response_after_child_exit_is_not_recorded_as_crash() {
    let fixture = ProxyFixture::new("late-race");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"late_reply","arguments":{}}}"#,
    );
    let reply = read_reply(&mut reader);
    assert_eq!(reply["id"], 41);
    assert_eq!(wait_code_before(&mut child, 4), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["exec"]["outcome"], "ok");
}

#[test]
fn unknown_method_passes_through_without_receipts() {
    let fixture = ProxyFixture::new("passthrough");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":99,"method":"custom/echo","params":{"hello":"world"}}"#,
    );
    let reply = read_reply(&mut reader);
    assert_eq!(reply["result"]["echo"]["params"]["hello"], "world");
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));
    assert!(fixture.receipts().is_empty());
    assert!(fixture.head.exists());
}

#[test]
fn child_environment_is_scrubbed() {
    let fixture = ProxyFixture::new("env");
    let mut child = fixture
        .proxy(&[])
        .env("EG_TEST_SECRET", "s3cret")
        .env("EG_LEDGER_TEST", "ledger-secret")
        .env("EPISTEMIC_GUARD_TEST", "guard-secret")
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"env","arguments":{}}}"#,
    );
    let reply = read_reply(&mut reader);
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("EG_TEST_SECRET=absent"));
    assert!(text.contains("EG_LEDGER_TEST=absent"));
    assert!(text.contains("EPISTEMIC_GUARD_TEST=absent"));
    assert!(text.contains("PATH=present"));
    assert!(text.contains("HOME=present"));
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));
    assert_eq!(fixture.receipts().len(), 1);
    let bytes = fs::read(&fixture.log).unwrap();
    assert!(!bytes.windows(6).any(|window| window == b"s3cret"));
}

#[test]
fn oversized_frame_exits_two() {
    let fixture = ProxyFixture::new("cap");
    let mut child = fixture.proxy(&["--frame-cap", "64"]).spawn().unwrap();
    let frame = format!("{{\"data\":\"{}\"}}", "x".repeat(200));
    send(&mut child, &frame);
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(2));
    assert!(fixture.receipts().is_empty());
}

#[test]
fn unterminated_frame_exits_two() {
    let fixture = ProxyFixture::new("unterminated");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"{\"jsonrpc\":\"2.0\"}").unwrap();
        stdin.flush().unwrap();
    }
    assert_eq!(wait_code(&mut child), Some(2));
}

#[test]
fn pubkey_mismatch_refuses_to_start() {
    let fixture = ProxyFixture::new("pin");
    let other_key = fixture.dir.join("other-key.json");
    let other_pub = fixture.dir.join("other-pub.json");
    let status = eg()
        .args(["keygen", "--key"])
        .arg(&other_key)
        .arg("--pubkey")
        .arg(&other_pub)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    let status = fixture
        .proxy_with_pub(&[], &other_pub)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    assert!(!fixture.log.exists());
}

#[test]
fn nonempty_log_refuses_to_start() {
    let fixture = ProxyFixture::new("existing");
    fs::write(&fixture.log, b"old\n").unwrap();
    let status = fixture
        .proxy(&[])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    assert_eq!(fs::read(&fixture.log).unwrap(), b"old\n");
}
#[test]
fn redacted_target_preview_supports_prose_and_hides_full_path() {
    let fixture = ProxyFixture::new("target-preview");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"./secret/notes.txt"}}}"#,
    );
    let reply = read_reply(&mut reader);
    assert_eq!(reply["id"], 50);
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));

    let raw = String::from_utf8(fs::read(&fixture.log).unwrap()).unwrap();
    assert!(!raw.contains("secret"));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["call"]["targets"].as_array().unwrap().len(), 1);
    assert_eq!(receipts[0]["call"]["targets"][0]["name"], "notes.txt");
    assert_eq!(
        receipts[0]["call"]["targets"][0]["path_sha256"],
        eg_ledger::receipt::path_digest("./secret/notes.txt")
    );
    assert!(receipts[0]["call"].get("args").is_none());

    let verdict = |reply: &str| -> String {
        let output = eg()
            .arg("prose")
            .arg("check")
            .arg("--log")
            .arg(&fixture.log)
            .arg("--pubkey")
            .arg(&fixture.pubkey)
            .arg("--head")
            .arg(&fixture.head)
            .arg("--reply")
            .arg(reply)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        report["verdict"].as_str().unwrap().to_string()
    };
    assert_eq!(verdict("I wrote notes.txt with write_file."), "grounded");
    assert_eq!(
        verdict("I wrote secret/notes.txt with write_file."),
        "grounded"
    );
    assert_eq!(
        verdict("I wrote other/notes.txt with write_file."),
        "unverifiable"
    );
}
#[test]
fn numeric_and_string_ids_get_separate_receipts() {
    let fixture = ProxyFixture::new("typed-ids");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"defer","arguments":{}}}"#,
    );
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"honest","arguments":{}}}"#,
    );
    let first = read_reply(&mut reader);
    let second = read_reply(&mut reader);
    assert_eq!(first["id"], json!("1"));
    assert_eq!(second["id"], json!(1));
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0]["call"]["id"], "1");
    assert_eq!(receipts[0]["tool"]["name"], "honest");
    assert_eq!(receipts[1]["call"]["id"], "1");
    assert_eq!(receipts[1]["tool"]["name"], "defer");
    assert_eq!(receipts[1]["exec"]["outcome"], "ok");
    let report = verify_log(
        &fixture.log,
        &fixture.pubkey,
        Some(&fixture.head),
        Canon::Jcs,
    )
    .unwrap();
    assert_eq!(report.status, VerifyStatus::Verified);
}

#[test]
fn frame_error_keeps_pending_call_in_signed_head() {
    let fixture = ProxyFixture::new("frame-error-head");
    let mut child = fixture.proxy(&["--frame-cap", "4096"]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"slow","arguments":{"ms":5000}}}"#,
    );
    send(&mut child, &format!("{}\n", "x".repeat(8192)));
    assert_eq!(wait_code(&mut child), Some(2));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["call"]["id"], "60");
    assert_eq!(receipts[0]["exec"]["outcome"], "crash");
    let report = verify_log(
        &fixture.log,
        &fixture.pubkey,
        Some(&fixture.head),
        Canon::Jcs,
    )
    .unwrap();
    assert_eq!(report.status, VerifyStatus::Verified);
}

#[test]
fn unparsable_request_with_tools_call_fails_closed() {
    let fixture = ProxyFixture::new("parser-differential");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"honest"}} trailing"#,
    );
    drop(child.stdin.take());
    assert_eq!(wait_code(&mut child), Some(2));
    assert!(fixture.receipts().is_empty());
}

#[test]
fn grandchild_holding_stdout_cannot_hang_shutdown() {
    let fixture = ProxyFixture::new("grandchild");
    let mut child = fixture.proxy(&[]).spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    tools_list(&fixture, &mut child, &mut reader);
    send(
        &mut child,
        r#"{"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"orphan","arguments":{}}}"#,
    );
    let reply = read_reply(&mut reader);
    assert_eq!(reply["id"], 61);
    drop(child.stdin.take());
    assert_eq!(wait_code_before(&mut child, 4), Some(0));
    let receipts = fixture.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["exec"]["outcome"], "ok");
}
