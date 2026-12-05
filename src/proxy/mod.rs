use crate::canon::{Canon, canonicalize};
use crate::classify::{self, RequestKind, Verdict};
use crate::env;
use crate::frame::{FrameReader, write_frame};
use crate::key::{KeyPair, PublicKey};
use crate::log::{LogError, LogWriter};
use crate::receipt::{
    CallInfo, ExecInfo, ReceiptInput, ResultInfo, ServerInfo, TargetPreview, ToolInfo, path_digest,
};
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
const ACK_TIMEOUT: Duration = Duration::from_secs(1);
const EOF_GRACE: Duration = Duration::from_secs(1);
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Options<'a> {
    pub log: &'a Path,
    pub key: &'a Path,
    pub pubkey: &'a Path,
    pub head: &'a Path,
    pub head_every: u64,
    pub timeout: Duration,
    pub frame_cap: usize,
    pub command: &'a [OsString],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyError {
    Protocol,
    Internal,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Protocol => "proxy protocol or usage failure",
            Self::Internal => "proxy internal failure",
        };
        f.write_str(message)
    }
}

impl Error for ProxyError {}

pub fn exit_code(error: ProxyError) -> u8 {
    match error {
        ProxyError::Protocol => 2,
        ProxyError::Internal => 70,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Report {
    pub receipts: u64,
}

enum Event {
    Request { raw: Vec<u8>, ack: Sender<()> },
    Response { raw: Vec<u8>, ack: Sender<()> },
    ClientEof,
    ChildEof,
    ClientFrameError,
    ChildFrameError,
}

enum Stop {
    Clean,
    Protocol,
}

struct Pending {
    id: classify::Id,
    tool: String,
    args: Value,
    schema: String,
    started: Instant,
}

struct State {
    writer: LogWriter,
    server: ServerInfo,
    schemas: BTreeMap<String, String>,
    pending: Vec<Pending>,
    receipts: u64,
}

impl State {
    fn append(&mut self, pending: &Pending, verdict: &Verdict) -> Result<(), ProxyError> {
        let call = CallInfo::redacted(
            pending.id.text(),
            &pending.args,
            target_previews(&pending.args),
            Canon::Jcs,
        )
        .map_err(|_| ProxyError::Internal)?;
        let tool = ToolInfo {
            name: pending.tool.clone(),
            schema_sha256: pending.schema.clone(),
        };
        let exec = ExecInfo {
            dispatched: verdict.dispatched,
            outcome: verdict.outcome.into(),
            error_code: verdict.error_code.clone(),
        };
        let result = ResultInfo {
            is_error: verdict.is_error,
            output_sha256: verdict.output_sha256.clone(),
            bytes: verdict.bytes,
            redacted: true,
        };
        let input = ReceiptInput {
            ts: timestamp(),
            server: self.server.clone(),
            tool,
            call,
            exec,
            result,
        };
        self.writer.append(input).map_err(map_log_error)?;
        if self.writer.head_error().is_some() {
            return Err(ProxyError::Internal);
        }
        self.receipts += 1;
        Ok(())
    }

    fn crash_all(&mut self) -> Result<(), ProxyError> {
        let pending = std::mem::take(&mut self.pending);
        let verdict = classify::crash_verdict();
        for call in pending {
            self.append(&call, &verdict)?;
        }
        Ok(())
    }

    fn expire(&mut self, now: Instant, timeout: Duration) -> Result<(), ProxyError> {
        let (expired, active): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|call| now.duration_since(call.started) >= timeout);
        self.pending = active;
        let verdict = classify::timeout_verdict();
        for call in expired {
            self.append(&call, &verdict)?;
        }
        Ok(())
    }
}

fn map_log_error(error: LogError) -> ProxyError {
    match error {
        LogError::Io | LogError::Receipt(_) | LogError::Merkle(_) | LogError::FrameTooLarge => {
            ProxyError::Internal
        }
        _ => ProxyError::Protocol,
    }
}

fn timestamp() -> String {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = elapsed.as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let daytime = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        daytime / 3600,
        daytime / 60 % 60,
        daytime % 60,
        elapsed.subsec_millis()
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}

fn session_id() -> String {
    let mut bytes = [0u8; 8];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    format!("s-{}", hex::encode(bytes))
}

fn command_digest(argv: &[OsString]) -> String {
    let mut hasher = Sha256::new();
    for (index, argument) in argv.iter().enumerate() {
        if index > 0 {
            hasher.update([0]);
        }
        hasher.update(argument.as_os_str().as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn server_info(argv: &[OsString]) -> ServerInfo {
    let name = Path::new(&argv[0])
        .file_name()
        .unwrap_or_else(|| OsStr::new("server"))
        .to_string_lossy()
        .into_owned();
    ServerInfo {
        name,
        cmd_sha256: command_digest(argv),
    }
}

fn verify_pin(key: &KeyPair, pinned: &PublicKey) -> Result<(), ProxyError> {
    let challenge = b"eg-ledger-proxy-pin";
    let signature = key
        .sign(&pinned.key_id, challenge)
        .map_err(|_| ProxyError::Protocol)?;
    pinned
        .verify(&key.key_id, challenge, &signature)
        .map_err(|_| ProxyError::Protocol)
}

fn spawn_child(argv: &[OsString]) -> Result<Child, ProxyError> {
    Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .envs(env::child_env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .process_group(0)
        .spawn()
        .map_err(|_| ProxyError::Internal)
}

fn post_request(sender: &Sender<Event>, raw: &[u8]) -> bool {
    let (ack, reply) = mpsc::channel();
    if sender
        .send(Event::Request {
            raw: raw.to_vec(),
            ack,
        })
        .is_err()
    {
        return false;
    }
    if reply.recv_timeout(ACK_TIMEOUT).is_ok() {
        return true;
    }
    let _ = sender.send(Event::ClientFrameError);
    false
}

fn post_response(sender: &Sender<Event>, raw: &[u8]) -> bool {
    let (ack, reply) = mpsc::channel();
    if sender
        .send(Event::Response {
            raw: raw.to_vec(),
            ack,
        })
        .is_err()
    {
        return false;
    }
    if reply.recv_timeout(ACK_TIMEOUT).is_ok() {
        return true;
    }
    let _ = sender.send(Event::ChildFrameError);
    false
}

fn note_schemas(frame: &[u8], schemas: &mut BTreeMap<String, String>) {
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(frame) else {
        return;
    };
    let Some(tools) = object
        .get("result")
        .and_then(Value::as_object)
        .and_then(|result| result.get("tools"))
        .and_then(Value::as_array)
    else {
        return;
    };
    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Ok(bytes) = serde_json::to_vec(tool) else {
            continue;
        };
        let Ok(canonical) = canonicalize(&bytes, Canon::Jcs) else {
            continue;
        };
        schemas.insert(name.into(), hex::encode(Sha256::digest(canonical)));
    }
}
fn target_previews(args: &Value) -> Vec<TargetPreview> {
    let mut targets: Vec<TargetPreview> = Vec::new();
    for key in [
        "path",
        "file_path",
        "filepath",
        "filename",
        "target_path",
        "destination",
        "target",
        "file",
        "output_path",
        "source_path",
    ] {
        let Some(value) = args.get(key).and_then(Value::as_str) else {
            continue;
        };
        let name = value.rsplit(['/', '\\']).next().unwrap_or(value);
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.chars().any(char::is_control)
            || targets.iter().any(|target| target.name.as_str() == name)
        {
            continue;
        }
        targets.push(TargetPreview {
            name: name.to_string(),
            path_sha256: path_digest(value),
        });
        if targets.len() == 16 {
            break;
        }
    }
    targets
}

fn handle_event(event: Event, state: &mut State) -> Result<Option<Stop>, ProxyError> {
    match event {
        Event::Request { raw, ack } => {
            let parsed = classify::parse_request(&raw);
            let mentions_call = raw
                .windows(b"tools/call".len())
                .any(|window| window == b"tools/call");
            if matches!(parsed, RequestKind::Other) && mentions_call {
                let _ = ack.send(());
                state.crash_all()?;
                return Ok(Some(Stop::Protocol));
            }
            if let RequestKind::Call { id, tool, args } = parsed {
                let schema = state
                    .schemas
                    .get(&tool)
                    .cloned()
                    .unwrap_or_else(|| hex::encode(Sha256::digest([])));
                state.pending.push(Pending {
                    id,
                    tool,
                    args,
                    schema,
                    started: Instant::now(),
                });
            }
            let _ = ack.send(());
            Ok(None)
        }
        Event::Response { raw, ack } => {
            note_schemas(&raw, &mut state.schemas);
            let verdict = classify::classify_response(&raw);
            if let Some(verdict) = verdict
                && let Some(id) = classify::response_id(&raw)
                && let Some(index) = state.pending.iter().position(|call| call.id == id)
            {
                let call = state.pending.remove(index);
                state.append(&call, &verdict)?;
            }
            let _ = ack.send(());
            Ok(None)
        }
        Event::ClientEof => Ok(None),
        Event::ChildEof => {
            state.crash_all()?;
            Ok(Some(Stop::Clean))
        }
        Event::ClientFrameError | Event::ChildFrameError => {
            state.crash_all()?;
            Ok(Some(Stop::Protocol))
        }
    }
}

fn next_deadline(pending: &[Pending], timeout: Duration) -> Option<Instant> {
    pending.iter().map(|call| call.started + timeout).min()
}

pub fn run(options: Options<'_>) -> Result<Report, ProxyError> {
    if options.command.is_empty() {
        return Err(ProxyError::Protocol);
    }
    let key = KeyPair::load(options.key).map_err(|_| ProxyError::Protocol)?;
    let pinned = PublicKey::load(options.pubkey).map_err(|_| ProxyError::Protocol)?;
    verify_pin(&key, &pinned)?;
    let writer = LogWriter::new(
        options.log,
        options.head,
        options.head_every,
        key,
        session_id(),
    )
    .map_err(map_log_error)?;
    let server = server_info(options.command);
    let mut state = State {
        writer,
        server,
        schemas: BTreeMap::new(),
        pending: Vec::new(),
        receipts: 0,
    };
    let mut child = spawn_child(options.command)?;
    let mut child_stdin = child.stdin.take().ok_or(ProxyError::Internal)?;
    let child_stdout = child.stdout.take().ok_or(ProxyError::Internal)?;
    let (sender, receiver): (Sender<Event>, Receiver<Event>) = mpsc::channel();

    let input_sender = sender.clone();
    let cap = options.frame_cap;
    let input_thread = thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = FrameReader::with_cap(stdin.lock(), cap);
        loop {
            match reader.read_frame() {
                Ok(Some(raw)) => {
                    if !post_request(&input_sender, &raw)
                        || write_frame(&mut child_stdin, &raw).is_err()
                    {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = input_sender.send(Event::ClientEof);
                    break;
                }
                Err(_) => {
                    let _ = input_sender.send(Event::ClientFrameError);
                    break;
                }
            }
        }
    });

    let (done_tx, done_rx) = mpsc::channel();
    let output_sender = sender.clone();
    let output_thread = thread::spawn(move || {
        let stdout = io::stdout();
        let mut writer = stdout.lock();
        let mut reader = FrameReader::with_cap(child_stdout, cap);
        loop {
            match reader.read_frame() {
                Ok(Some(raw)) => {
                    if !post_response(&output_sender, &raw)
                        || write_frame(&mut writer, &raw).is_err()
                    {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = output_sender.send(Event::ChildEof);
                    break;
                }
                Err(_) => {
                    let _ = output_sender.send(Event::ChildFrameError);
                    break;
                }
            }
        }
        let _ = done_tx.send(());
    });

    let mut stop: Option<Stop> = None;
    let mut fatal: Option<ProxyError> = None;
    let mut protocol_failure = false;
    let mut child_exited = false;
    let mut grace_deadline: Option<Instant> = None;
    while stop.is_none() {
        let mut deadline = next_deadline(&state.pending, options.timeout);
        if let Some(grace) = grace_deadline {
            deadline = Some(deadline.map_or(grace, |call| call.min(grace)));
        }
        let wait = match deadline {
            Some(deadline) => deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(20)),
            None => Duration::from_millis(20),
        };
        match receiver.recv_timeout(wait) {
            Ok(Event::ClientEof) => {
                let deadline = Instant::now() + EOF_GRACE;
                grace_deadline =
                    Some(grace_deadline.map_or(deadline, |current| current.min(deadline)));
                if state.pending.is_empty() {
                    stop = Some(Stop::Clean);
                }
            }
            Ok(event) => match handle_event(event, &mut state) {
                Ok(Some(reason)) => {
                    protocol_failure = matches!(reason, Stop::Protocol);
                    stop = Some(reason);
                }
                Ok(None) => {}
                Err(error) => {
                    fatal = Some(error);
                    stop = Some(Stop::Clean);
                }
            },
            Err(RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                match state.expire(now, options.timeout) {
                    Ok(()) => {
                        if grace_deadline.is_some_and(|deadline| now >= deadline) {
                            match state.expire(now, Duration::ZERO) {
                                Ok(()) => stop = Some(Stop::Clean),
                                Err(error) => {
                                    fatal = Some(error);
                                    stop = Some(Stop::Clean);
                                }
                            }
                        }
                    }
                    Err(error) => {
                        fatal = Some(error);
                        stop = Some(Stop::Clean);
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => stop = Some(Stop::Clean),
        }
        if stop.is_none() && !child_exited {
            match child.try_wait() {
                Ok(Some(_)) => {
                    child_exited = true;
                    let deadline = Instant::now() + EOF_GRACE;
                    grace_deadline =
                        Some(grace_deadline.map_or(deadline, |current| current.min(deadline)));
                }
                Ok(None) => {}
                Err(_) => stop = Some(Stop::Clean),
            }
        }
    }

    let pgid = child.id() as i32;
    let _ = unsafe { libc::kill(-pgid, libc::SIGKILL) };
    let _ = child.wait();
    let _ = done_rx.recv_timeout(Duration::from_secs(1));
    drop(output_thread);
    drop(input_thread);
    let head = state.writer.write_head();
    if let Some(error) = fatal {
        return Err(error);
    }
    head.map_err(map_log_error)?;
    if state.writer.head_error().is_some() {
        return Err(ProxyError::Internal);
    }
    if protocol_failure {
        return Err(ProxyError::Protocol);
    }
    Ok(Report {
        receipts: state.receipts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_epoch_days_to_civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
    }

    #[test]
    fn ack_timeout_notifies_the_reader_thread() {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            assert!(!post_request(&sender, b"{}"));
        });
        let held = receiver.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(matches!(held, Event::Request { .. }));
        assert!(matches!(
            receiver.recv_timeout(Duration::from_secs(3)),
            Ok(Event::ClientFrameError)
        ));
        drop(held);
    }
}
