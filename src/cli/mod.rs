use crate::canon::Canon;
use crate::frame::DEFAULT_FRAME_CAP;
use crate::hook;
use crate::key::KeyPair;
use crate::log::DEFAULT_HEAD_INTERVAL;
use crate::prose::{self, Mode, Options};
use crate::proxy::{self, Options as ProxyOptions};
use crate::python::{Expectations, verify_python_log};
use crate::verify::{exit_code, verify_log};
use clap::{Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(name = "eg", version, about = "Receipt ledger and verifier")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CanonArg {
    Jcs,
    Pyjson,
}

impl From<CanonArg> for Canon {
    fn from(value: CanonArg) -> Self {
        match value {
            CanonArg::Jcs => Canon::Jcs,
            CanonArg::Pyjson => Canon::PyJson,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ModeArg {
    Warn,
    Enforce,
}

impl From<ModeArg> for Mode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Warn => Self::Warn,
            ModeArg::Enforce => Self::Enforce,
        }
    }
}

#[derive(Subcommand)]
pub enum Command {
    Keygen {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
    },
    Proxy {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        head: PathBuf,
        #[arg(long, default_value_t = DEFAULT_HEAD_INTERVAL)]
        head_every: u64,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        #[arg(long, default_value_t = DEFAULT_FRAME_CAP)]
        frame_cap: usize,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1..)]
        cmd: Vec<OsString>,
    },
    Verify {
        log: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        head: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CanonArg::Jcs)]
        canon: CanonArg,
    },
    VerifyPython {
        log: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        expect_size: Option<u64>,
        #[arg(long)]
        expect_root: Option<String>,
        #[arg(long)]
        expect_chain: Option<String>,
    },
    Prose {
        #[command(subcommand)]
        action: ProseCommand,
    },
    Hook {
        #[command(subcommand)]
        action: HookCommand,
    },
}

#[derive(Subcommand)]
pub enum ProseCommand {
    Check {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        head: PathBuf,
        #[arg(long)]
        reply: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Warn)]
        mode: ModeArg,
        #[arg(long, value_enum, default_value_t = CanonArg::Jcs)]
        canon: CanonArg,
        #[arg(long)]
        flag_undisclosed: bool,
        #[arg(long, default_value_t = prose::DEFAULT_MAX_AGE_SECS)]
        max_age_secs: u64,
    },
}

#[derive(Subcommand)]
pub enum HookCommand {
    Stop {
        #[arg(long)]
        log: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        head: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        #[arg(long)]
        flag_undisclosed: bool,
        #[arg(long)]
        max_age_secs: Option<u64>,
    },
}

pub fn run() -> ExitCode {
    let proxy_usage = std::env::args_os().skip(1).any(|arg| arg == "proxy");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if error.use_stderr() {
                eprintln!("{error}");
                return if proxy_usage {
                    ExitCode::from(2)
                } else {
                    ExitCode::from(64)
                };
            }
            println!("{error}");
            return ExitCode::SUCCESS;
        }
    };
    match cli.command {
        Command::Keygen { key, pubkey } => match KeyPair::generate().write_new(&key, &pubkey) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("eg: {error}");
                ExitCode::from(70)
            }
        },
        Command::Proxy {
            log,
            key,
            pubkey,
            head,
            head_every,
            timeout_ms,
            frame_cap,
            cmd,
        } => match proxy::run(ProxyOptions {
            log: &log,
            key: &key,
            pubkey: &pubkey,
            head: &head,
            head_every,
            timeout: Duration::from_millis(timeout_ms),
            frame_cap,
            command: &cmd,
        }) {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("eg proxy: {error}");
                ExitCode::from(proxy::exit_code(error))
            }
        },
        Command::Verify {
            log,
            pubkey,
            head,
            canon,
        } => match verify_log(&log, &pubkey, head.as_deref(), Canon::from(canon)) {
            Ok(report) => {
                if let Some(reason) = report.reason {
                    eprintln!("eg: {reason}");
                }
                ExitCode::from(exit_code(&report))
            }
            Err(error) => {
                eprintln!("eg: {error}");
                ExitCode::from(70)
            }
        },
        Command::VerifyPython {
            log,
            pubkey,
            expect_size,
            expect_root,
            expect_chain,
        } => match verify_python_log(
            &log,
            &pubkey,
            &Expectations {
                size: expect_size,
                root: expect_root,
                chain: expect_chain,
            },
        ) {
            Ok(report) => {
                if let Some(reason) = report.reason {
                    eprintln!("eg: {reason}");
                }
                ExitCode::from(exit_code(&report))
            }
            Err(error) => {
                eprintln!("eg: {error}");
                ExitCode::from(70)
            }
        },
        Command::Prose { action } => match action {
            ProseCommand::Check {
                log,
                pubkey,
                head,
                reply,
                mode,
                flag_undisclosed,
                canon,
                max_age_secs,
            } => {
                let reply = match read_reply(&reply) {
                    Ok(reply) => reply,
                    Err(code) => return ExitCode::from(code),
                };
                let options = Options {
                    mode: mode.into(),
                    flag_undisclosed,
                    max_age_secs,
                    now: now_secs(),
                    canon: Canon::from(canon),
                };
                match prose::check(&log, &pubkey, Some(&head), &reply, None, options) {
                    Ok(report) => match prose::canonical_json(&report) {
                        Ok(bytes) => {
                            println!("{}", String::from_utf8_lossy(&bytes));
                            ExitCode::SUCCESS
                        }
                        Err(error) => {
                            eprintln!("eg: {error}");
                            ExitCode::from(70)
                        }
                    },
                    Err(error) => {
                        eprintln!("eg: {error}");
                        ExitCode::from(70)
                    }
                }
            }
        },
        Command::Hook { action } => match action {
            HookCommand::Stop {
                log,
                pubkey,
                head,
                mode,
                flag_undisclosed,
                max_age_secs,
            } => {
                let mut input = String::new();
                if let Err(error) = std::io::stdin().read_to_string(&mut input) {
                    eprintln!("eg: {error}");
                    return ExitCode::from(70);
                }
                let host = match hook::parse_host(input.as_bytes()) {
                    Ok(host) => host,
                    Err(error) => {
                        eprintln!("eg: {error}");
                        return ExitCode::from(70);
                    }
                };
                let reply = match host.reply.clone() {
                    Some(reply) => reply,
                    None => match host.transcript_path.as_deref() {
                        Some(path) => match hook::last_assistant_text(path) {
                            Ok(Some(text)) => text,
                            Ok(None) => {
                                eprintln!("eg: no assistant text in transcript");
                                return ExitCode::from(70);
                            }
                            Err(error) => {
                                eprintln!("eg: {error}");
                                return ExitCode::from(70);
                            }
                        },
                        None => {
                            eprintln!("eg: hook needs reply or transcript_path");
                            return ExitCode::from(70);
                        }
                    },
                };
                let Some(log) = log.or_else(|| host.log.clone()) else {
                    eprintln!("eg: hook needs --log or host log");
                    return ExitCode::from(70);
                };
                let Some(pubkey) = pubkey.or_else(|| host.pubkey.clone()) else {
                    eprintln!("eg: hook needs --pubkey or host pubkey");
                    return ExitCode::from(70);
                };
                let Some(head) = head.or_else(|| host.head.clone()) else {
                    eprintln!("eg: hook needs --head or host head");
                    return ExitCode::from(70);
                };
                let mode = mode.map(Mode::from).or(host.mode).unwrap_or(Mode::Warn);
                let max_age_secs = max_age_secs
                    .or(host.max_age_secs)
                    .unwrap_or(prose::DEFAULT_MAX_AGE_SECS);
                let options = Options {
                    mode,
                    flag_undisclosed: flag_undisclosed || host.flag_undisclosed.unwrap_or(false),
                    max_age_secs,
                    now: now_secs(),
                    canon: Canon::Jcs,
                };
                match prose::check(
                    &log,
                    &pubkey,
                    Some(&head),
                    &reply,
                    host.session_id.as_deref(),
                    options,
                ) {
                    Ok(report) => {
                        let blocked = report.verdict != "grounded";
                        if mode == Mode::Enforce && blocked {
                            match hook::blocking_decision(&report) {
                                Ok(bytes) => println!("{}", String::from_utf8_lossy(&bytes)),
                                Err(error) => {
                                    eprintln!("eg: {error}");
                                    return ExitCode::from(70);
                                }
                            }
                            ExitCode::from(2)
                        } else {
                            if blocked || !report.undisclosed.is_empty() {
                                eprintln!(
                                    "eg: prose warning: {} ({})",
                                    report.verdict, report.retry
                                );
                            }
                            ExitCode::SUCCESS
                        }
                    }
                    Err(error) => {
                        eprintln!("eg: {error}");
                        ExitCode::from(70)
                    }
                }
            }
        },
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_reply(value: &str) -> Result<String, u8> {
    if let Some(path) = value.strip_prefix('@') {
        match fs::read_to_string(path) {
            Ok(text) => Ok(text),
            Err(error) => {
                eprintln!("eg: {error}");
                Err(70)
            }
        }
    } else {
        Ok(value.to_string())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_head_interval_uses_the_shared_default() {
        let cli = Cli::try_parse_from([
            "eg", "proxy", "--log", "log", "--key", "key", "--pubkey", "pub", "--head", "head",
            "--", "server",
        ])
        .unwrap();
        let Command::Proxy { head_every, .. } = cli.command else {
            panic!("expected proxy command");
        };
        assert_eq!(head_every, crate::log::DEFAULT_HEAD_INTERVAL);
    }
}
