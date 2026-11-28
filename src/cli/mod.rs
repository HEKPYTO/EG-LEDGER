use crate::canon::Canon;
use crate::key::KeyPair;
use crate::verify::{exit_code, verify_log};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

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

#[derive(Subcommand)]
pub enum Command {
    Keygen {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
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
}

pub fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if error.use_stderr() {
                eprintln!("{error}");
                return ExitCode::from(64);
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
    }
}
