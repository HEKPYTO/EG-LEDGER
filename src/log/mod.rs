use crate::canon::Canon;
use crate::key::KeyPair;
use crate::merkle::{MerkleError, TreeHead};
use crate::receipt::{LedgerState, Receipt, ReceiptError, ReceiptInput};
use fs2::FileExt;
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_LINE_BYTES: usize = 1 << 20;
pub const DEFAULT_HEAD_INTERVAL: u64 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogError {
    Io,
    Locked,
    ExistingLog,
    UnsafePermissions,
    FrameTooLarge,
    Receipt(ReceiptError),
    Merkle(MerkleError),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io => f.write_str("log I/O failed"),
            Self::Locked => f.write_str("log is already held by a writer"),
            Self::ExistingLog => f.write_str("log is not empty"),
            Self::UnsafePermissions => f.write_str("log is unsafe to open"),
            Self::FrameTooLarge => f.write_str("log line exceeds size limit"),
            Self::Receipt(error) => error.fmt(f),
            Self::Merkle(error) => error.fmt(f),
        }
    }
}

impl Error for LogError {}

pub struct LogWriter {
    file: File,
    head_path: PathBuf,
    interval: u64,
    count: u64,
    state: LedgerState,
    key: KeyPair,
    head_error: Option<LogError>,
}

impl LogWriter {
    pub fn new(
        log_path: &Path,
        head_path: &Path,
        interval: u64,
        key: KeyPair,
        session: impl Into<String>,
    ) -> Result<Self, LogError> {
        Self::new_with_canon(log_path, head_path, interval, key, session, Canon::Jcs)
    }

    pub fn new_with_canon(
        log_path: &Path,
        head_path: &Path,
        interval: u64,
        key: KeyPair,
        session: impl Into<String>,
        mode: Canon,
    ) -> Result<Self, LogError> {
        if let Ok(metadata) = fs::symlink_metadata(log_path) {
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.mode() & 0o077 != 0
            {
                return Err(LogError::UnsafePermissions);
            }
            if metadata.len() != 0 {
                return Err(LogError::ExistingLog);
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .mode(0o600)
            .open(log_path)
            .map_err(|_| LogError::Io)?;
        let metadata = file.metadata().map_err(|_| LogError::Io)?;
        if metadata.file_type().is_symlink() || metadata.mode() & 0o077 != 0 {
            return Err(LogError::UnsafePermissions);
        }
        if metadata.len() != 0 {
            return Err(LogError::ExistingLog);
        }
        file.try_lock_exclusive().map_err(|_| LogError::Locked)?;
        Ok(Self {
            file,
            head_path: head_path.into(),
            interval,
            count: 0,
            state: LedgerState::new_with_canon(session, mode),
            key,
            head_error: None,
        })
    }

    pub fn append(&mut self, input: ReceiptInput) -> Result<Receipt, LogError> {
        let prepared = self
            .state
            .prepare(input, &self.key)
            .map_err(LogError::Receipt)?;
        let mut line = prepared
            .receipt
            .line_bytes(self.state.mode)
            .map_err(LogError::Receipt)?;
        line.push(b'\n');
        if line.len() > MAX_LINE_BYTES {
            return Err(LogError::FrameTooLarge);
        }
        self.file.write_all(&line).map_err(|_| LogError::Io)?;
        self.state.commit(prepared.commitment);
        self.count += 1;
        if self.interval > 0 && self.count.is_multiple_of(self.interval) {
            let _ = self.write_head();
        }
        Ok(prepared.receipt)
    }

    pub fn write_head(&mut self) -> Result<TreeHead, LogError> {
        let result = self.write_head_inner();
        match &result {
            Ok(_) => self.head_error = None,
            Err(error) => self.head_error = Some(error.clone()),
        }
        result
    }

    fn write_head_inner(&self) -> Result<TreeHead, LogError> {
        self.file.sync_all().map_err(|_| LogError::Io)?;
        let head = TreeHead::sign(
            self.state.seq,
            self.state.root(),
            &self.key.key_id,
            &self.key,
            self.state.mode,
        )
        .map_err(LogError::Merkle)?;
        let bytes = head
            .canonical_bytes(self.state.mode)
            .map_err(LogError::Merkle)?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| LogError::Io)?
            .as_nanos();
        let temporary = self.head_path.with_file_name(format!(
            ".{}.{}.tmp",
            self.head_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("head"),
            stamp
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temporary)
            .map_err(|_| LogError::Io)?;
        let result = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        result.map_err(|_| LogError::Io)?;
        fs::rename(&temporary, &self.head_path).map_err(|_| LogError::Io)?;
        Ok(head)
    }

    pub fn head_error(&self) -> Option<&LogError> {
        self.head_error.as_ref()
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn seq(&self) -> u64 {
        self.state.seq
    }
}

impl Drop for LogWriter {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
