use crate::canon::{Canon, canonicalize};
use crate::prose::{Mode, Report};
use serde::Deserialize;
use serde_json::{Value, json};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize)]
pub struct HostInput {
    pub reply: Option<String>,
    pub transcript_path: Option<PathBuf>,
    pub session_id: Option<String>,
    pub log: Option<PathBuf>,
    pub pubkey: Option<PathBuf>,
    pub head: Option<PathBuf>,
    pub mode: Option<Mode>,
    pub max_age_secs: Option<u64>,
    pub flag_undisclosed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookError {
    Io,
    Encoding,
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io => "hook I/O failed",
            Self::Encoding => "hook event encoding failed",
        })
    }
}

impl Error for HookError {}

pub fn parse_host(bytes: &[u8]) -> Result<HostInput, HookError> {
    serde_json::from_slice(bytes).map_err(|_| HookError::Encoding)
}

pub fn last_assistant_text(path: &Path) -> Result<Option<String>, HookError> {
    let raw = fs::read_to_string(path).map_err(|_| HookError::Io)?;
    let mut last = None;
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(line).map_err(|_| HookError::Encoding)?;
        let event_type = event
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let role = event
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if event_type != "assistant" && role != "assistant" {
            continue;
        }
        let text = if let Some(content) = event
            .get("message")
            .and_then(|message| message.get("content"))
        {
            extract_text(content)
        } else if let Some(content) = event.get("content") {
            extract_text(content)
        } else {
            String::new()
        };
        if !text.trim().is_empty() {
            last = Some(text);
        }
    }
    Ok(last)
}

pub fn blocking_decision(report: &Report) -> Result<Vec<u8>, HookError> {
    let decision = json!({
        "decision": "block",
        "reason": report.retry,
    });
    let bytes = serde_json::to_vec(&decision).map_err(|_| HookError::Encoding)?;
    canonicalize(&bytes, Canon::Jcs).map_err(|_| HookError::Encoding)
}

fn extract_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| {
                let kind = part.get("type").and_then(Value::as_str).unwrap_or("text");
                if kind == "text" {
                    part.get("text").and_then(Value::as_str).map(str::to_string)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}
