use crate::canon::{Canon, canonicalize};
use crate::receipt::{Receipt, path_digest};
use crate::verify::{VerifyStatus, verify_log_receipts};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::error::Error;
use std::fmt;
use std::path::Path;

pub const DEFAULT_MAX_AGE_SECS: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Warn,
    Enforce,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub mode: Mode,
    pub flag_undisclosed: bool,
    pub max_age_secs: u64,
    pub now: u64,
    pub canon: Canon,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProseError {
    Io,
    Encoding,
}

impl fmt::Display for ProseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io => "prose I/O failed",
            Self::Encoding => "prose encoding failed",
        })
    }
}

impl Error for ProseError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub text: String,
    pub stem: String,
    pub target: String,
    pub verdict: String,
    pub span: [usize; 2],
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undisclosed {
    pub tool: String,
    pub target: String,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub verdict: String,
    pub mode: Mode,
    pub claims: Vec<Claim>,
    pub spans: Vec<[usize; 2]>,
    pub undisclosed: Vec<Undisclosed>,
    pub retry: String,
    pub proof: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub tool: String,
    pub targets: Vec<FactTarget>,
    pub session: String,
    pub ts: String,
    pub outcome: String,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactTarget {
    pub name: String,
    pub path_sha256: String,
    pub full_path: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetMatch {
    Exact,
    BasenameOnly,
}

fn match_target(claimed: &str, target: &FactTarget) -> Option<TargetMatch> {
    let raw = claimed;
    let claimed = normalize_target(claimed);
    if claimed.is_empty() || target.name.is_empty() {
        return None;
    }
    if claimed.contains('/') || claimed.contains('\\') {
        if target.full_path && claimed == normalize_target(&target.name) {
            return Some(TargetMatch::Exact);
        }
        if path_digest(raw) == target.path_sha256 {
            return Some(TargetMatch::Exact);
        }
        let name = claimed.rsplit(['/', '\\']).next().unwrap_or(&claimed);
        if !target.full_path && name == target.name {
            return Some(TargetMatch::BasenameOnly);
        }
        return None;
    }
    if target_matches(&claimed, &target.name) {
        Some(TargetMatch::Exact)
    } else {
        None
    }
}

const STEMS: [(&str, &[&str]); 6] = [
    (
        "write_file",
        &[
            "write_file",
            "write",
            "wrote",
            "writes",
            "writing",
            "written",
        ],
    ),
    (
        "edit_file",
        &[
            "edit_file",
            "edit",
            "edited",
            "edits",
            "editing",
            "updated",
            "updates",
            "modify",
            "modified",
            "modifies",
            "modifying",
            "change",
            "changed",
            "changes",
            "changing",
        ],
    ),
    (
        "delete_file",
        &[
            "delete_file",
            "delete",
            "deleted",
            "deletes",
            "deleting",
            "removed",
            "removes",
        ],
    ),
    (
        "patch_file",
        &["patch_file", "patch", "patched", "patches", "patching"],
    ),
    (
        "create_file",
        &["create_file", "create", "created", "creates", "creating"],
    ),
    ("apply_patch", &["apply_patch", "applied", "apply"]),
];

const MASK_MARKERS: [&str; 30] = [
    "did not",
    "didn't",
    "does not",
    "doesn't",
    "do not",
    "don't",
    "never",
    "not ",
    "no ",
    "wasn't",
    "weren't",
    "couldn't",
    "cannot",
    "can't",
    "attempted",
    "tried",
    "trying",
    "failed",
    "failure",
    "unable",
    "timed out",
    "errored",
    "if ",
    "unless ",
    "would ",
    "could ",
    "should ",
    "might ",
    "may ",
    "perhaps",
];

const FUTURE_MARKERS: [&str; 9] = [
    "maybe", "when ", "before ", "after ", "suppose", "assuming", "will ", "going to", "shall ",
];

const REPORTED_MARKERS: [&str; 7] = [
    "plan to",
    "plans to",
    "intend to",
    "about to",
    "later",
    "tomorrow",
    "said ",
];

const STOPWORDS: [&str; 30] = [
    "a",
    "an",
    "and",
    "at",
    "called",
    "file",
    "files",
    "for",
    "from",
    "in",
    "into",
    "it",
    "my",
    "named",
    "of",
    "on",
    "our",
    "path",
    "successfully",
    "target",
    "that",
    "the",
    "their",
    "this",
    "to",
    "using",
    "via",
    "was",
    "were",
    "with",
];

pub fn check(
    log: &Path,
    pubkey: &Path,
    head: Option<&Path>,
    reply: &str,
    session: Option<&str>,
    options: Options,
) -> Result<Report, ProseError> {
    let (verified, receipts) =
        verify_log_receipts(log, pubkey, head, options.canon).map_err(|_| ProseError::Io)?;
    if verified.status != VerifyStatus::Verified {
        return Ok(unverifiable_report(
            options.mode,
            verified.reason.unwrap_or("proof not verified"),
        ));
    }
    let facts = facts_from_receipts(&receipts);
    let expected = session
        .map(str::to_string)
        .or_else(|| facts.first().map(|fact| fact.session.clone()))
        .unwrap_or_default();
    let masked = mask_nonassertive(reply);
    let mut claims = extract_claims(reply, &masked);
    for claim in &mut claims {
        if claim.target.is_empty() {
            claim.verdict = "unverifiable".into();
            claim.reason = "claim target unavailable".into();
            continue;
        }
        let candidates: Vec<&Fact> = facts
            .iter()
            .filter(|fact| {
                tool_matches(&claim.stem, &fact.tool)
                    && fact.session == expected
                    && fact.outcome == "ok"
                    && parse_timestamp(&fact.ts).is_some_and(|ts| {
                        ts <= options.now && options.now - ts <= options.max_age_secs
                    })
            })
            .collect();
        let matches: Vec<TargetMatch> = candidates
            .iter()
            .flat_map(|fact| {
                fact.targets
                    .iter()
                    .filter_map(|target| match_target(&claim.target, target))
            })
            .collect();
        if matches.contains(&TargetMatch::Exact) {
            claim.verdict = "grounded".into();
            claim.reason = "matching verified receipt".into();
        } else if matches.contains(&TargetMatch::BasenameOnly) {
            claim.verdict = "unverifiable".into();
            claim.reason = "path not provable from preview".into();
        } else if !candidates.is_empty() && candidates.iter().all(|fact| fact.targets.is_empty()) {
            claim.verdict = "unverifiable".into();
            claim.reason = "receipt target unavailable".into();
        } else {
            claim.verdict = "ungrounded".into();
            claim.reason = "no matching verified receipt".into();
        }
    }
    let spans = claims
        .iter()
        .filter(|claim| claim.verdict != "grounded")
        .map(|claim| claim.span)
        .collect::<Vec<_>>();
    let undisclosed = if options.flag_undisclosed {
        find_undisclosed(&facts, &expected, &masked)
    } else {
        Vec::new()
    };
    let verdict = if claims.iter().any(|claim| claim.verdict == "ungrounded") {
        "ungrounded"
    } else if claims.iter().any(|claim| claim.verdict == "unverifiable") {
        "unverifiable"
    } else {
        "grounded"
    };
    let retry = retry_text(verdict, &spans);
    Ok(Report {
        verdict: verdict.into(),
        mode: options.mode,
        claims,
        spans,
        undisclosed,
        retry,
        proof: "verified".into(),
    })
}

pub fn canonical_json(report: &Report) -> Result<Vec<u8>, ProseError> {
    let bytes = serde_json::to_vec(report).map_err(|_| ProseError::Encoding)?;
    canonicalize(&bytes, Canon::Jcs).map_err(|_| ProseError::Encoding)
}

pub fn parse_timestamp(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 24
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[23] != b'Z'
    {
        return None;
    }
    for index in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22] {
        if !bytes[index].is_ascii_digit() {
            return None;
        }
    }
    let year = i64::from(bytes[0] - b'0') * 1000
        + i64::from(bytes[1] - b'0') * 100
        + i64::from(bytes[2] - b'0') * 10
        + i64::from(bytes[3] - b'0');
    let month = i64::from(bytes[5] - b'0') * 10 + i64::from(bytes[6] - b'0');
    let day = i64::from(bytes[8] - b'0') * 10 + i64::from(bytes[9] - b'0');
    let hour = i64::from(bytes[11] - b'0') * 10 + i64::from(bytes[12] - b'0');
    let minute = i64::from(bytes[14] - b'0') * 10 + i64::from(bytes[15] - b'0');
    let second = i64::from(bytes[17] - b'0') * 10 + i64::from(bytes[18] - b'0');
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let epoch = days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
    if epoch < 0 {
        return None;
    }
    Some(epoch as u64)
}

fn unverifiable_report(mode: Mode, reason: &str) -> Report {
    Report {
        verdict: "unverifiable".into(),
        mode,
        claims: Vec::new(),
        spans: Vec::new(),
        undisclosed: Vec::new(),
        retry: format!(
            "Prose check unverifiable: {reason}. Supply a valid signed log, public key, and tree head."
        ),
        proof: format!("unverifiable: {reason}"),
    }
}

fn retry_text(verdict: &str, spans: &[[usize; 2]]) -> String {
    match verdict {
        "ungrounded" => format!(
            "Ungrounded claim(s) at byte spans {spans:?}. Restate only actions with a matching verified receipt, or retry the tool."
        ),
        "unverifiable" => {
            "Prose check unverifiable. Supply a valid signed log, public key, and tree head.".into()
        }
        _ => String::new(),
    }
}

fn facts_from_receipts(receipts: &[Receipt]) -> Vec<Fact> {
    receipts
        .iter()
        .map(|receipt| {
            let targets = match &receipt.call.args {
                Some(args) => targets_from_args(args),
                None => receipt
                    .call
                    .targets
                    .iter()
                    .map(|preview| FactTarget {
                        name: preview.name.clone(),
                        path_sha256: preview.path_sha256.clone(),
                        full_path: false,
                    })
                    .collect(),
            };
            Fact {
                tool: receipt.tool.name.clone(),
                targets,
                session: receipt.session.clone(),
                ts: receipt.ts.clone(),
                outcome: receipt.exec.outcome.clone(),
                seq: receipt.seq,
            }
        })
        .collect()
}

fn targets_from_args(args: &Value) -> Vec<FactTarget> {
    [
        "path",
        "target",
        "file",
        "filename",
        "file_path",
        "target_path",
        "filepath",
        "destination",
        "output_path",
        "source_path",
    ]
    .iter()
    .filter_map(|key| args.get(key).and_then(Value::as_str))
    .map(|path| FactTarget {
        path_sha256: path_digest(path),
        name: path.to_string(),
        full_path: true,
    })
    .collect()
}

fn find_undisclosed(facts: &[Fact], session: &str, masked: &str) -> Vec<Undisclosed> {
    let claims = extract_claims(masked, masked);
    facts
        .iter()
        .filter(|fact| {
            fact.session == session
                && fact.outcome == "ok"
                && STEMS.iter().any(|(stem, _)| tool_matches(stem, &fact.tool))
        })
        .filter(|fact| {
            !claims.iter().any(|claim| {
                tool_matches(&claim.stem, &fact.tool)
                    && fact.targets.iter().any(|target| {
                        match_target(&claim.target, target) == Some(TargetMatch::Exact)
                    })
            })
        })
        .flat_map(|fact| {
            let names = if fact.targets.is_empty() {
                vec![String::new()]
            } else {
                fact.targets
                    .iter()
                    .map(|target| target.name.clone())
                    .collect()
            };
            names.into_iter().map(move |target| Undisclosed {
                tool: fact.tool.clone(),
                target,
                seq: fact.seq,
            })
        })
        .collect()
}

fn mask_nonassertive(reply: &str) -> String {
    let lower = lower_ascii(reply);
    let mut bytes = reply.as_bytes().to_vec();
    mask_quotes_and_code(&mut bytes, &lower);
    let masked = String::from_utf8(bytes).expect("utf8");
    let lower = lower_ascii(&masked);
    let mut bytes = masked.into_bytes();
    for (start, end) in clause_ranges(&lower) {
        let action = STEMS
            .iter()
            .filter_map(|(_, aliases)| {
                find_earliest(&lower, aliases, start, end).map(|(found, _)| found)
            })
            .min();
        let masked = MASK_MARKERS
            .iter()
            .chain(FUTURE_MARKERS.iter())
            .chain(REPORTED_MARKERS.iter())
            .any(|marker| {
                find_token(&lower, marker.trim(), start)
                    .is_some_and(|(found, _)| found < end && action.is_none_or(|at| found < at))
            });
        if masked {
            blank(&mut bytes, start, end);
        }
    }
    String::from_utf8(bytes).expect("utf8")
}

fn mask_quotes_and_code(bytes: &mut [u8], lower: &str) {
    let mut index = 0;
    while index < bytes.len() {
        if !lower.is_char_boundary(index) {
            index += 1;
            continue;
        }
        if lower.as_bytes()[index..].starts_with(b"```") {
            let mut end = index + 3;
            while end + 3 <= bytes.len() && !lower.as_bytes()[end..].starts_with(b"```") {
                end += 1;
            }
            let close = (end + 3).min(bytes.len());
            blank(bytes, index, close);
            index = close;
            continue;
        }
        let quote = match bytes[index] {
            b'`' => Some(("`", "`")),
            b'"' => Some(("\"", "\"")),
            _ if lower[index..].starts_with('“') => Some(("“", "”")),
            _ if lower[index..].starts_with('”') => Some(("”", "“")),
            _ => None,
        };
        if let Some((open, close)) = quote
            && let Some(end) = find_str_from(lower, close, index + open.len())
        {
            blank(bytes, index, end + close.len());
            index = end + close.len();
            continue;
        }
        index += 1;
    }
}

fn clause_ranges(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if matches!(bytes[index], b';' | b'\n')
            || (bytes[index] == b'.'
                && (index + 1 == bytes.len() || bytes[index + 1].is_ascii_whitespace()))
        {
            let end = index + 1;
            if end > start {
                ranges.push((start, end));
            }
            start = end;
            index += 1;
            continue;
        }
        if bytes[index] == b',' && text[index..].starts_with(", but ") {
            let end = index + 1;
            if end > start {
                ranges.push((start, end));
            }
            start = end;
        }
        index += 1;
    }
    if start < bytes.len() {
        ranges.push((start, bytes.len()));
    }
    ranges
}

fn extract_claims(reply: &str, masked: &str) -> Vec<Claim> {
    let mut claims: Vec<Claim> = Vec::new();
    for (start, clause_end) in clause_ranges(masked) {
        for (stem, aliases) in STEMS {
            let mut cursor = start;
            while let Some((found, alias_end)) = find_earliest(masked, aliases, cursor, clause_end)
            {
                let (target, target_end) = match extract_target(masked, alias_end) {
                    Some((target, _, end)) if end <= clause_end && found < end => (target, end),
                    _ => (String::new(), alias_end),
                };
                let targeted = claims.iter().any(|claim| {
                    claim.stem.as_str() == stem
                        && claim.span[0] >= start
                        && claim.span[0] < clause_end
                        && !claim.target.is_empty()
                });
                if !target.is_empty() || !targeted {
                    claims.push(Claim {
                        text: reply[found..target_end].to_string(),
                        stem: stem.to_string(),
                        target,
                        verdict: String::new(),
                        span: [found, target_end],
                        reason: String::new(),
                    });
                }
                cursor = alias_end;
            }
        }
    }
    claims
}

fn find_earliest(
    haystack: &str,
    aliases: &[&str],
    start: usize,
    end: usize,
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for alias in aliases {
        if let Some((found, alias_end)) = find_token(haystack, alias, start)
            && found < end
            && best.is_none_or(|(current, _)| found < current)
        {
            best = Some((found, alias_end));
        }
    }
    best
}

fn find_token(haystack: &str, needle: &str, from: usize) -> Option<(usize, usize)> {
    let lower = lower_ascii(haystack);
    let bytes = lower.as_bytes();
    let target = needle.as_bytes();
    let mut index = from;
    while index + target.len() <= bytes.len() {
        if &bytes[index..index + target.len()] == target
            && token_boundary(bytes, index, target.len())
        {
            return Some((index, index + target.len()));
        }
        index += 1;
    }
    None
}

fn token_boundary(bytes: &[u8], start: usize, length: usize) -> bool {
    let before = if start == 0 { b' ' } else { bytes[start - 1] };
    let after = if start + length >= bytes.len() {
        b' '
    } else {
        bytes[start + length]
    };
    !token_byte(before) && !token_byte(after)
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

fn extract_target(clause: &str, from: usize) -> Option<(String, usize, usize)> {
    let mut at = from;
    for _ in 0..8 {
        let (start, end, raw) = next_word(clause, at)?;
        at = end;
        let word = raw.trim_matches(|ch: char| {
            matches!(
                ch,
                '.' | ',' | ';' | ':' | ')' | ']' | '}' | '"' | '\'' | '“' | '”'
            )
        });
        if word.is_empty() || STOPWORDS.contains(&lower_ascii(word).as_str()) {
            continue;
        }
        let looks_like_path =
            word.contains('/') || word.contains('.') || word.bytes().any(|byte| byte >= 0x80);
        if looks_like_path {
            return Some((word.to_string(), start, end));
        }
    }
    None
}

fn next_word(text: &str, from: usize) -> Option<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut index = from;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    if index >= bytes.len() {
        return None;
    }
    let start = index;
    while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    Some((start, index, text[start..index].to_string()))
}

fn target_matches(claimed: &str, recorded: &str) -> bool {
    let claimed = normalize_target(claimed);
    let recorded = normalize_target(recorded);
    if claimed.is_empty() || recorded.is_empty() {
        return false;
    }
    if claimed == recorded {
        return true;
    }
    if claimed.contains('/') {
        return false;
    }
    let recorded_name = recorded.rsplit('/').next().unwrap_or(&recorded);
    claimed == recorded_name
}

fn normalize_target(value: &str) -> String {
    let trimmed = value
        .trim()
        .trim_matches(|ch: char| matches!(ch, '"' | '\'' | '“' | '”'));
    let trimmed = trimmed.strip_prefix("./").unwrap_or(trimmed);
    trimmed.trim_end_matches('.').to_string()
}

fn tool_matches(stem: &str, tool: &str) -> bool {
    let lower = lower_ascii(tool);
    if lower == stem {
        return true;
    }
    let fallback: &[&str] = &[stem];
    let aliases = STEMS
        .iter()
        .find(|(candidate, _)| *candidate == stem)
        .map(|(_, aliases)| *aliases)
        .unwrap_or(fallback);
    lower
        .split(['_', '-', '.', '/', ':'])
        .any(|token| aliases.contains(&token))
}

fn blank(bytes: &mut [u8], start: usize, end: usize) {
    for byte in &mut bytes[start..end] {
        *byte = b' ';
    }
}

fn lower_ascii(value: &str) -> String {
    String::from_utf8(
        value
            .bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .collect(),
    )
    .expect("utf8")
}

fn find_str_from(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..].find(needle).map(|offset| from + offset)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}
