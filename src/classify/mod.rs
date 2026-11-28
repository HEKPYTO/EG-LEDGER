use crate::canon::{Canon, canonicalize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Id {
    String(String),
    Number(Number),
    Null,
}

impl Id {
    pub fn text(&self) -> String {
        match self {
            Self::String(value) => value.clone(),
            Self::Number(value) => value.to_string(),
            Self::Null => "null".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestKind {
    Call { id: Id, tool: String, args: Value },
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub outcome: &'static str,
    pub dispatched: bool,
    pub is_error: bool,
    pub error_code: String,
    pub output_sha256: String,
    pub bytes: u64,
}

pub fn parse_request(frame: &[u8]) -> RequestKind {
    let value: Value = match serde_json::from_slice(frame) {
        Ok(value) => value,
        Err(_) => return RequestKind::Other,
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => return RequestKind::Other,
    };
    if object.get("method").and_then(Value::as_str) != Some("tools/call") {
        return RequestKind::Other;
    }
    let Some(id) = object.get("id") else {
        return RequestKind::Other;
    };
    let id = match id {
        Value::String(value) => Id::String(value.clone()),
        Value::Number(value) => Id::Number(value.clone()),
        Value::Null => Id::Null,
        _ => return RequestKind::Other,
    };
    let params = object.get("params").and_then(Value::as_object);
    let Some(tool) = params
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
    else {
        return RequestKind::Other;
    };
    let args = params
        .and_then(|params| params.get("arguments"))
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    RequestKind::Call {
        id,
        tool: tool.into(),
        args,
    }
}

pub fn classify_response(frame: &[u8]) -> Option<Verdict> {
    let value: Value = serde_json::from_slice(frame).ok()?;
    let object = value.as_object()?;
    if object.contains_key("method") {
        return None;
    }
    if let Some(error) = object.get("error") {
        let code = error
            .as_object()
            .and_then(|error| error.get("code"))
            .and_then(Value::as_i64);
        let not_executed = matches!(code, Some(-32700 | -32600 | -32601 | -32602));
        let (output_sha256, bytes) = output_digest(Some(error))?;
        return Some(Verdict {
            outcome: if not_executed {
                "not_executed"
            } else {
                "error"
            },
            dispatched: !not_executed,
            is_error: !not_executed,
            error_code: code.map(|code| code.to_string()).unwrap_or_default(),
            output_sha256,
            bytes,
        });
    }
    if let Some(result) = object.get("result") {
        let is_error = match result.as_object().and_then(|result| result.get("isError")) {
            Some(Value::Bool(value)) => *value,
            Some(_) => true,
            None => false,
        };
        let is_object = result.is_object();
        let (output_sha256, bytes) = output_digest(Some(result))?;
        return Some(if is_object {
            Verdict {
                outcome: if is_error { "error" } else { "ok" },
                dispatched: true,
                is_error,
                error_code: String::new(),
                output_sha256,
                bytes,
            }
        } else {
            Verdict {
                outcome: "error",
                dispatched: true,
                is_error: true,
                error_code: String::new(),
                output_sha256,
                bytes,
            }
        });
    }
    Some(error_verdict())
}

pub fn response_id(frame: &[u8]) -> Option<Id> {
    let value: Value = serde_json::from_slice(frame).ok()?;
    let object = value.as_object()?;
    match object.get("id")? {
        Value::String(value) => Some(Id::String(value.clone())),
        Value::Number(value) => Some(Id::Number(value.clone())),
        Value::Null => Some(Id::Null),
        _ => None,
    }
}

fn output_digest(value: Option<&Value>) -> Option<(String, u64)> {
    let Some(value) = value else {
        return Some((hex::encode(Sha256::digest([])), 0));
    };
    let bytes = serde_json::to_vec(value).ok()?;
    let canonical = canonicalize(&bytes, Canon::Jcs).ok()?;
    Some((
        hex::encode(Sha256::digest(&canonical)),
        canonical.len() as u64,
    ))
}

fn error_verdict() -> Verdict {
    Verdict {
        outcome: "error",
        dispatched: true,
        is_error: true,
        error_code: String::new(),
        output_sha256: hex::encode(Sha256::digest([])),
        bytes: 0,
    }
}

pub fn timeout_verdict() -> Verdict {
    Verdict {
        outcome: "timeout",
        ..error_verdict()
    }
}

pub fn crash_verdict() -> Verdict {
    Verdict {
        outcome: "crash",
        ..error_verdict()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[test]
    fn classifies_ok_and_is_error_results() {
        let ok = classify_response(
            br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":false}}"#,
        )
        .unwrap();
        assert_eq!(ok.outcome, "ok");
        assert!(ok.dispatched);
        assert!(!ok.is_error);
        assert_eq!(ok.error_code, "");

        let failed = classify_response(
            br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true}}"#,
        )
        .unwrap();
        assert_eq!(failed.outcome, "error");
        assert!(failed.dispatched);
        assert!(failed.is_error);
    }

    #[test]
    fn classifies_protocol_errors_as_not_executed() {
        for code in [-32700, -32600, -32601, -32602] {
            let frame = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{{\"code\":{code},\"message\":\"no\"}}}}"
            );
            let verdict = classify_response(frame.as_bytes()).unwrap();
            assert_eq!(verdict.outcome, "not_executed");
            assert!(!verdict.dispatched);
            assert!(!verdict.is_error);
            assert_eq!(verdict.error_code, code.to_string());
        }
    }

    #[test]
    fn unknown_server_error_is_failed_not_success() {
        let verdict = classify_response(
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}"#,
        )
        .unwrap();
        assert_eq!(verdict.outcome, "error");
        assert!(verdict.dispatched);
        assert!(verdict.is_error);
        assert_eq!(verdict.error_code, "-32000");
        assert!(classify_response(b"not json").is_none());
        assert!(classify_response(br#"{"result":"unexpected"}"#).is_some());
    }

    #[test]
    fn non_boolean_is_error_is_never_success() {
        let verdict = classify_response(
            br#"{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":"false"}}"#,
        )
        .unwrap();
        assert_eq!(verdict.outcome, "error");
        assert!(verdict.is_error);
        assert!(verdict.dispatched);
    }

    #[test]
    fn hashes_canonical_result_and_empty_absence() {
        let verdict =
            classify_response(br#"{"jsonrpc":"2.0","id":1,"result":{"b":2,"a":1}}"#).unwrap();
        let canonical = canonicalize(br#"{"a":1,"b":2}"#, Canon::Jcs).unwrap();
        assert_eq!(
            verdict.output_sha256,
            hex::encode(Sha256::digest(&canonical))
        );
        assert_eq!(verdict.bytes, canonical.len() as u64);
        let crash = crash_verdict();
        assert_eq!(crash.output_sha256, hex::encode(Sha256::digest([])));
        assert_eq!(crash.bytes, 0);
        assert_eq!(timeout_verdict().outcome, "timeout");
    }

    #[test]
    fn parses_call_ids_and_other_methods() {
        let call = parse_request(br#"{"jsonrpc":"2.0","id":"7","method":"tools/call","params":{"name":"write_file","arguments":{"path":"a"}}}"#);
        match call {
            RequestKind::Call { id, tool, args } => {
                assert_eq!(id.text(), "7");
                assert_eq!(tool, "write_file");
                assert_eq!(args, json!({"path":"a"}));
            }
            RequestKind::Other => panic!("expected call"),
        }
        let numeric = parse_request(
            br#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"n"}}"#,
        );
        match numeric {
            RequestKind::Call { id, tool, args } => {
                assert_eq!(id.text(), "12");
                assert_eq!(tool, "n");
                assert_eq!(args, json!({}));
            }
            RequestKind::Other => panic!("expected call"),
        }
        let null = parse_request(
            br#"{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"n"}}"#,
        );
        match null {
            RequestKind::Call { id, .. } => assert_eq!(id.text(), "null"),
            RequestKind::Other => panic!("expected call"),
        }
        assert_eq!(
            parse_request(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
            RequestKind::Other
        );
        assert_eq!(
            parse_request(br#"[{"id":1,"method":"tools/call"}]"#),
            RequestKind::Other
        );
        assert_eq!(parse_request(b"garbage"), RequestKind::Other);
    }
    #[test]
    fn server_requests_are_not_responses() {
        let request = br#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"},"result":{"content":[]}}"#;
        assert!(classify_response(request).is_none());
        let mixed = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]},"error":{"code":-32601}}"#;
        let verdict = classify_response(mixed).unwrap();
        assert_eq!(verdict.outcome, "not_executed");
        assert!(!verdict.dispatched);
        assert!(!verdict.is_error);
        assert_eq!(verdict.error_code, "-32601");
    }
}
