use serde_json::Map;
use serde_json::Number;
use serde_json::Value as JsonValue;
use std::collections::HashSet;
use std::error::Error;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Canon {
    Jcs,
    PyJson,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CanonError {
    InvalidJson,
    InvalidUtf8,
    DepthExceeded,
    DuplicateKey,
    InexactNumber,
    LoneSurrogate,
    NonFiniteNumber,
    TrailingBytes,
    CanonicalizationFailed,
}

impl fmt::Display for CanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidJson => "invalid JSON",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::DepthExceeded => "JSON nesting too deep",
            Self::DuplicateKey => "duplicate object key",
            Self::InexactNumber => "number loses precision in binary64",
            Self::LoneSurrogate => "lone surrogate",
            Self::NonFiniteNumber => "non-finite number",
            Self::TrailingBytes => "trailing bytes",
            Self::CanonicalizationFailed => "canonicalization failed",
        };
        f.write_str(message)
    }
}

impl Error for CanonError {}

struct JsonNumber {
    raw: String,
    float: bool,
}

enum Value {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, CanonError> {
        std::str::from_utf8(bytes).map_err(|_| CanonError::InvalidUtf8)?;
        Ok(Self {
            bytes,
            pos: 0,
            depth: 0,
        })
    }

    fn parse(mut self) -> Result<Value, CanonError> {
        self.whitespace();
        let value = self.value()?;
        self.whitespace();
        if self.pos == self.bytes.len() {
            Ok(value)
        } else {
            Err(CanonError::TrailingBytes)
        }
    }

    fn whitespace(&mut self) {
        while self
            .peek()
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn literal(&mut self, expected: &[u8]) -> Result<(), CanonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(CanonError::InvalidJson)
        }
    }

    fn value(&mut self) -> Result<Value, CanonError> {
        match self.peek().ok_or(CanonError::InvalidJson)? {
            b'n' => {
                self.literal(b"null")?;
                Ok(Value::Null)
            }
            b't' => {
                self.literal(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Ok(Value::Bool(false))
            }
            b'"' => self.string().map(Value::String),
            b'[' => self.container(Self::array),
            b'{' => self.container(Self::object),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(CanonError::InvalidJson),
        }
    }

    fn container(
        &mut self,
        parse: fn(&mut Self) -> Result<Value, CanonError>,
    ) -> Result<Value, CanonError> {
        if self.depth >= MAX_DEPTH {
            return Err(CanonError::DepthExceeded);
        }
        self.depth += 1;
        let value = parse(self);
        self.depth -= 1;
        value
    }

    fn digits(&mut self) -> Result<(), CanonError> {
        if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
            return Err(CanonError::InvalidJson);
        }
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Value, CanonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(CanonError::InvalidJson);
                }
            }
            Some(b'1'..=b'9') => self.digits()?,
            _ => return Err(CanonError::InvalidJson),
        }
        let mut float = false;
        if self.peek() == Some(b'.') {
            float = true;
            self.pos += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.digits()?;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CanonError::InvalidUtf8)?
            .to_owned();
        Ok(Value::Number(JsonNumber { raw, float }))
    }

    fn hex4(&mut self) -> Result<u32, CanonError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = self.bump().ok_or(CanonError::InvalidJson)?;
            let digit = (byte as char).to_digit(16).ok_or(CanonError::InvalidJson)?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String, CanonError> {
        self.bump();
        let mut out = String::new();
        loop {
            let byte = self.bump().ok_or(CanonError::InvalidJson)?;
            match byte {
                b'"' => return Ok(out),
                b'\\' => match self.bump().ok_or(CanonError::InvalidJson)? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let first = self.hex4()?;
                        if (0xD800..=0xDBFF).contains(&first) {
                            if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                return Err(CanonError::LoneSurrogate);
                            }
                            let second = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&second) {
                                return Err(CanonError::LoneSurrogate);
                            }
                            let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                            out.push(char::from_u32(code).ok_or(CanonError::LoneSurrogate)?);
                        } else if (0xDC00..=0xDFFF).contains(&first) {
                            return Err(CanonError::LoneSurrogate);
                        } else {
                            out.push(char::from_u32(first).ok_or(CanonError::InvalidJson)?);
                        }
                    }
                    _ => return Err(CanonError::InvalidJson),
                },
                0x00..=0x1F => return Err(CanonError::InvalidJson),
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] & 0xC0 == 0x80 {
                        self.pos += 1;
                    }
                    let text = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| CanonError::InvalidUtf8)?;
                    out.push_str(text);
                }
            }
        }
    }

    fn array(&mut self) -> Result<Value, CanonError> {
        self.bump();
        self.whitespace();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.whitespace();
            items.push(self.value()?);
            self.whitespace();
            match self.bump() {
                Some(b',') => {}
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err(CanonError::InvalidJson),
            }
        }
    }

    fn object(&mut self) -> Result<Value, CanonError> {
        self.bump();
        self.whitespace();
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(entries));
        }
        loop {
            self.whitespace();
            if self.peek() != Some(b'"') {
                return Err(CanonError::InvalidJson);
            }
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return Err(CanonError::DuplicateKey);
            }
            self.whitespace();
            if self.bump() != Some(b':') {
                return Err(CanonError::InvalidJson);
            }
            self.whitespace();
            let value = self.value()?;
            entries.push((key, value));
            self.whitespace();
            match self.bump() {
                Some(b',') => {}
                Some(b'}') => return Ok(Value::Object(entries)),
                _ => return Err(CanonError::InvalidJson),
            }
        }
    }
}

pub fn canonicalize(input: &[u8], mode: Canon) -> Result<Vec<u8>, CanonError> {
    let value = Parser::new(input)?.parse()?;
    match mode {
        Canon::Jcs => to_jcs(&value),
        Canon::PyJson => {
            let mut out = Vec::with_capacity(input.len());
            write_pyjson(&value, &mut out)?;
            Ok(out)
        }
    }
}

fn to_jcs(value: &Value) -> Result<Vec<u8>, CanonError> {
    let json = to_json(value)?;
    serde_json_canonicalizer::to_vec(&json).map_err(|_| CanonError::CanonicalizationFailed)
}

fn to_json(value: &Value) -> Result<JsonValue, CanonError> {
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(flag) => Ok(JsonValue::Bool(*flag)),
        Value::Number(number) => {
            let float = number
                .raw
                .parse::<f64>()
                .map_err(|_| CanonError::NonFiniteNumber)?;
            if !float.is_finite() {
                return Err(CanonError::NonFiniteNumber);
            }
            if !number.float {
                let canonical = serde_json_canonicalizer::to_string(&float)
                    .map_err(|_| CanonError::CanonicalizationFailed)?;
                let raw = if number.raw == "-0" {
                    "0"
                } else {
                    number.raw.as_str()
                };
                if canonical != raw {
                    return Err(CanonError::InexactNumber);
                }
            }
            Number::from_f64(float)
                .map(JsonValue::Number)
                .ok_or(CanonError::NonFiniteNumber)
        }
        Value::String(text) => Ok(JsonValue::String(text.clone())),
        Value::Array(items) => items
            .iter()
            .map(to_json)
            .collect::<Result<Vec<_>, _>>()
            .map(JsonValue::Array),
        Value::Object(entries) => {
            let mut map = Map::new();
            for (key, value) in entries {
                map.insert(key.clone(), to_json(value)?);
            }
            Ok(JsonValue::Object(map))
        }
    }
}

fn write_pyjson(value: &Value, out: &mut Vec<u8>) -> Result<(), CanonError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => write_pynumber(number, out)?,
        Value::String(text) => write_pystring(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_pyjson(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(entries) => {
            let mut sorted: Vec<_> = entries.iter().collect();
            sorted.sort_by(|left, right| left.0.cmp(&right.0));
            out.push(b'{');
            for (index, (key, value)) in sorted.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_pystring(key, out);
                out.push(b':');
                write_pyjson(value, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_pynumber(number: &JsonNumber, out: &mut Vec<u8>) -> Result<(), CanonError> {
    if !number.float {
        if number.raw == "-0" {
            out.push(b'0');
        } else {
            out.extend_from_slice(number.raw.as_bytes());
        }
        return Ok(());
    }
    let float = number
        .raw
        .parse::<f64>()
        .map_err(|_| CanonError::NonFiniteNumber)?;
    write_pyfloat(float, out)
}

fn push_hex4(out: &mut Vec<u8>, value: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in [12, 8, 4, 0] {
        out.push(HEX[((value >> shift) & 0xF) as usize]);
    }
}

fn push_decimal(out: &mut Vec<u8>, mut value: u32) {
    let mut buffer = [0u8; 10];
    let mut len = 0;
    loop {
        buffer[len] = b'0' + (value % 10) as u8;
        len += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while len > 0 {
        len -= 1;
        out.push(buffer[len]);
    }
}

fn write_pystring(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if c < '\u{0020}' => {
                out.extend_from_slice(b"\\u");
                push_hex4(out, c as u32);
            }
            c if c.is_ascii() && c != '\u{007f}' => out.push(c as u8),
            c if (c as u32) <= 0xFFFF => {
                out.extend_from_slice(b"\\u");
                push_hex4(out, c as u32);
            }
            c => {
                let code = c as u32 - 0x10000;
                out.extend_from_slice(b"\\u");
                push_hex4(out, 0xD800 + (code >> 10));
                out.extend_from_slice(b"\\u");
                push_hex4(out, 0xDC00 + (code & 0x3FF));
            }
        }
    }
    out.push(b'"');
}

fn write_pyfloat(float: f64, out: &mut Vec<u8>) -> Result<(), CanonError> {
    if !float.is_finite() {
        return Err(CanonError::NonFiniteNumber);
    }
    if float == 0.0 {
        if float.is_sign_negative() {
            out.extend_from_slice(b"-0.0");
        } else {
            out.extend_from_slice(b"0.0");
        }
        return Ok(());
    }
    let es = serde_json_canonicalizer::to_string(&float)
        .map_err(|_| CanonError::CanonicalizationFailed)?;
    let (sign, body) = match es.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", es.as_str()),
    };
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(index) => (
            &body[..index],
            body[index + 1..]
                .parse::<i32>()
                .map_err(|_| CanonError::NonFiniteNumber)?,
        ),
        None => (body, 0),
    };
    let (integer, fraction) = match mantissa.find('.') {
        Some(index) => (&mantissa[..index], &mantissa[index + 1..]),
        None => (mantissa, ""),
    };
    let mut digits = String::with_capacity(integer.len() + fraction.len());
    digits.push_str(integer);
    digits.push_str(fraction);
    let leading = digits.bytes().take_while(|byte| *byte == b'0').count();
    let decimal_point = integer.len() as i32 + exponent - leading as i32;
    let significant = digits[leading..].trim_end_matches('0');
    out.extend_from_slice(sign.as_bytes());
    if decimal_point <= -4 || decimal_point > 16 {
        let bytes = significant.as_bytes();
        out.push(bytes[0]);
        if bytes.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&bytes[1..]);
        }
        out.push(b'e');
        let power = decimal_point - 1;
        if power >= 0 {
            out.push(b'+');
        } else {
            out.push(b'-');
        }
        let magnitude = power.unsigned_abs();
        if magnitude < 10 {
            out.push(b'0');
        }
        push_decimal(out, magnitude);
    } else if decimal_point <= 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..-decimal_point {
            out.push(b'0');
        }
        out.extend_from_slice(significant.as_bytes());
    } else if decimal_point as usize >= significant.len() {
        out.extend_from_slice(significant.as_bytes());
        for _ in significant.len()..decimal_point as usize {
            out.push(b'0');
        }
        out.extend_from_slice(b".0");
    } else {
        let split = decimal_point as usize;
        out.extend_from_slice(&significant.as_bytes()[..split]);
        out.push(b'.');
        out.extend_from_slice(&significant.as_bytes()[split..]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(input: &[u8], mode: Canon) -> Vec<u8> {
        canonicalize(input, mode).unwrap()
    }

    #[test]
    fn rejects_duplicate_object_keys() {
        for mode in [Canon::Jcs, Canon::PyJson] {
            assert_eq!(
                canonicalize(br#"{"a":1,"a":2}"#, mode),
                Err(CanonError::DuplicateKey)
            );
            assert_eq!(
                canonicalize(br#"{"a":{"b":1,"b":2}}"#, mode),
                Err(CanonError::DuplicateKey)
            );
        }
    }

    #[test]
    fn rejects_escaped_duplicate_keys() {
        for mode in [Canon::Jcs, Canon::PyJson] {
            assert_eq!(
                canonicalize(br#"{"a":1,"\u0061":2}"#, mode),
                Err(CanonError::DuplicateKey)
            );
        }
    }

    #[test]
    fn sorts_keys_by_utf16_then_codepoint() {
        let input = br#"{"\ue000":1,"\ud800\udc00":2}"#;
        assert_eq!(
            canon(input, Canon::Jcs).as_slice(),
            "{\"\u{10000}\":2,\"\u{e000}\":1}".as_bytes()
        );
        assert_eq!(
            canon(input, Canon::PyJson).as_slice(),
            br#"{"\ue000":1,"\ud800\udc00":2}"#
        );
    }

    #[test]
    fn rejects_nan_and_infinity() {
        let inputs: [&[u8]; 4] = [
            br#"{"n":NaN}"#,
            br#"{"n":Infinity}"#,
            br#"{"n":-Infinity}"#,
            b"1e400",
        ];
        for input in inputs {
            for mode in [Canon::Jcs, Canon::PyJson] {
                assert!(canonicalize(input, mode).is_err());
            }
        }
    }

    #[test]
    fn rejects_lone_surrogates() {
        let inputs: [&[u8]; 4] = [
            br#"{"s":"\ud800"}"#,
            br#"{"s":"\udc00"}"#,
            br#"{"s":"\ud800\u0041"}"#,
            br#"{"s":"\ud800\ud800"}"#,
        ];
        for input in inputs {
            for mode in [Canon::Jcs, Canon::PyJson] {
                assert_eq!(canonicalize(input, mode), Err(CanonError::LoneSurrogate));
            }
        }
    }

    #[test]
    fn rejects_deep_nesting() {
        let mut input = "[".repeat(MAX_DEPTH + 1);
        input.push('0');
        input.push_str(&"]".repeat(MAX_DEPTH + 1));
        for mode in [Canon::Jcs, Canon::PyJson] {
            assert_eq!(
                canonicalize(input.as_bytes(), mode),
                Err(CanonError::DepthExceeded)
            );
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        let inputs: [&[u8]; 3] = [b"{} {}", b"1 2", br#"{"a":1} trailing"#];
        for input in inputs {
            for mode in [Canon::Jcs, Canon::PyJson] {
                assert_eq!(canonicalize(input, mode), Err(CanonError::TrailingBytes));
            }
        }
    }

    #[test]
    fn pyjson_float_formatting() {
        let cases: [(&[u8], &[u8]); 4] = [
            (br#"{"n":1.0}"#, br#"{"n":1.0}"#),
            (br#"{"n":-0.0}"#, br#"{"n":-0.0}"#),
            (br#"{"n":1e20}"#, br#"{"n":1e+20}"#),
            (br#"{"n":1e-7}"#, br#"{"n":1e-07}"#),
        ];
        for (input, expected) in cases {
            assert_eq!(canon(input, Canon::PyJson).as_slice(), expected);
        }
    }

    #[test]
    fn pyjson_sorts_keys() {
        assert_eq!(
            canon(
                "{\"z\":1,\"\u{e9}\":2,\"a\":3,\"\u{1f600}\":4}".as_bytes(),
                Canon::PyJson
            )
            .as_slice(),
            br#"{"a":3,"z":1,"\u00e9":2,"\ud83d\ude00":4}"#
        );
    }

    #[test]
    fn jcs_rejects_out_of_range_numbers() {
        assert_eq!(
            canonicalize(b"1e400", Canon::Jcs),
            Err(CanonError::NonFiniteNumber)
        );
    }

    #[test]
    fn large_integer_diverges() {
        let input = br#"{"n":9007199254740993}"#;
        assert_eq!(
            canonicalize(input, Canon::Jcs),
            Err(CanonError::InexactNumber)
        );
        assert_eq!(canon(input, Canon::PyJson).as_slice(), input);
    }
    #[test]
    fn pyjson_escapes_del() {
        assert_eq!(
            canon(br#"{"s":"\u007f"}"#, Canon::PyJson).as_slice(),
            br#"{"s":"\u007f"}"#
        );
    }
}
