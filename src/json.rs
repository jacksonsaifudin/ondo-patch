//! Strict, bounded JSON parsing and deterministic serialization.
//!
//! Deliberately stricter than general-purpose JSON:
//! - duplicate object keys are rejected at every depth;
//! - nesting, node count, string length, and container size are bounded;
//! - bidirectional-text and other invisible formatting controls are
//!   rejected inside strings, so a value cannot visually impersonate
//!   another value;
//! - numbers keep their exact source text, so amount comparisons never
//!   pass through binary floating point.
//!
//! Error messages never echo input bytes: a rejected document may carry
//! secrets, and diagnostics must not leak them into logs.

use std::cmp::Ordering;
use std::fmt;

pub const MAX_DEPTH: usize = 32;
pub const MAX_NODES: usize = 10_000;
pub const MAX_STRING_BYTES: usize = 8_192;
pub const MAX_CONTAINER_ITEMS: usize = 1_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Exact source text of a JSON number.
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Vec<(String, Value)>> {
        match self {
            Value::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_scalar(&self) -> bool {
        matches!(
            self,
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
        )
    }

    /// Short type name used in diagnostics. Never includes the value.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Error {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

fn err(code: &'static str, message: &str) -> Error {
    Error::new(code, message.to_string())
}

/// True for invisible formatting controls that can make one string look
/// like another on screen (bidi overrides/isolates, directional marks,
/// zero-width characters, byte-order mark).
pub fn has_invisible_controls(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0100}'..='\u{e01ef}'
            | '\u{e0000}'..='\u{e007f}')
            || (c.is_control() && c != '\n' && c != '\t')
    })
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

pub fn parse(input: &str) -> Result<Value, Error> {
    if input.starts_with('\u{feff}') {
        return Err(err("malformed_json", "byte-order mark is not accepted"));
    }
    let mut parser = Parser {
        text: input,
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(err("malformed_json", "trailing data after document"));
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), Error> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(err("malformed_json", "unexpected character"))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(err("input_too_deep", "document nesting exceeds the limit"));
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(err("input_too_large", "document has too many values"));
        }
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(Value::String(self.parse_string()?)),
            Some(b't') => self.parse_literal("true", Value::Bool(true)),
            Some(b'f') => self.parse_literal("false", Value::Bool(false)),
            Some(b'n') => self.parse_literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(err("malformed_json", "unexpected character")),
        }
    }

    fn parse_literal(&mut self, literal: &str, value: Value) -> Result<Value, Error> {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(err("malformed_json", "invalid literal"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, Error> {
        self.expect(b'{')?;
        let mut entries: Vec<(String, Value)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(err("malformed_json", "object key must be a string"));
            }
            let key = self.parse_string()?;
            if entries.iter().any(|(k, _)| *k == key) {
                return Err(err("duplicate_key", "duplicate object key is not accepted"));
            }
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
            if entries.len() > MAX_CONTAINER_ITEMS {
                return Err(err("input_too_large", "object has too many entries"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(entries));
                }
                _ => return Err(err("malformed_json", "expected ',' or '}' in object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, Error> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            items.push(value);
            if items.len() > MAX_CONTAINER_ITEMS {
                return Err(err("input_too_large", "array has too many items"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(err("malformed_json", "expected ',' or ']' in array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, Error> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| err("malformed_json", "unterminated string"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| err("malformed_json", "unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xd800..0xdc00).contains(&unit) {
                                // High surrogate: a low surrogate must follow.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if !(0xdc00..0xe000).contains(&low) {
                                        return Err(err(
                                            "malformed_json",
                                            "invalid surrogate pair in string escape",
                                        ));
                                    }
                                    let scalar = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                                    out.push(char::from_u32(scalar).ok_or_else(|| {
                                        err("malformed_json", "invalid unicode escape")
                                    })?);
                                } else {
                                    return Err(err(
                                        "malformed_json",
                                        "lone surrogate in string escape",
                                    ));
                                }
                            } else if (0xdc00..0xe000).contains(&unit) {
                                return Err(err(
                                    "malformed_json",
                                    "lone surrogate in string escape",
                                ));
                            } else {
                                out.push(char::from_u32(unit).ok_or_else(|| {
                                    err("malformed_json", "invalid unicode escape")
                                })?);
                            }
                        }
                        _ => return Err(err("malformed_json", "invalid string escape")),
                    }
                }
                0x00..=0x1f => {
                    return Err(err(
                        "malformed_json",
                        "unescaped control character in string",
                    ));
                }
                _ => {
                    // Copy one UTF-8 scalar. The input is a &str, so the
                    // bytes are already known to be valid UTF-8.
                    let ch = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| err("malformed_json", "unterminated string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            if out.len() > MAX_STRING_BYTES {
                return Err(err("input_too_large", "string exceeds the length limit"));
            }
        }
        if has_invisible_controls(&out) {
            return Err(err(
                "invisible_characters",
                "string contains invisible formatting characters",
            ));
        }
        Ok(out)
    }

    fn parse_hex4(&mut self) -> Result<u32, Error> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let byte = self
                .peek()
                .ok_or_else(|| err("malformed_json", "truncated unicode escape"))?;
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(err("malformed_json", "invalid unicode escape")),
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(err("malformed_json", "invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(err("malformed_json", "invalid number fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(err("malformed_json", "invalid number exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if self.pos - start > 64 {
            return Err(err("input_too_large", "number exceeds the length limit"));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| err("malformed_json", "invalid number"))?
            .to_string();
        Ok(Value::Number(text))
    }
}

/// Exact decimal comparison of two JSON number texts, without floating
/// point. Returns `None` only for text that is not a valid JSON number
/// (which the parser already prevents).
pub fn compare_numbers(a: &str, b: &str) -> Option<Ordering> {
    let (sign_a, digits_a, exp_a) = normalize_decimal(a)?;
    let (sign_b, digits_b, exp_b) = normalize_decimal(b)?;
    if sign_a != sign_b {
        return Some(sign_a.cmp(&sign_b));
    }
    if sign_a == 0 {
        return Some(Ordering::Equal);
    }
    // Compare magnitude: first by the position of the decimal point,
    // then digit by digit.
    let magnitude = {
        let point_a = exp_a + digits_a.len() as i64;
        let point_b = exp_b + digits_b.len() as i64;
        if point_a != point_b {
            point_a.cmp(&point_b)
        } else {
            let len = digits_a.len().max(digits_b.len());
            let mut result = Ordering::Equal;
            for i in 0..len {
                let da = digits_a.as_bytes().get(i).copied().unwrap_or(b'0');
                let db = digits_b.as_bytes().get(i).copied().unwrap_or(b'0');
                if da != db {
                    result = da.cmp(&db);
                    break;
                }
            }
            result
        }
    };
    Some(if sign_a < 0 {
        magnitude.reverse()
    } else {
        magnitude
    })
}

/// Returns (sign, significant digits without leading/trailing zeros,
/// base-10 exponent of the last digit).
fn normalize_decimal(text: &str) -> Option<(i32, String, i64)> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let (mantissa, exp_text) = match rest.find(['e', 'E']) {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };
    // Zero is zero at any exponent: 0e10001 must not become
    // "uncomparable" and block a call that is plainly in range.
    if mantissa.bytes().all(|b| b == b'0' || b == b'.') && mantissa.bytes().any(|b| b == b'0') {
        return Some((0, String::new(), 0));
    }
    let exp_part = match exp_text {
        Some(text) => text.parse::<i64>().ok()?,
        None => 0,
    };
    // `abs()` overflows on i64::MIN, so compare against a range.
    if !(-10_000..=10_000).contains(&exp_part) {
        return None;
    }
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], &mantissa[idx + 1..]),
        None => (mantissa, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let mut exponent = exp_part - frac_part.len() as i64;
    let trimmed = digits.trim_start_matches('0');
    let leading_zeros = digits.len() - trimmed.len();
    let mut digits = trimmed.to_string();
    while digits.ends_with('0') {
        digits.pop();
        exponent += 1;
    }
    let _ = leading_zeros;
    if digits.is_empty() {
        return Some((0, String::new(), 0));
    }
    Some((if negative { -1 } else { 1 }, digits, exponent))
}

/// Canonical text for a JSON number: 100, 100.0, and 1e2 are the
/// same value and must hash the same; -0 and 0 likewise. Numbers
/// outside the comparable exponent range keep their source text.
pub fn canonical_number(text: &str) -> String {
    match normalize_decimal(text) {
        Some((0, _, _)) => "0".to_string(),
        Some((sign, digits, exponent)) => {
            let point = exponent + digits.len() as i64 - 1;
            let mut out = String::new();
            if sign < 0 {
                out.push('-');
            }
            out.push_str(&digits[..1]);
            if digits.len() > 1 {
                out.push('.');
                out.push_str(&digits[1..]);
            }
            out.push('e');
            out.push_str(&point.to_string());
            out
        }
        None => text.to_string(),
    }
}

pub fn escape_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Deterministic pretty serialization: object keys keep insertion order,
/// two-space indent, trailing newline added by callers that write files.
pub fn to_pretty(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, 0, true, &mut out);
    out
}

pub fn to_compact(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, 0, false, &mut out);
    out
}

fn write_value(value: &Value, indent: usize, pretty: bool, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(n),
        Value::String(s) => escape_string(s, out),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(indent + 1));
                }
                write_value(item, indent + 1, pretty, out);
            }
            if pretty {
                out.push('\n');
                out.push_str(&"  ".repeat(indent));
            }
            out.push(']');
        }
        Value::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (key, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(indent + 1));
                }
                escape_string(key, out);
                out.push(':');
                if pretty {
                    out.push(' ');
                }
                write_value(val, indent + 1, pretty, out);
            }
            if pretty {
                out.push('\n');
                out.push_str(&"  ".repeat(indent));
            }
            out.push('}');
        }
    }
}
