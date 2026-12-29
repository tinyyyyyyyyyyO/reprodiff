//! Semantic JSON comparison.
//!
//! A small recursive-descent JSON parser (no external JSON dependency) builds
//! an order-preserving value tree. Objects are compared as maps, so key order
//! and insignificant whitespace do not count as semantic changes. When the
//! parsed values are equal but the bytes differ, the difference is reported
//! as formatting drift (see [`crate::structured`]).

use crate::common::is_text;
use crate::structured::{compare_structured, Structured};
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, NodeKind, Probe,
};

/// Maximum nesting depth accepted by the JSON parser.
const MAX_JSON_DEPTH: usize = 256;

/// A parsed JSON value. Object entries keep their source order.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// `null`
    Null,
    /// `true` or `false`
    Bool(bool),
    /// A number, stored as its source lexeme.
    Number(String),
    /// A string with escapes decoded.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, in source order.
    Object(Vec<(String, Json)>),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(format!(
                "expected {} at byte {}",
                String::from_utf8_lossy(lit),
                self.i
            ))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.expect(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'"') => self.string().map(Json::String),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.i)),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Json::Object(items));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err(format!("expected object key at byte {}", self.i));
                    }
                    let key = self.string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(format!("expected ':' at byte {}", self.i));
                    }
                    self.i += 1;
                    let v = self.value(depth + 1)?;
                    items.push((key, v));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Object(items));
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.i)),
                    }
                }
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number().map(Json::Number),
            Some(c) => Err(format!("unexpected byte {c:#x} at byte {}", self.i)),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn number(&mut self) -> Result<String, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    self.i += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(format!("invalid fraction at byte {}", self.i));
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(format!("invalid exponent at byte {}", self.i));
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let end = self.i + 4;
        if end > self.s.len() {
            return Err("truncated \\u escape".to_string());
        }
        let mut v = 0u32;
        for &b in &self.s[self.i..end] {
            let d = (b as char)
                .to_digit(16)
                .ok_or_else(|| "invalid \\u escape".to_string())?;
            v = v * 16 + d;
        }
        self.i = end;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(b) = self.peek() else {
                return Err("unterminated string".to_string());
            };
            self.i += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let Some(e) = self.peek() else {
                        return Err("unterminated escape".to_string());
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xd800..0xdc00).contains(&cp) {
                                if self.s[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xdc00..0xe000).contains(&lo) {
                                        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                                    } else {
                                        return Err("invalid low surrogate".to_string());
                                    }
                                } else {
                                    return Err("lone high surrogate".to_string());
                                }
                            }
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid unicode escape".to_string())?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.i)),
                    }
                }
                c if c < 0x20 => return Err("control character in string".to_string()),
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| "invalid UTF-8 in string".to_string())
    }
}

/// Parses a JSON document. The top-level value must be an object or array,
/// which keeps plain numbers and words from being treated as JSON.
pub fn parse_json(bytes: &[u8]) -> Result<Json, String> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut p = Parser { s: bytes, i: 0 };
    p.skip_ws();
    if !matches!(p.peek(), Some(b'{' | b'[')) {
        return Err("JSON document must start with '{' or '['".to_string());
    }
    let v = p.value(0)?;
    p.skip_ws();
    if p.i != bytes.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

/// Cheap check that the content looks like a JSON object or array.
pub fn looks_like_json(bytes: &[u8]) -> bool {
    let b = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let first = b
        .iter()
        .find(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'));
    matches!(first, Some(b'{' | b'[')) && is_text(bytes)
}

/// Compares JSON documents structurally.
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonComparator;

impl Comparator for JsonComparator {
    fn name(&self) -> &'static str {
        "json"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        let l = looks_like_json(left.bytes) && parse_json(left.bytes).is_ok();
        let r = looks_like_json(right.bytes) && parse_json(right.bytes).is_ok();
        if l || r {
            Probe::Strong
        } else {
            Probe::No
        }
    }

    fn compare(
        &self,
        ctx: &mut CompareContext<'_>,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        let lp = parse_json(left.bytes).ok().map(|v| to_structured(&v));
        let rp = parse_json(right.bytes).ok().map(|v| to_structured(&v));
        Ok(compare_structured(ctx, left, right, NodeKind::Json, lp, rp))
    }
}

/// Converts a JSON value into the shared structured representation.
pub fn to_structured(v: &Json) -> Structured {
    match v {
        Json::Null => Structured::Scalar("null".to_string()),
        Json::Bool(b) => Structured::Scalar(b.to_string()),
        Json::Number(n) => Structured::Scalar(n.clone()),
        Json::String(s) => Structured::Scalar(format!("{s:?}")),
        Json::Array(items) => Structured::Array(items.iter().map(to_structured).collect()),
        Json::Object(entries) => Structured::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), to_structured(v)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_values() {
        let v = parse_json(br#"{"a": [1, -2.5e3, true, null, "x\u0041\n"], "b": {}}"#).unwrap();
        let Json::Object(o) = v else { panic!() };
        assert_eq!(o[0].0, "a");
        let Json::Array(a) = &o[0].1 else { panic!() };
        assert_eq!(a[1], Json::Number("-2.5e3".to_string()));
        assert_eq!(a[4], Json::String("xA\n".to_string()));
    }

    #[test]
    fn rejects_invalid() {
        for bad in [
            &b"{"[..],
            b"[1,]",
            b"{\"a\": }",
            b"{} x",
            b"[01]",
            b"\"str\"",
            b"[\"\\u12\"]",
            b"tru",
        ] {
            assert!(
                parse_json(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn deep_nesting_does_not_overflow() {
        let mut s = vec![b'['; 100_000];
        s.extend(std::iter::repeat(b']').take(100_000));
        assert!(parse_json(&s).is_err());
    }

    #[test]
    fn surrogate_pairs() {
        let v = parse_json(br#"["\ud83d\ude00"]"#).unwrap();
        assert_eq!(v, Json::Array(vec![Json::String("\u{1f600}".to_string())]));
    }
}
