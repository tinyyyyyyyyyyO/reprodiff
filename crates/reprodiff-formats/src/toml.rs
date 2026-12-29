//! Semantic TOML comparison using the `toml` crate with source key order
//! preserved.

use crate::common::is_text;
use crate::json::{looks_like_json, parse_json};
use crate::structured::{compare_structured, Structured};
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, NodeKind, Probe,
};

/// Parses TOML text into the shared structured representation.
pub fn parse_toml(bytes: &[u8]) -> Option<Structured> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let value: toml::Value = text.parse().ok()?;
    Some(convert(&value))
}

fn convert(v: &toml::Value) -> Structured {
    match v {
        toml::Value::String(s) => Structured::Scalar(format!("{s:?}")),
        toml::Value::Integer(i) => Structured::Scalar(i.to_string()),
        toml::Value::Float(f) => Structured::Scalar(format!("{f:?}")),
        toml::Value::Boolean(b) => Structured::Scalar(b.to_string()),
        toml::Value::Datetime(d) => Structured::Scalar(d.to_string()),
        toml::Value::Array(items) => Structured::Array(items.iter().map(convert).collect()),
        toml::Value::Table(t) => {
            Structured::Object(t.iter().map(|(k, v)| (k.clone(), convert(v))).collect())
        }
    }
}

fn has_toml_extension(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".toml") || p.ends_with(".tml")
}

/// Heuristic: TOML documents assign keys with `=` or open `[tables]`.
fn looks_like_toml(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.lines().any(|line| {
        let l = line.trim_start();
        if l.starts_with('#') || l.is_empty() {
            return false;
        }
        if l.starts_with('[') {
            return l.contains(']');
        }
        match l.find('=') {
            Some(i) if i > 0 => {
                let key = l[..i].trim();
                !key.is_empty()
                    && key.chars().all(|c| {
                        c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '"' | '\'' | ' ')
                    })
            }
            _ => false,
        }
    })
}

fn is_toml(a: &Artifact<'_>) -> bool {
    if !is_text(a.bytes) || a.bytes.iter().all(u8::is_ascii_whitespace) {
        return false;
    }
    if looks_like_json(a.bytes) && parse_json(a.bytes).is_ok() {
        return false;
    }
    (has_toml_extension(a.path) || looks_like_toml(a.bytes)) && parse_toml(a.bytes).is_some()
}

/// Compares TOML documents structurally.
#[derive(Debug, Default, Clone, Copy)]
pub struct TomlComparator;

impl Comparator for TomlComparator {
    fn name(&self) -> &'static str {
        "toml"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_toml(left) || is_toml(right) {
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
        Ok(compare_structured(
            ctx,
            left,
            right,
            NodeKind::Toml,
            parse_toml(left.bytes),
            parse_toml(right.bytes),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn art<'a>(path: &'a str, bytes: &'a [u8]) -> Artifact<'a> {
        Artifact {
            path,
            bytes,
            mode: None,
        }
    }

    #[test]
    fn parses_and_preserves_order() {
        let v = parse_toml(b"z = 1\na = 'x'\n[t]\nb = [1, 2]\n").unwrap();
        let Structured::Object(o) = v else { panic!() };
        assert_eq!(o[0].0, "z");
        assert_eq!(o[1].0, "a");
    }

    #[test]
    fn probe_rules() {
        let a = art("x.txt", b"name = \"a\"\n");
        assert_eq!(TomlComparator.probe(&a, &a), Probe::Strong);
        let j = art("x.json", b"{\"a\": 1}");
        assert_eq!(TomlComparator.probe(&j, &j), Probe::No);
        let plain = art("x.txt", b"hello world\nsecond line\n");
        assert_eq!(TomlComparator.probe(&plain, &plain), Probe::No);
        let bad = art("x.toml", b"= = =\n");
        assert_eq!(TomlComparator.probe(&bad, &bad), Probe::No);
        let named = art("Cargo.toml", b"\n");
        assert_eq!(TomlComparator.probe(&named, &named), Probe::No);
    }
}
