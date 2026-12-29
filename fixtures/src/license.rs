//! License gate implementing the ADR 0001 allow-list.
//!
//! Reads `cargo metadata` JSON (produced by the caller) and evaluates each
//! package's SPDX license expression:
//! - OR: compatible if any option is allowed;
//! - AND: compatible if every operand is allowed;
//! - `X WITH exception`: allowed only if the full `X WITH exception` string
//!   is on the allow-list;
//! - the legacy `/` separator is treated as OR;
//! - missing or unparsable expressions fail as unknown.

/// Licenses allowed by ADR 0001.
pub const ALLOWED: [&str; 13] = [
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Zlib",
    "ISC",
    "CC0-1.0",
    "MIT-0",
    "0BSD",
    "Unlicense",
    "Unicode-3.0",
    "BSL-1.0",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    License(String),
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
}

fn tokenize(expr: &str) -> Vec<String> {
    let mut s = String::new();
    for c in expr.chars() {
        if c == '(' || c == ')' {
            s.push(' ');
            s.push(c);
            s.push(' ');
        } else if c == '/' {
            s.push_str(" OR ");
        } else {
            s.push(c);
        }
    }
    s.split_whitespace().map(str::to_string).collect()
}

struct Parser {
    toks: Vec<String>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut left = self.parse_and()?;
        while self.peek() == Some("OR") {
            self.pos += 1;
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<Expr> {
        let mut left = self.parse_atom()?;
        while self.peek() == Some("AND") {
            self.pos += 1;
            let right = self.parse_atom()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn parse_atom(&mut self) -> Option<Expr> {
        match self.peek()? {
            "(" => {
                self.pos += 1;
                let e = self.parse_or()?;
                if self.peek()? != ")" {
                    return None;
                }
                self.pos += 1;
                Some(e)
            }
            "OR" | "AND" | ")" | "WITH" => None,
            id => {
                let mut name = id.to_string();
                self.pos += 1;
                if self.peek() == Some("WITH") {
                    self.pos += 1;
                    let exc = self.peek()?;
                    if matches!(exc, "OR" | "AND" | "(" | ")") {
                        return None;
                    }
                    name.push_str(" WITH ");
                    name.push_str(exc);
                    self.pos += 1;
                }
                Some(Expr::License(name))
            }
        }
    }
}

fn parse(expr: &str) -> Option<Expr> {
    let mut p = Parser {
        toks: tokenize(expr),
        pos: 0,
    };
    let e = p.parse_or()?;
    if p.pos == p.toks.len() {
        Some(e)
    } else {
        None
    }
}

fn eval(e: &Expr) -> bool {
    match e {
        Expr::License(name) => ALLOWED.contains(&name.as_str()),
        Expr::Or(a, b) => eval(a) || eval(b),
        Expr::And(a, b) => eval(a) && eval(b),
    }
}

/// True if the SPDX expression is compatible with the allow-list.
pub fn expression_allowed(expr: &str) -> bool {
    match parse(expr) {
        Some(e) => eval(&e),
        None => false,
    }
}

/// One package and its license verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageLicense {
    pub name: String,
    pub version: String,
    pub license: Option<String>,
    pub allowed: bool,
    pub workspace_member: bool,
}

/// Minimal JSON value parser, enough for `cargo metadata`.
#[derive(Clone, Debug)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.ws();
        match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut kv = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Some(Json::Obj(kv));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let v = self.value()?;
                    kv.push((k, v));
                    self.ws();
                    match self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(Json::Obj(kv));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Some(Json::Arr(a));
                }
                loop {
                    a.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(Json::Arr(a));
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(Json::Str),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).ok()?;
                s.parse().ok().map(Json::Num)
            }
        }
    }

    fn lit(&mut self, lit: &str, v: Json) -> Option<Json> {
        if self.b[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            Some(v)
        } else {
            None
        }
    }

    fn string(&mut self) -> Option<String> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                            let mut cp = u32::from_str_radix(hex, 16).ok()?;
                            self.i += 4;
                            if (0xd800..0xdc00).contains(&cp)
                                && self.b.get(self.i..self.i + 2) == Some(b"\\u")
                            {
                                let hex = std::str::from_utf8(self.b.get(self.i + 2..self.i + 6)?)
                                    .ok()?;
                                let lo = u32::from_str_radix(hex, 16).ok()?;
                                self.i += 6;
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            }
                            let ch = char::from_u32(cp)?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    }
                }
                c => out.push(c),
            }
        }
    }
}

/// Parses a JSON document.
pub fn parse_json(text: &str) -> Option<Json> {
    let mut p = JsonParser {
        b: text.as_bytes(),
        i: 0,
    };
    let v = p.value()?;
    p.ws();
    if p.i == p.b.len() {
        Some(v)
    } else {
        None
    }
}

/// Evaluates every package in `cargo metadata --format-version 1` output.
pub fn audit_metadata(json: &str) -> Option<Vec<PackageLicense>> {
    let root = parse_json(json)?;
    let members: Vec<&str> = root
        .get("workspace_members")
        .and_then(Json::as_arr)
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    let packages = root.get("packages")?.as_arr()?;
    let mut out = Vec::new();
    for p in packages {
        let id = p.get("id").and_then(Json::as_str).unwrap_or("");
        let license = p
            .get("license")
            .and_then(Json::as_str)
            .map(|s| s.trim().to_string());
        let workspace_member = members.contains(&id);
        // First-party workspace crates without a license field are covered by
        // the repository's own MIT OR Apache-2.0 license. Third-party packages
        // without a license field fail as unknown.
        let allowed = match license.as_deref() {
            Some(expr) => expression_allowed(expr),
            None => workspace_member,
        };
        out.push(PackageLicense {
            name: p.get("name").and_then(Json::as_str)?.to_string(),
            version: p.get("version").and_then(Json::as_str)?.to_string(),
            license,
            allowed,
            workspace_member,
        });
    }
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Some(out)
}
