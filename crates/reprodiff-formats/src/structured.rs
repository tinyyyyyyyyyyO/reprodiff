//! Shared structural comparison for JSON and TOML documents.

use crate::common::{
    check_depth, child_path, detail_node, push_child, sanitize_member, set_digests, Truncation,
};
use crate::text::compare_text;
use reprodiff_core::{
    Artifact, CompareContext, DiffNode, DiffStatus, Finding, NodeKind, RootCause,
};

/// Maximum number of difference children emitted for one structured document.
pub const MAX_STRUCTURED_DIFFS: usize = 5_000;

/// Format-neutral representation of a parsed JSON or TOML document.
#[derive(Clone, Debug, PartialEq)]
pub enum Structured {
    /// A scalar rendered canonically for display and equality.
    Scalar(String),
    /// An ordered sequence.
    Array(Vec<Structured>),
    /// Key/value entries in source order. Duplicate keys are kept.
    Object(Vec<(String, Structured)>),
}

impl Structured {
    fn type_name(&self) -> &'static str {
        match self {
            Structured::Scalar(_) => "scalar",
            Structured::Array(_) => "array",
            Structured::Object(_) => "object",
        }
    }

    /// Compact rendering for display, bounded.
    pub fn render(&self) -> String {
        let mut s = String::new();
        self.render_into(&mut s);
        if s.chars().count() > 200 {
            let mut t: String = s.chars().take(200).collect();
            t.push_str("...");
            t
        } else {
            s
        }
    }

    fn render_into(&self, out: &mut String) {
        if out.len() > 1000 {
            return;
        }
        match self {
            Structured::Scalar(s) => out.push_str(s),
            Structured::Array(items) => {
                out.push('[');
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    it.render_into(out);
                }
                out.push(']');
            }
            Structured::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&format!("{k:?}: "));
                    v.render_into(out);
                }
                out.push('}');
            }
        }
    }

    /// Semantic equality: objects compare as maps, so key order is ignored.
    /// Duplicate keys compare by occurrence order within that key.
    pub fn semantic_eq(&self, other: &Structured) -> bool {
        match (self, other) {
            (Structured::Scalar(a), Structured::Scalar(b)) => a == b,
            (Structured::Array(a), Structured::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.semantic_eq(y))
            }
            (Structured::Object(a), Structured::Object(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                let keys_a: std::collections::BTreeSet<&String> =
                    a.iter().map(|(k, _)| k).collect();
                let keys_b: std::collections::BTreeSet<&String> =
                    b.iter().map(|(k, _)| k).collect();
                if keys_a != keys_b {
                    return false;
                }
                for k in keys_a {
                    let va: Vec<&Structured> =
                        a.iter().filter(|(ak, _)| ak == k).map(|(_, v)| v).collect();
                    let vb: Vec<&Structured> =
                        b.iter().filter(|(bk, _)| bk == k).map(|(_, v)| v).collect();
                    if va.len() != vb.len() || !va.iter().zip(&vb).all(|(x, y)| x.semantic_eq(y)) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Key order of every object, as paths, for detecting ordering drift.
    fn key_orders(&self, path: &str, out: &mut Vec<(String, Vec<String>)>) {
        match self {
            Structured::Scalar(_) => {}
            Structured::Array(items) => {
                for (i, it) in items.iter().enumerate() {
                    it.key_orders(&format!("{path}[{i}]"), out);
                }
            }
            Structured::Object(entries) => {
                out.push((
                    path.to_string(),
                    entries.iter().map(|(k, _)| k.clone()).collect(),
                ));
                for (k, v) in entries {
                    v.key_orders(&format!("{path}.{k}"), out);
                }
            }
        }
    }
}

enum Change {
    Added(Structured),
    Removed(Structured),
    Modified(Structured, Structured),
}

fn diff(
    path: &str,
    l: &Structured,
    r: &Structured,
    out: &mut Vec<(String, Change)>,
    budget: &mut usize,
) {
    if *budget == 0 || l.semantic_eq(r) {
        return;
    }
    match (l, r) {
        (Structured::Object(a), Structured::Object(b)) => {
            for (k, lv) in a {
                let rv = b.iter().find(|(bk, _)| bk == k).map(|(_, v)| v);
                let p = format!("{path}.{k}");
                match rv {
                    Some(rv) => diff(&p, lv, rv, out, budget),
                    None => {
                        out.push((p, Change::Removed(lv.clone())));
                        *budget = budget.saturating_sub(1);
                    }
                }
                if *budget == 0 {
                    return;
                }
            }
            for (k, rv) in b {
                if !a.iter().any(|(ak, _)| ak == k) {
                    out.push((format!("{path}.{k}"), Change::Added(rv.clone())));
                    *budget = budget.saturating_sub(1);
                    if *budget == 0 {
                        return;
                    }
                }
            }
        }
        (Structured::Array(a), Structured::Array(b)) => {
            let n = a.len().max(b.len());
            for i in 0..n {
                let p = format!("{path}[{i}]");
                match (a.get(i), b.get(i)) {
                    (Some(x), Some(y)) => diff(&p, x, y, out, budget),
                    (Some(x), None) => {
                        out.push((p, Change::Removed(x.clone())));
                        *budget = budget.saturating_sub(1);
                    }
                    (None, Some(y)) => {
                        out.push((p, Change::Added(y.clone())));
                        *budget = budget.saturating_sub(1);
                    }
                    (None, None) => {}
                }
                if *budget == 0 {
                    return;
                }
            }
        }
        _ => {
            let _ = l.type_name();
            out.push((path.to_string(), Change::Modified(l.clone(), r.clone())));
            *budget = budget.saturating_sub(1);
        }
    }
}

fn finding(cause: RootCause, detail: impl Into<String>) -> Finding {
    Finding {
        cause,
        detail: Some(detail.into()),
    }
}

/// Compares two structured documents.
///
/// * If either side failed to parse, the pair is compared as text and the
///   node records which side was invalid.
/// * If the bytes are equal, the result is `Identical`.
/// * If the parsed values differ, each changed key or index becomes a child
///   and the root is classified `CONTENT_DIFF`.
/// * If the parsed values are equal but the bytes differ, the root is
///   `Modified` with an `ORDERING_DRIFT` finding. The detail says whether the
///   difference is key order ("key order differs") or only formatting such as
///   whitespace, escaping, or number spelling ("formatting differs").
///   `ORDERING_DRIFT` is a noise candidate, so `--ignore-noise` treats such
///   byte-only differences as non-semantic.
pub fn compare_structured(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    kind: NodeKind,
    lp: Option<Structured>,
    rp: Option<Structured>,
) -> DiffNode {
    let (Some(lv), Some(rv)) = (lp, rp) else {
        let mut node = compare_text(ctx, left, right, NodeKind::Text);
        node.metadata.push(reprodiff_core::MetadataDiff {
            key: reprodiff_core::MetadataKey::Other("fallback".to_string()),
            left: Some(format!("invalid {}; compared as text", kind.as_str())),
            right: None,
        });
        if left.bytes != right.bytes && node.status == DiffStatus::Identical {
            node.status = DiffStatus::Modified;
        }
        return node;
    };

    let mut trunc = Truncation::default();
    let depth_ok = check_depth(ctx, &mut trunc);
    if left.bytes == right.bytes {
        let mut node = DiffNode::leaf(left.path, kind, DiffStatus::Identical);
        set_digests(&mut node, left.bytes, right.bytes);
        trunc.apply(&mut node);
        return node;
    }
    let mut node = DiffNode::leaf(left.path, kind, DiffStatus::Modified);
    set_digests(&mut node, left.bytes, right.bytes);

    if lv.semantic_eq(&rv) {
        let mut lo = Vec::new();
        let mut ro = Vec::new();
        lv.key_orders("$", &mut lo);
        rv.key_orders("$", &mut ro);
        let order_differs = lo != ro;
        let detail = if order_differs {
            "key order differs; parsed values are equal"
        } else {
            "formatting differs (whitespace, escaping, or spelling); parsed values are equal"
        };
        node.findings
            .push(finding(RootCause::OrderingDrift, detail));
        if depth_ok {
            let child = detail_node(
                child_path(left.path, "formatting"),
                kind,
                DiffStatus::Modified,
                "formatting-bytes",
                Some(format!("{} bytes", left.bytes.len())),
                Some(format!("{} bytes", right.bytes.len())),
            );
            push_child(&mut node, child, ctx, &mut trunc);
        }
        trunc.apply(&mut node);
        return node;
    }

    let mut changes = Vec::new();
    let mut budget = MAX_STRUCTURED_DIFFS;
    diff("$", &lv, &rv, &mut changes, &mut budget);
    node.findings.push(finding(
        RootCause::ContentDiff,
        format!("{} structural value differs", kind.as_str()),
    ));
    if depth_ok {
        for (path, change) in changes {
            let (status, l, r) = match change {
                Change::Added(v) => (DiffStatus::Added, None, Some(v.render())),
                Change::Removed(v) => (DiffStatus::Removed, Some(v.render()), None),
                Change::Modified(a, b) => {
                    (DiffStatus::Modified, Some(a.render()), Some(b.render()))
                }
            };
            let child = detail_node(
                child_path(left.path, &sanitize_member(&path)),
                kind,
                status,
                "value",
                l,
                r,
            );
            push_child(&mut node, child, ctx, &mut trunc);
        }
    }
    trunc.apply(&mut node);
    node
}
