//! Reporters for reprodiff diff trees: text tree, JSON, Markdown, and SARIF.
//!
//! All output is deterministic for a given tree. The text tree never emits
//! color; callers that want color can post-process, so redirected output and
//! tests stay stable.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use reprodiff_core::{
    DiffNode, DiffStatus, MetadataKey, NodeKind, RootCause, IR_SCHEMA_VERSION, PRODUCT_NAME,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Human-readable tree.
    Tree,
    /// JSON including the IR schema version.
    Json,
    /// Markdown.
    Markdown,
    /// SARIF 2.1.0.
    Sarif,
}

impl Format {
    /// Parses a format name.
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "tree" | "text" => Some(Format::Tree),
            "json" => Some(Format::Json),
            "markdown" | "md" => Some(Format::Markdown),
            "sarif" => Some(Format::Sarif),
            _ => None,
        }
    }
}

/// Renders a diff tree in the requested format.
pub fn render(node: &DiffNode, format: Format) -> String {
    match format {
        Format::Tree => render_tree(node),
        Format::Json => render_json(node),
        Format::Markdown => render_markdown(node),
        Format::Sarif => render_sarif(node),
    }
}

fn status_str(s: DiffStatus) -> &'static str {
    match s {
        DiffStatus::Identical => "identical",
        DiffStatus::Added => "added",
        DiffStatus::Removed => "removed",
        DiffStatus::Modified => "modified",
        DiffStatus::TypeChanged => "type-changed",
    }
}

fn status_marker(s: DiffStatus) -> &'static str {
    match s {
        DiffStatus::Identical => " ",
        DiffStatus::Added => "+",
        DiffStatus::Removed => "-",
        DiffStatus::Modified => "~",
        DiffStatus::TypeChanged => "!",
    }
}

fn key_str(k: &MetadataKey) -> String {
    match k {
        MetadataKey::Mode => "mode".into(),
        MetadataKey::Mtime => "mtime".into(),
        MetadataKey::Uid => "uid".into(),
        MetadataKey::Gid => "gid".into(),
        MetadataKey::Uname => "uname".into(),
        MetadataKey::Gname => "gname".into(),
        MetadataKey::SymlinkTarget => "symlink-target".into(),
        MetadataKey::Size => "size".into(),
        MetadataKey::EntryOrder => "entry-order".into(),
        MetadataKey::CompressionMethod => "compression-method".into(),
        MetadataKey::GzipOs => "gzip-os".into(),
        MetadataKey::GzipFilename => "gzip-filename".into(),
        MetadataKey::PaxHeader(n) => format!("pax:{n}"),
        MetadataKey::ZipExternalAttributes => "zip-external-attributes".into(),
        MetadataKey::Other(n) => n.clone(),
        _ => "other".into(),
    }
}

fn visible_metadata(node: &DiffNode) -> impl Iterator<Item = &reprodiff_core::MetadataDiff> {
    node.metadata
        .iter()
        .filter(|m| m.key != MetadataKey::Other("ignored-noise".to_string()))
}

/// Collects findings grouped by cause, in [`RootCause::ALL`] order.
pub fn cause_summary(node: &DiffNode) -> Vec<(RootCause, Vec<String>)> {
    let mut map: BTreeMap<RootCause, Vec<String>> = BTreeMap::new();
    node.walk(&mut |n| {
        for f in &n.findings {
            let entry = map.entry(f.cause).or_default();
            let d = match &f.detail {
                Some(d) => format!("{}: {d}", n.path),
                None => n.path.clone(),
            };
            if !entry.contains(&d) {
                entry.push(d);
            }
        }
    });
    RootCause::ALL
        .into_iter()
        .filter_map(|c| map.remove(&c).map(|v| (c, v)))
        .collect()
}

fn warning_count(node: &DiffNode) -> usize {
    let mut n = 0;
    node.walk(&mut |x| n += x.warnings.len());
    n
}

/// Renders the text tree, with a root-cause summary before the details.
pub fn render_tree(node: &DiffNode) -> String {
    let mut out = String::new();
    let summary = cause_summary(node);
    if node.is_identical() {
        let _ = writeln!(out, "identical: {} ({})", node.path, node.kind.as_str());
    } else if summary.is_empty() && node.status == DiffStatus::Identical {
        let _ = writeln!(out, "no reportable differences: {}", node.path);
    } else {
        let _ = writeln!(out, "Root causes:");
        if summary.is_empty() {
            let _ = writeln!(out, "  (none classified)");
        }
        for (cause, details) in &summary {
            let _ = writeln!(out, "  {} ({})", cause.as_str(), details.len());
            for d in details.iter().take(10) {
                let _ = writeln!(out, "    - {d}");
            }
            if details.len() > 10 {
                let _ = writeln!(out, "    - ... {} more", details.len() - 10);
            }
            let _ = writeln!(out, "    fix: {}", cause.remediation());
        }
    }
    let warnings = warning_count(node);
    if warnings > 0 {
        let _ = writeln!(out, "Truncation warnings: {warnings}");
    }
    let _ = writeln!(out);
    tree_node(node, "", true, true, &mut out);
    out
}

fn tree_node(node: &DiffNode, prefix: &str, last: bool, root: bool, out: &mut String) {
    let branch = if root {
        ""
    } else if last {
        "└── "
    } else {
        "├── "
    };
    let _ = writeln!(
        out,
        "{prefix}{branch}{} {} [{}] {}",
        status_marker(node.status),
        node.path,
        node.kind.as_str(),
        status_str(node.status)
    );
    let child_prefix = if root {
        String::new()
    } else {
        format!("{prefix}{}", if last { "    " } else { "│   " })
    };
    let mut lines: Vec<String> = Vec::new();
    for m in visible_metadata(node) {
        let l = m.left.as_deref().unwrap_or("<absent>");
        let r = m.right.as_deref().unwrap_or("<absent>");
        if m.right.is_none() {
            lines.push(format!("{}: {}", key_str(&m.key), indent_lines(l)));
        } else {
            lines.push(format!(
                "{}: {} -> {}",
                key_str(&m.key),
                indent_lines(l),
                indent_lines(r)
            ));
        }
    }
    for f in &node.findings {
        match &f.detail {
            Some(d) => lines.push(format!("finding {}: {d}", f.cause.as_str())),
            None => lines.push(format!("finding {}", f.cause.as_str())),
        }
    }
    for w in &node.warnings {
        lines.push(format!("warning: {}", w.message));
    }
    let total = lines.len() + node.children.len();
    let mut i = 0;
    for line in lines {
        i += 1;
        let b = if i == total {
            "└── "
        } else {
            "├── "
        };
        let cont = if i == total { "    " } else { "│   " };
        let mut parts = line.split('\n');
        if let Some(first) = parts.next() {
            let _ = writeln!(out, "{child_prefix}{b}{first}");
        }
        for p in parts {
            let _ = writeln!(out, "{child_prefix}{cont}  {p}");
        }
    }
    for (ci, c) in node.children.iter().enumerate() {
        i += 1;
        tree_node(c, &child_prefix, i == total, false, out);
        let _ = ci;
    }
}

fn indent_lines(s: &str) -> String {
    s.replace('\r', "")
}

/// Escapes a string as a JSON string literal, including quotes.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn opt_json(s: &Option<String>) -> String {
    match s {
        Some(v) => json_string(v),
        None => "null".to_string(),
    }
}

fn json_node(node: &DiffNode, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    let inner = "  ".repeat(indent + 1);
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "{inner}\"path\": {},", json_string(&node.path));
    let _ = writeln!(out, "{inner}\"kind\": {},", json_string(node.kind.as_str()));
    let _ = writeln!(
        out,
        "{inner}\"status\": {},",
        json_string(status_str(node.status))
    );
    let _ = writeln!(
        out,
        "{inner}\"left_digest\": {},",
        opt_json(&node.left_digest.map(|d| d.to_hex()))
    );
    let _ = writeln!(
        out,
        "{inner}\"right_digest\": {},",
        opt_json(&node.right_digest.map(|d| d.to_hex()))
    );
    let _ = write!(out, "{inner}\"metadata\": [");
    let metas: Vec<_> = visible_metadata(node).collect();
    if metas.is_empty() {
        let _ = writeln!(out, "],");
    } else {
        let _ = writeln!(out);
        for (i, m) in metas.iter().enumerate() {
            let comma = if i + 1 == metas.len() { "" } else { "," };
            let _ = writeln!(
                out,
                "{inner}  {{\"key\": {}, \"left\": {}, \"right\": {}}}{comma}",
                json_string(&key_str(&m.key)),
                opt_json(&m.left),
                opt_json(&m.right)
            );
        }
        let _ = writeln!(out, "{inner}],");
    }
    let _ = write!(out, "{inner}\"findings\": [");
    if node.findings.is_empty() {
        let _ = writeln!(out, "],");
    } else {
        let _ = writeln!(out);
        for (i, f) in node.findings.iter().enumerate() {
            let comma = if i + 1 == node.findings.len() {
                ""
            } else {
                ","
            };
            let _ = writeln!(
                out,
                "{inner}  {{\"cause\": {}, \"detail\": {}, \"remediation\": {}}}{comma}",
                json_string(f.cause.as_str()),
                opt_json(&f.detail),
                json_string(f.cause.remediation())
            );
        }
        let _ = writeln!(out, "{inner}],");
    }
    let _ = write!(out, "{inner}\"warnings\": [");
    if node.warnings.is_empty() {
        let _ = writeln!(out, "],");
    } else {
        let _ = writeln!(out);
        for (i, w) in node.warnings.iter().enumerate() {
            let comma = if i + 1 == node.warnings.len() {
                ""
            } else {
                ","
            };
            let _ = writeln!(
                out,
                "{inner}  {{\"limit\": {}, \"path\": {}, \"message\": {}}}{comma}",
                json_string(&format!("{:?}", w.limit)),
                json_string(&w.path),
                json_string(&w.message)
            );
        }
        let _ = writeln!(out, "{inner}],");
    }
    let _ = write!(out, "{inner}\"children\": [");
    if node.children.is_empty() {
        let _ = writeln!(out, "]");
    } else {
        let _ = writeln!(out);
        for (i, c) in node.children.iter().enumerate() {
            let _ = write!(out, "{inner}  ");
            json_node(c, indent + 2, out);
            if i + 1 == node.children.len() {
                let _ = writeln!(out);
            } else {
                let _ = writeln!(out, ",");
            }
        }
        let _ = writeln!(out, "{inner}]");
    }
    let _ = write!(out, "{pad}}}");
}

/// Renders JSON with `schema_version` set to [`IR_SCHEMA_VERSION`].
pub fn render_json(node: &DiffNode) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": {IR_SCHEMA_VERSION},");
    let _ = writeln!(out, "  \"tool\": {},", json_string(PRODUCT_NAME));
    let causes = node.causes();
    let list: Vec<String> = causes.iter().map(|c| json_string(c.as_str())).collect();
    let _ = writeln!(out, "  \"root_causes\": [{}],", list.join(", "));
    let _ = write!(out, "  \"root\": ");
    json_node(node, 1, &mut out);
    let _ = writeln!(out);
    let _ = writeln!(out, "}}");
    out
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', "<br>")
}

/// Renders Markdown.
pub fn render_markdown(node: &DiffNode) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {PRODUCT_NAME} report");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Path: `{}`", node.path);
    let _ = writeln!(out, "- Kind: {}", node.kind.as_str());
    let _ = writeln!(out, "- Status: {}", status_str(node.status));
    let _ = writeln!(out, "- Schema version: {IR_SCHEMA_VERSION}");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Root causes");
    let _ = writeln!(out);
    let summary = cause_summary(node);
    if summary.is_empty() {
        let _ = writeln!(out, "No root causes.");
    } else {
        let _ = writeln!(out, "| Cause | Occurrences | Remediation |");
        let _ = writeln!(out, "|---|---|---|");
        for (cause, details) in &summary {
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                cause.as_str(),
                details.len(),
                md_escape(cause.remediation())
            );
        }
        let _ = writeln!(out);
        for (cause, details) in &summary {
            let _ = writeln!(out, "### {}", cause.as_str());
            let _ = writeln!(out);
            for d in details {
                let _ = writeln!(out, "- {}", d.replace('\n', " "));
            }
            let _ = writeln!(out);
        }
    }
    let _ = writeln!(out, "## Differences");
    let _ = writeln!(out);
    md_node(node, 0, &mut out);
    out
}

fn md_node(node: &DiffNode, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth);
    let _ = writeln!(
        out,
        "{pad}- `{}` ({}, {})",
        node.path,
        node.kind.as_str(),
        status_str(node.status)
    );
    for m in visible_metadata(node) {
        let _ = writeln!(
            out,
            "{pad}  - {}: {} -> {}",
            md_escape(&key_str(&m.key)),
            md_escape(m.left.as_deref().unwrap_or("<absent>")),
            md_escape(m.right.as_deref().unwrap_or("<absent>"))
        );
    }
    for f in &node.findings {
        let _ = writeln!(
            out,
            "{pad}  - finding **{}**{}",
            f.cause.as_str(),
            f.detail
                .as_ref()
                .map(|d| format!(": {}", md_escape(d)))
                .unwrap_or_default()
        );
    }
    for w in &node.warnings {
        let _ = writeln!(out, "{pad}  - warning: {}", md_escape(&w.message));
    }
    for c in &node.children {
        md_node(c, depth + 1, out);
    }
}

/// Renders SARIF 2.1.0. Each finding becomes a result; truncation warnings
/// become warning-level results.
pub fn render_sarif(node: &DiffNode) -> String {
    let mut results: Vec<String> = Vec::new();
    node.walk(&mut |n| {
        for f in &n.findings {
            let msg = match &f.detail {
                Some(d) => format!("{}: {d}", f.cause.as_str()),
                None => f.cause.as_str().to_string(),
            };
            results.push(format!(
                "      {{\n        \"ruleId\": {},\n        \"level\": \"warning\",\n        \"message\": {{\"text\": {}}},\n        \"locations\": [{{\"logicalLocations\": [{{\"fullyQualifiedName\": {}, \"kind\": {}}}], \"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}],\n        \"properties\": {{\"remediation\": {}, \"status\": {}}}\n      }}",
                json_string(f.cause.as_str()),
                json_string(&msg),
                json_string(&n.path),
                json_string(n.kind.as_str()),
                json_string(&n.path),
                json_string(f.cause.remediation()),
                json_string(status_str(n.status))
            ));
        }
        for w in &n.warnings {
            results.push(format!(
                "      {{\n        \"ruleId\": \"TRUNCATED\",\n        \"level\": \"note\",\n        \"message\": {{\"text\": {}}},\n        \"locations\": [{{\"logicalLocations\": [{{\"fullyQualifiedName\": {}}}], \"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]\n      }}",
                json_string(&w.message),
                json_string(&w.path),
                json_string(&n.path)
            ));
        }
    });
    let mut rules = Vec::new();
    for c in RootCause::ALL {
        rules.push(format!(
            "        {{\"id\": {}, \"shortDescription\": {{\"text\": {}}}, \"help\": {{\"text\": {}}}}}",
            json_string(c.as_str()),
            json_string(c.cli_token()),
            json_string(c.remediation())
        ));
    }
    rules.push(
        "        {\"id\": \"TRUNCATED\", \"shortDescription\": {\"text\": \"comparison truncated by a resource limit\"}}".to_string(),
    );
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(
        out,
        "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\","
    );
    let _ = writeln!(out, "  \"version\": \"2.1.0\",");
    let _ = writeln!(out, "  \"runs\": [");
    let _ = writeln!(out, "    {{");
    let _ = writeln!(out, "      \"tool\": {{");
    let _ = writeln!(out, "        \"driver\": {{");
    let _ = writeln!(out, "          \"name\": {},", json_string(PRODUCT_NAME));
    let _ = writeln!(
        out,
        "          \"version\": {},",
        json_string(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(out, "          \"rules\": [");
    let _ = writeln!(out, "{}", rules.join(",\n"));
    let _ = writeln!(out, "          ]");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "      }},");
    let _ = writeln!(
        out,
        "      \"properties\": {{\"schema_version\": {IR_SCHEMA_VERSION}}},"
    );
    if results.is_empty() {
        let _ = writeln!(out, "      \"results\": []");
    } else {
        let _ = writeln!(out, "      \"results\": [");
        let _ = writeln!(out, "{}", results.join(",\n"));
        let _ = writeln!(out, "      ]");
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

#[allow(dead_code)]
fn _kind_used(_: NodeKind) {}

#[cfg(test)]
mod tests {
    use super::*;
    use reprodiff_core::Finding;

    fn sample() -> DiffNode {
        let mut root = DiffNode::leaf("a.txt", NodeKind::Text, DiffStatus::Modified);
        root.findings.push(Finding {
            cause: RootCause::ContentDiff,
            detail: Some("text \"content\" differs".into()),
        });
        let mut c = DiffNode::leaf("a.txt!/hunk/0", NodeKind::Text, DiffStatus::Modified);
        c.findings.push(Finding {
            cause: RootCause::PathLeak,
            detail: Some("/home/a/x".into()),
        });
        root.children.push(c);
        root
    }

    #[test]
    fn tree_summarizes_causes_first() {
        let t = render_tree(&sample());
        let causes = t.find("Root causes:").unwrap();
        let detail = t.find("a.txt [text]").unwrap();
        assert!(causes < detail);
        assert!(t.contains("PATH_LEAK"));
        assert!(t.contains("CONTENT_DIFF"));
        assert_eq!(t, render_tree(&sample()));
    }

    #[test]
    fn json_has_schema_version() {
        let j = render_json(&sample());
        assert!(j.contains(&format!("\"schema_version\": {IR_SCHEMA_VERSION}")));
        assert!(j.contains("\\\"content\\\"") || j.contains("content"));
        assert!(j.contains("\"root_causes\": [\"PATH_LEAK\", \"CONTENT_DIFF\"]"));
    }

    #[test]
    fn markdown_and_sarif() {
        let m = render_markdown(&sample());
        assert!(m.starts_with("# "));
        assert!(m.contains("PATH_LEAK"));
        let s = render_sarif(&sample());
        assert!(s.contains("\"version\": \"2.1.0\""));
        assert!(s.contains("\"ruleId\": \"PATH_LEAK\""));
    }

    #[test]
    fn identical_tree() {
        let n = DiffNode::leaf("x", NodeKind::Binary, DiffStatus::Identical);
        assert!(render_tree(&n).starts_with("identical: x"));
        assert!(render_sarif(&n).contains("\"results\": []"));
    }
}
