//! WebAssembly comparator using `wasmparser`.

use crate::common::{
    check_depth, child_path, digest, find_build_paths, push_child, sanitize_member, set_digests,
    Truncation,
};
use crate::detect::{detect_kind, is_wasm};
use crate::exec::{leaked_paths_in_diff, malformed, type_changed};
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, Finding,
    MetadataDiff, MetadataKey, NodeKind, Probe, RootCause,
};
use std::collections::BTreeMap;
use wasmparser::{Parser, Payload};

/// Compares WebAssembly modules.
#[derive(Debug, Default, Clone, Copy)]
pub struct WasmComparator;

/// Structural model of a Wasm module.
#[derive(Default, Debug)]
pub struct WasmModel {
    /// Sections in order: (label, size, hash prefix).
    pub sections: Vec<(String, String)>,
    /// Imports as `module.name (kind)`.
    pub imports: Vec<String>,
    /// Exports as `name (kind -> index)`.
    pub exports: Vec<String>,
    /// Number of defined functions.
    pub functions: usize,
    /// Sizes of defined function bodies.
    pub function_sizes: Vec<usize>,
    /// Producer strings from the `producers` custom section.
    pub producers: Vec<String>,
}

fn section_label(id: u8, name: &str) -> String {
    if id == 0 {
        format!("custom:{name}")
    } else {
        let n = match id {
            1 => "type",
            2 => "import",
            3 => "function",
            4 => "table",
            5 => "memory",
            6 => "global",
            7 => "export",
            8 => "start",
            9 => "element",
            10 => "code",
            11 => "data",
            12 => "datacount",
            13 => "tag",
            _ => "unknown",
        };
        n.to_string()
    }
}

/// Parses a Wasm module into a model. Returns an error for malformed modules.
pub fn model(bytes: &[u8]) -> Result<WasmModel, String> {
    let mut m = WasmModel::default();
    let mut seen_version = false;
    let mut custom_counts: BTreeMap<String, usize> = BTreeMap::new();
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|e| e.to_string())?;
        match payload {
            Payload::Version { encoding, .. } => {
                seen_version = true;
                if encoding != wasmparser::Encoding::Module {
                    return Err("WebAssembly components are not supported".to_string());
                }
            }
            Payload::CustomSection(c) => {
                let label = section_label(0, c.name());
                let n = custom_counts.entry(label.clone()).or_insert(0);
                let label = if *n == 0 {
                    label
                } else {
                    format!("{label}#{n}")
                };
                *n += 1;
                m.sections.push((
                    label,
                    format!(
                        "size={} hash={}",
                        c.data().len(),
                        &digest(c.data()).to_hex()[..16]
                    ),
                ));
                if let wasmparser::KnownCustom::Producers(p) = c.as_known() {
                    for field in p {
                        let field = field.map_err(|e| e.to_string())?;
                        for v in field.values {
                            let v = v.map_err(|e| e.to_string())?;
                            m.producers.push(
                                format!("{}/{}/{} {}", field.name, v.name, "", v.version)
                                    .replace("/ ", " "),
                            );
                        }
                    }
                }
            }
            Payload::ImportSection(r) => {
                record_section(&mut m, 2, r.range());
                for imp in r {
                    let imp = imp.map_err(|e| e.to_string())?;
                    m.imports
                        .push(format!("{}.{} ({:?})", imp.module, imp.name, imp.ty));
                }
            }
            Payload::ExportSection(r) => {
                record_section(&mut m, 7, r.range());
                for exp in r {
                    let exp = exp.map_err(|e| e.to_string())?;
                    m.exports
                        .push(format!("{} ({:?} {})", exp.name, exp.kind, exp.index));
                }
            }
            Payload::CodeSectionEntry(body) => {
                m.functions += 1;
                m.function_sizes.push(body.range().len());
            }
            Payload::CodeSectionStart { range, .. } => record_section(&mut m, 10, range),
            Payload::TypeSection(r) => record_section(&mut m, 1, r.range()),
            Payload::FunctionSection(r) => record_section(&mut m, 3, r.range()),
            Payload::TableSection(r) => record_section(&mut m, 4, r.range()),
            Payload::MemorySection(r) => record_section(&mut m, 5, r.range()),
            Payload::GlobalSection(r) => record_section(&mut m, 6, r.range()),
            Payload::ElementSection(r) => record_section(&mut m, 9, r.range()),
            Payload::DataSection(r) => record_section(&mut m, 11, r.range()),
            Payload::TagSection(r) => record_section(&mut m, 13, r.range()),
            Payload::StartSection { range, .. } => record_section(&mut m, 8, range),
            Payload::DataCountSection { range, .. } => record_section(&mut m, 12, range),
            Payload::UnknownSection { id, range, .. } => record_section(&mut m, id, range),
            _ => {}
        }
    }
    if !seen_version {
        return Err("missing WebAssembly header".to_string());
    }
    Ok(m)
}

fn record_section(m: &mut WasmModel, id: u8, range: std::ops::Range<usize>) {
    m.sections
        .push((section_label(id, ""), format!("size={}", range.len())));
}

fn finding(cause: RootCause, detail: impl Into<String>) -> Finding {
    Finding {
        cause,
        detail: Some(detail.into()),
    }
}

fn list_map(items: &[String]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for i in items {
        *m.entry(i.clone()).or_insert(0) += 1;
    }
    m
}

#[allow(clippy::too_many_arguments)]
fn diff_list(
    parent: &mut DiffNode,
    base: &str,
    category: &str,
    left: &[String],
    right: &[String],
    ctx: &mut CompareContext<'_>,
    trunc: &mut Truncation,
) -> Vec<String> {
    let l = list_map(left);
    let r = list_map(right);
    let mut keys: Vec<&String> = l.keys().chain(r.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut changed = Vec::new();
    let mut cat = DiffNode::leaf(
        child_path(base, category),
        NodeKind::Wasm,
        DiffStatus::Modified,
    );
    for k in keys {
        let lc = l.get(k).copied().unwrap_or(0);
        let rc = r.get(k).copied().unwrap_or(0);
        if lc == rc {
            continue;
        }
        changed.push(k.clone());
        let status = if lc == 0 {
            DiffStatus::Added
        } else if rc == 0 {
            DiffStatus::Removed
        } else {
            DiffStatus::Modified
        };
        let c = crate::common::detail_node(
            child_path(base, &format!("{category}/{}", sanitize_member(k))),
            NodeKind::Wasm,
            status,
            category,
            (lc > 0).then(|| k.clone()),
            (rc > 0).then(|| k.clone()),
        );
        if trunc.charge(ctx.budget) {
            cat.children.push(c);
        }
    }
    if !changed.is_empty() {
        push_child(parent, cat, ctx, trunc);
    }
    changed
}

fn compare_models(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    lm: &WasmModel,
    rm: &WasmModel,
) -> DiffNode {
    let mut trunc = Truncation::default();
    let depth_ok = check_depth(ctx, &mut trunc);
    let mut node = DiffNode::leaf(
        left.path,
        NodeKind::Wasm,
        if left.bytes == right.bytes {
            DiffStatus::Identical
        } else {
            DiffStatus::Modified
        },
    );
    set_digests(&mut node, left.bytes, right.bytes);
    if left.bytes == right.bytes || !depth_ok {
        trunc.apply(&mut node);
        return node;
    }
    let base = left.path;
    let sec_l: Vec<String> = lm
        .sections
        .iter()
        .map(|(n, s)| format!("{n} {s}"))
        .collect();
    let sec_r: Vec<String> = rm
        .sections
        .iter()
        .map(|(n, s)| format!("{n} {s}"))
        .collect();
    // Compare sections by name with occurrence suffix.
    let sections = diff_sections(&mut node, base, &lm.sections, &rm.sections, ctx, &mut trunc);
    let _ = (sec_l, sec_r);
    let imports = diff_list(
        &mut node,
        base,
        "imports",
        &lm.imports,
        &rm.imports,
        ctx,
        &mut trunc,
    );
    let exports = diff_list(
        &mut node,
        base,
        "exports",
        &lm.exports,
        &rm.exports,
        ctx,
        &mut trunc,
    );
    let funcs_changed = lm.functions != rm.functions || lm.function_sizes != rm.function_sizes;
    if funcs_changed {
        let c = crate::common::detail_node(
            child_path(base, "functions"),
            NodeKind::Wasm,
            DiffStatus::Modified,
            "functions",
            Some(format!(
                "count={} sizes={:?}",
                lm.functions,
                bounded(&lm.function_sizes)
            )),
            Some(format!(
                "count={} sizes={:?}",
                rm.functions,
                bounded(&rm.function_sizes)
            )),
        );
        push_child(&mut node, c, ctx, &mut trunc);
    }
    let producers = diff_list(
        &mut node,
        base,
        "producers",
        &lm.producers,
        &rm.producers,
        ctx,
        &mut trunc,
    );

    if !sections.is_empty() || !imports.is_empty() || !exports.is_empty() || funcs_changed {
        let mut parts = Vec::new();
        if !sections.is_empty() {
            parts.push(format!("sections: {}", sections.join(", ")));
        }
        if !imports.is_empty() {
            parts.push(format!("imports: {}", imports.join(", ")));
        }
        if !exports.is_empty() {
            parts.push(format!("exports: {}", exports.join(", ")));
        }
        if funcs_changed {
            parts.push(format!("functions: {} vs {}", lm.functions, rm.functions));
        }
        node.findings
            .push(finding(RootCause::BinaryStructureDiff, parts.join("; ")));
    }

    let (only_left, only_right) = crate::exec::string_diff(left.bytes, right.bytes);
    let leaks = leaked_paths_in_diff(&only_left, &only_right);
    if !only_left.is_empty() || !only_right.is_empty() {
        let mut snode = DiffNode::leaf(
            child_path(base, "strings"),
            NodeKind::Wasm,
            DiffStatus::Modified,
        );
        for (strings, status) in [
            (&only_left, DiffStatus::Removed),
            (&only_right, DiffStatus::Added),
        ] {
            for s in strings.iter().take(200) {
                let c = crate::common::detail_node(
                    child_path(base, &format!("strings/{}", sanitize_member(s))),
                    NodeKind::Wasm,
                    status,
                    "string",
                    (status == DiffStatus::Removed).then(|| s.clone()),
                    (status == DiffStatus::Added).then(|| s.clone()),
                );
                if trunc.charge(ctx.budget) {
                    snode.children.push(c);
                }
            }
        }
        push_child(&mut node, snode, ctx, &mut trunc);
    }
    if !leaks.is_empty() {
        node.findings.push(finding(
            RootCause::PathLeak,
            format!("embedded build path differs: {}", leaks.join(", ")),
        ));
    }
    if !producers.is_empty() {
        node.metadata.push(MetadataDiff {
            key: MetadataKey::Other("producers".to_string()),
            left: Some(lm.producers.join(", ")),
            right: Some(rm.producers.join(", ")),
        });
    }
    let off = crate::common::first_diff_offset(left.bytes, right.bytes).unwrap_or(0);
    node.findings.push(finding(
        RootCause::ContentDiff,
        format!("module bytes differ; first differing byte at offset {off}"),
    ));
    let _ = find_build_paths;
    trunc.apply(&mut node);
    node
}

fn bounded(v: &[usize]) -> Vec<usize> {
    v.iter().copied().take(50).collect()
}

fn keyed_sections(s: &[(String, String)]) -> Vec<(String, String)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for (n, sig) in s {
        let c = counts.entry(n.clone()).or_insert(0);
        let key = if *c == 0 {
            n.clone()
        } else {
            format!("{n}#{c}")
        };
        *c += 1;
        out.push((key, sig.clone()));
    }
    out
}

fn diff_sections(
    parent: &mut DiffNode,
    base: &str,
    left: &[(String, String)],
    right: &[(String, String)],
    ctx: &mut CompareContext<'_>,
    trunc: &mut Truncation,
) -> Vec<String> {
    let l = keyed_sections(left);
    let r = keyed_sections(right);
    let mut names: Vec<String> = Vec::new();
    for (n, _) in l.iter().chain(r.iter()) {
        if !names.contains(n) {
            names.push(n.clone());
        }
    }
    let mut changed = Vec::new();
    let mut cat = DiffNode::leaf(
        child_path(base, "sections"),
        NodeKind::Wasm,
        DiffStatus::Modified,
    );
    let find =
        |v: &[(String, String)], n: &str| v.iter().find(|(k, _)| k == n).map(|(_, s)| s.clone());
    for n in &names {
        let (status, a, b) = match (find(&l, n), find(&r, n)) {
            (Some(a), Some(b)) if a == b => continue,
            (Some(a), Some(b)) => (DiffStatus::Modified, Some(a), Some(b)),
            (Some(a), None) => (DiffStatus::Removed, Some(a), None),
            (None, Some(b)) => (DiffStatus::Added, None, Some(b)),
            (None, None) => continue,
        };
        changed.push(n.clone());
        let c = crate::common::detail_node(
            child_path(base, &format!("sections/{}", sanitize_member(n))),
            NodeKind::Wasm,
            status,
            "section",
            a,
            b,
        );
        if trunc.charge(ctx.budget) {
            cat.children.push(c);
        }
    }
    // Order changes with identical section sets.
    let ln: Vec<&String> = l.iter().map(|(n, _)| n).collect();
    let rn: Vec<&String> = r.iter().map(|(n, _)| n).collect();
    if changed.is_empty() && ln != rn {
        changed.push("section order".to_string());
    }
    if !changed.is_empty() {
        push_child(parent, cat, ctx, trunc);
    }
    changed
}

impl Comparator for WasmComparator {
    fn name(&self) -> &'static str {
        "wasm"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_wasm(left.bytes) || is_wasm(right.bytes) {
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
        if is_wasm(left.bytes) != is_wasm(right.bytes) {
            return Ok(type_changed(
                ctx,
                left,
                right,
                detect_kind(left.bytes, left.path),
                detect_kind(right.bytes, right.path),
            ));
        }
        match (model(left.bytes), model(right.bytes)) {
            (Ok(lm), Ok(rm)) => Ok(compare_models(ctx, left, right, &lm, &rm)),
            (l, r) => {
                let reason = l.err().or(r.err()).unwrap_or_default();
                Ok(malformed(
                    ctx,
                    left,
                    right,
                    NodeKind::Wasm,
                    &format!("Wasm parse failed: {reason}"),
                ))
            }
        }
    }
}
