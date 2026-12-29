//! Shared structural comparison for executable formats parsed by `object`
//! (ELF, Mach-O, PE).
//!
//! Each format extracts a [`Model`]: header fields, sections, symbols,
//! imports, exports, dynamic library dependencies, and a build-id or UUID.
//! [`compare_models`] turns two models into a diff tree and attaches
//! findings for build-id/UUID changes, structural changes, embedded build
//! paths, and remaining content divergence.

use crate::common::{
    check_depth, child_path, detail_node, digest, find_build_paths, hex, lossy_bounded,
    printable_strings, push_child, sanitize_member, set_digests, Truncation,
};
use object::{Object, ObjectSection, ObjectSymbol};
use reprodiff_core::{
    Artifact, CompareContext, DiffNode, DiffStatus, Finding, MetadataDiff, MetadataKey, NodeKind,
    RootCause,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum items listed per category.
const MAX_ITEMS: usize = 100_000;

/// A named item with a comparable signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Item name.
    pub name: String,
    /// Human-readable signature used for equality and display.
    pub sig: String,
}

/// Structural model of one executable.
#[derive(Default, Debug)]
pub struct Model {
    /// Header fields in display order.
    pub header: Vec<(String, String)>,
    /// Sections.
    pub sections: Vec<Item>,
    /// Symbols.
    pub symbols: Vec<Item>,
    /// Imported symbols.
    pub imports: Vec<Item>,
    /// Exported symbols.
    pub exports: Vec<Item>,
    /// Dynamic library dependencies.
    pub libraries: Vec<String>,
    /// Build-id (ELF) or UUID (Mach-O), hex encoded.
    pub build_id: Option<String>,
    /// Label for the build-id field.
    pub build_id_label: &'static str,
    /// Section names that hold the build-id or UUID, excluded from content
    /// divergence when they are the only changed sections.
    pub build_id_sections: Vec<String>,
    /// Parse problems that did not prevent building the model.
    pub notes: Vec<String>,
}

fn finding(cause: RootCause, detail: impl Into<String>) -> Finding {
    Finding {
        cause,
        detail: Some(detail.into()),
    }
}

/// Extracts sections, symbols, imports, and exports common to all formats.
pub fn fill_common<'data, O: Object<'data>>(obj: &O, model: &mut Model) {
    model.header.push((
        "architecture".to_string(),
        format!("{:?}", obj.architecture()),
    ));
    model.header.push((
        "class".to_string(),
        if obj.is_64() { "64-bit" } else { "32-bit" }.to_string(),
    ));
    model.header.push((
        "endianness".to_string(),
        if obj.is_little_endian() {
            "little"
        } else {
            "big"
        }
        .to_string(),
    ));
    model
        .header
        .push(("object-kind".to_string(), format!("{:?}", obj.kind())));
    model
        .header
        .push(("entry".to_string(), format!("{:#x}", obj.entry())));
    model
        .header
        .push(("flags".to_string(), format!("{:?}", obj.flags())));

    for section in obj.sections().take(MAX_ITEMS) {
        let name = section
            .name()
            .map(str::to_string)
            .unwrap_or_else(|_| "<invalid name>".to_string());
        let data = section.data().unwrap_or(&[]);
        let sig = format!(
            "size={} hash={} kind={:?} flags={:?}",
            section.size(),
            &digest(data).to_hex()[..16],
            section.kind(),
            section.flags()
        );
        model.sections.push(Item { name, sig });
    }

    let mut syms = obj.symbols();
    let mut count = 0;
    for sym in syms.by_ref().take(MAX_ITEMS) {
        count += 1;
        let name = sym.name().unwrap_or("<invalid name>").to_string();
        if name.is_empty() {
            continue;
        }
        let sig = format!(
            "size={} kind={:?} scope={} undefined={}",
            sym.size(),
            sym.kind(),
            if sym.is_global() {
                "global"
            } else if sym.is_weak() {
                "weak"
            } else {
                "local"
            },
            sym.is_undefined()
        );
        model.symbols.push(Item { name, sig });
    }
    let _ = count;
    if model.symbols.is_empty() {
        for sym in obj.dynamic_symbols().take(MAX_ITEMS) {
            let name = sym.name().unwrap_or("<invalid name>").to_string();
            if name.is_empty() {
                continue;
            }
            let sig = format!(
                "size={} kind={:?} undefined={}",
                sym.size(),
                sym.kind(),
                sym.is_undefined()
            );
            model.symbols.push(Item { name, sig });
        }
    }

    match obj.imports() {
        Ok(imports) => {
            let mut libs = BTreeSet::new();
            for imp in imports.into_iter().take(MAX_ITEMS) {
                let lib = lossy_bounded(imp.library(), 200);
                let name = lossy_bounded(imp.name(), 300);
                if !lib.is_empty() {
                    libs.insert(lib.clone());
                }
                model.imports.push(Item {
                    name: if lib.is_empty() {
                        name
                    } else {
                        format!("{lib}:{name}")
                    },
                    sig: String::new(),
                });
            }
            for l in libs {
                if !model.libraries.contains(&l) {
                    model.libraries.push(l);
                }
            }
        }
        Err(e) => model.notes.push(format!("imports unreadable: {e}")),
    }
    match obj.exports() {
        Ok(exports) => {
            for exp in exports.into_iter().take(MAX_ITEMS) {
                model.exports.push(Item {
                    name: lossy_bounded(exp.name(), 300),
                    sig: String::new(),
                });
            }
        }
        Err(e) => model.notes.push(format!("exports unreadable: {e}")),
    }
}

/// Groups items by name, suffixing duplicates with `#n`.
fn keyed(items: &[Item]) -> BTreeMap<String, String> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for it in items {
        let n = seen.entry(it.name.clone()).or_insert(0);
        let key = if *n == 0 {
            it.name.clone()
        } else {
            format!("{}#{}", it.name, n)
        };
        *n += 1;
        out.insert(key, it.sig.clone());
    }
    out
}

struct CategoryResult {
    changed: bool,
    changed_names: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn compare_category(
    parent: &mut DiffNode,
    base: &str,
    category: &str,
    kind: NodeKind,
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
    ctx: &mut CompareContext<'_>,
    trunc: &mut Truncation,
) -> CategoryResult {
    let mut names: BTreeSet<&String> = left.keys().collect();
    names.extend(right.keys());
    let mut changed_names = Vec::new();
    let mut children = Vec::new();
    for name in names {
        let (status, l, r) = match (left.get(name), right.get(name)) {
            (Some(a), Some(b)) if a == b => continue,
            (Some(a), Some(b)) => (DiffStatus::Modified, Some(a.clone()), Some(b.clone())),
            (Some(a), None) => (DiffStatus::Removed, Some(a.clone()), None),
            (None, Some(b)) => (DiffStatus::Added, None, Some(b.clone())),
            (None, None) => continue,
        };
        changed_names.push(name.clone());
        children.push(detail_node(
            child_path(base, &format!("{category}/{}", sanitize_member(name))),
            kind,
            status,
            category,
            l.filter(|s| !s.is_empty()),
            r.filter(|s| !s.is_empty()),
        ));
    }
    let changed = !changed_names.is_empty();
    if changed {
        let mut cat = DiffNode::leaf(child_path(base, category), kind, DiffStatus::Modified);
        for c in children {
            if trunc.charge(ctx.budget) {
                cat.children.push(c);
            }
        }
        push_child(parent, cat, ctx, trunc);
    }
    CategoryResult {
        changed,
        changed_names,
    }
}

fn names_of(items: &[Item]) -> BTreeMap<String, String> {
    keyed(items)
}

fn string_set(items: &[String]) -> BTreeMap<String, String> {
    items.iter().map(|s| (s.clone(), String::new())).collect()
}

/// Compares printable strings and returns (only-left, only-right).
pub fn string_diff(left: &[u8], right: &[u8]) -> (Vec<String>, Vec<String>) {
    let ls: BTreeSet<String> = printable_strings(left).into_iter().collect();
    let rs: BTreeSet<String> = printable_strings(right).into_iter().collect();
    (
        ls.difference(&rs).cloned().collect(),
        rs.difference(&ls).cloned().collect(),
    )
}

/// Path leaks that appear in the differing strings of the two sides, plus
/// paths present on only one side.
pub fn leaked_paths_in_diff(only_left: &[String], only_right: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in only_left.iter().chain(only_right.iter()) {
        for p in find_build_paths(s) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Builds the diff node for two parsed models.
#[allow(clippy::too_many_arguments)]
pub fn compare_models(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    kind: NodeKind,
    lm: &Model,
    rm: &Model,
) -> DiffNode {
    let mut trunc = Truncation::default();
    let depth_ok = check_depth(ctx, &mut trunc);
    let bytes_equal = left.bytes == right.bytes;
    let mut node = DiffNode::leaf(
        left.path,
        kind,
        if bytes_equal {
            DiffStatus::Identical
        } else {
            DiffStatus::Modified
        },
    );
    set_digests(&mut node, left.bytes, right.bytes);
    if bytes_equal || !depth_ok {
        trunc.apply(&mut node);
        return node;
    }
    let base = left.path.to_string();

    // Header fields.
    let mut header_changed = false;
    let mut header_node = DiffNode::leaf(child_path(&base, "header"), kind, DiffStatus::Modified);
    let mut keys: Vec<&String> = lm.header.iter().map(|(k, _)| k).collect();
    for (k, _) in &rm.header {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let get = |m: &Model, k: &str| {
        m.header
            .iter()
            .find(|(hk, _)| hk == k)
            .map(|(_, v)| v.clone())
    };
    for k in keys {
        let l = get(lm, k);
        let r = get(rm, k);
        if l != r {
            header_changed = true;
            header_node.metadata.push(MetadataDiff {
                key: MetadataKey::Other(k.clone()),
                left: l,
                right: r,
            });
        }
    }
    if header_changed {
        push_child(&mut node, header_node, ctx, &mut trunc);
    }

    // Build-id / UUID.
    let build_id_changed = lm.build_id != rm.build_id;
    if build_id_changed {
        let label = if lm.build_id_label.is_empty() {
            rm.build_id_label
        } else {
            lm.build_id_label
        };
        let child = detail_node(
            child_path(&base, label),
            kind,
            match (&lm.build_id, &rm.build_id) {
                (Some(_), None) => DiffStatus::Removed,
                (None, Some(_)) => DiffStatus::Added,
                _ => DiffStatus::Modified,
            },
            label,
            lm.build_id.clone(),
            rm.build_id.clone(),
        );
        push_child(&mut node, child, ctx, &mut trunc);
        node.findings.push(finding(
            RootCause::BuildIdOrUuidDiff,
            format!(
                "{label} differs: {} vs {}",
                lm.build_id.as_deref().unwrap_or("<absent>"),
                rm.build_id.as_deref().unwrap_or("<absent>")
            ),
        ));
    }

    let sections = compare_category(
        &mut node,
        &base,
        "sections",
        kind,
        &names_of(&lm.sections),
        &names_of(&rm.sections),
        ctx,
        &mut trunc,
    );
    let symbols = compare_category(
        &mut node,
        &base,
        "symbols",
        kind,
        &names_of(&lm.symbols),
        &names_of(&rm.symbols),
        ctx,
        &mut trunc,
    );
    let imports = compare_category(
        &mut node,
        &base,
        "imports",
        kind,
        &names_of(&lm.imports),
        &names_of(&rm.imports),
        ctx,
        &mut trunc,
    );
    let exports = compare_category(
        &mut node,
        &base,
        "exports",
        kind,
        &names_of(&lm.exports),
        &names_of(&rm.exports),
        ctx,
        &mut trunc,
    );
    let libs = compare_category(
        &mut node,
        &base,
        "libraries",
        kind,
        &string_set(&lm.libraries),
        &string_set(&rm.libraries),
        ctx,
        &mut trunc,
    );

    let id_sections_early: Vec<&String> = lm
        .build_id_sections
        .iter()
        .chain(rm.build_id_sections.iter())
        .collect();
    let structural_sections = sections.changed_names.iter().any(|n| {
        let bare = n.split('#').next().unwrap_or(n);
        !id_sections_early.iter().any(|s| s.as_str() == bare)
    });
    let structural = structural_sections
        || symbols.changed
        || imports.changed
        || exports.changed
        || libs.changed
        || header_changed;
    if structural {
        let mut parts = Vec::new();
        if header_changed {
            parts.push("header".to_string());
        }
        for (label, res) in [
            ("sections", &sections),
            ("symbols", &symbols),
            ("imports", &imports),
            ("exports", &exports),
            ("libraries", &libs),
        ] {
            if res.changed {
                let shown: Vec<String> = res
                    .changed_names
                    .iter()
                    .take(5)
                    .map(|n| sanitize_member(n))
                    .collect();
                parts.push(format!(
                    "{label} ({} changed: {})",
                    res.changed_names.len(),
                    shown.join(", ")
                ));
            }
        }
        node.findings
            .push(finding(RootCause::BinaryStructureDiff, parts.join("; ")));
    }

    // Printable strings.
    let (only_left, only_right) = string_diff(left.bytes, right.bytes);
    let leaks = leaked_paths_in_diff(&only_left, &only_right);
    if !only_left.is_empty() || !only_right.is_empty() {
        let mut snode = DiffNode::leaf(child_path(&base, "strings"), kind, DiffStatus::Modified);
        for s in only_left.iter().take(200) {
            let c = detail_node(
                child_path(&base, &format!("strings/{}", sanitize_member(s))),
                kind,
                DiffStatus::Removed,
                "string",
                Some(s.clone()),
                None,
            );
            if trunc.charge(ctx.budget) {
                snode.children.push(c);
            }
        }
        for s in only_right.iter().take(200) {
            let c = detail_node(
                child_path(&base, &format!("strings/{}", sanitize_member(s))),
                kind,
                DiffStatus::Added,
                "string",
                None,
                Some(s.clone()),
            );
            if trunc.charge(ctx.budget) {
                snode.children.push(c);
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

    // Remaining content divergence: any changed section other than the
    // build-id/UUID container, or byte differences not explained by
    // structure, strings, or the build-id.
    let id_sections: Vec<&String> = lm
        .build_id_sections
        .iter()
        .chain(rm.build_id_sections.iter())
        .collect();
    let non_id_section_changed = sections.changed_names.iter().any(|n| {
        let bare = n.split('#').next().unwrap_or(n);
        !id_sections.iter().any(|s| s.as_str() == bare)
    });
    let explained_only_by_build_id = build_id_changed
        && !non_id_section_changed
        && {
            let _ = (&only_left, &only_right);
            true
        }
        && !symbols.changed
        && !imports.changed
        && !exports.changed
        && !libs.changed
        && !header_changed;
    if !explained_only_by_build_id {
        let off = crate::common::first_diff_offset(left.bytes, right.bytes).unwrap_or(0);
        node.findings.push(finding(
            RootCause::ContentDiff,
            format!(
                "payload differs; first differing byte at offset {off} (left {} bytes, right {} bytes)",
                left.bytes.len(),
                right.bytes.len()
            ),
        ));
    }

    for n in lm.notes.iter().chain(rm.notes.iter()) {
        node.metadata.push(MetadataDiff {
            key: MetadataKey::Other("note".to_string()),
            left: Some(n.clone()),
            right: None,
        });
    }
    trunc.apply(&mut node);
    node
}

/// Node for a recognized format whose contents could not be parsed. Falls
/// back to a byte comparison while keeping the detected kind.
pub fn malformed(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    kind: NodeKind,
    reason: &str,
) -> DiffNode {
    let mut node = crate::binary::compare_binary(ctx, left, right, kind);
    node.metadata.push(MetadataDiff {
        key: MetadataKey::Other("parse-error".to_string()),
        left: Some(reason.to_string()),
        right: None,
    });
    if node.status == DiffStatus::Modified
        && !node
            .findings
            .iter()
            .any(|f| f.cause == RootCause::ContentDiff)
    {
        let off = crate::common::first_diff_offset(left.bytes, right.bytes).unwrap_or(0);
        node.findings.push(finding(
            RootCause::ContentDiff,
            format!(
                "malformed {} compared as bytes; first difference at offset {off}",
                kind.as_str()
            ),
        ));
    }
    node
}

/// Node for inputs detected as different kinds.
pub fn type_changed(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    left_kind: NodeKind,
    right_kind: NodeKind,
) -> DiffNode {
    let mut node = crate::binary::compare_binary(ctx, left, right, left_kind);
    node.status = DiffStatus::TypeChanged;
    node.metadata.push(MetadataDiff {
        key: MetadataKey::Other("kind".to_string()),
        left: Some(left_kind.as_str().to_string()),
        right: Some(right_kind.as_str().to_string()),
    });
    node.findings.push(finding(
        RootCause::ContentDiff,
        format!(
            "artifact kind changed from {} to {}",
            left_kind.as_str(),
            right_kind.as_str()
        ),
    ));
    node
}

/// Hex helper re-export for format modules.
pub fn hex_of(bytes: &[u8]) -> String {
    hex(bytes)
}
