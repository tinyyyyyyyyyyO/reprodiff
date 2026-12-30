//! Root-cause classification and single-artifact inspection for reprodiff.
//!
//! [`classify`] walks a [`DiffNode`] tree and attaches [`Finding`] values.
//! Format handlers already attach format-specific findings; the classifier
//! adds findings implied by metadata differences (timestamps, ordering,
//! ownership, compression headers), scans text differences for embedded
//! build paths, and makes sure every modified node carries at least one
//! cause.
//!
//! [`inspect`] examines one artifact and reports structural facts and
//! reproducibility hazards such as embedded absolute build paths.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use reprodiff_core::{
    Artifact, CompareOptions, DiffNode, DiffStatus, Finding, MetadataKey, NodeKind, RootCause,
};
use reprodiff_formats::common::{digest, find_build_paths, is_text, printable_strings};
use reprodiff_formats::detect::detect_kind;
use std::path::Path;

mod inspect_archive;

fn has_cause(node: &DiffNode, cause: RootCause) -> bool {
    node.findings.iter().any(|f| f.cause == cause)
}

fn add(node: &mut DiffNode, cause: RootCause, detail: Option<String>) {
    if !node
        .findings
        .iter()
        .any(|f| f.cause == cause && f.detail == detail)
    {
        node.findings.push(Finding { cause, detail });
    }
}

fn subtree_causes(node: &DiffNode) -> Vec<RootCause> {
    node.causes()
}

fn subtree_has_findings(node: &DiffNode) -> bool {
    let mut found = false;
    node.walk(&mut |n| {
        if !n.findings.is_empty() {
            found = true;
        }
    });
    found
}

fn metadata_cause(key: &MetadataKey) -> Option<RootCause> {
    match key {
        MetadataKey::Mtime => Some(RootCause::TimestampDrift),
        MetadataKey::Other(name) if name == "member-mtime" => Some(RootCause::TimestampDrift),
        MetadataKey::SymlinkTarget => Some(RootCause::ContentDiff),
        MetadataKey::Other(name)
            if matches!(
                name.as_str(),
                "hardlink-target"
                    | "tar-typeflag"
                    | "file_type"
                    | "zip-decode-error"
                    | "zip-crc-mismatch"
                    | "left-parse-error"
                    | "right-parse-error"
                    | "tar-trailing-bytes"
            ) =>
        {
            Some(RootCause::ContentDiff)
        }
        MetadataKey::Other(name)
            if matches!(
                name.as_str(),
                "zip-comment" | "zip-member-comment" | "tar-padding"
            ) =>
        {
            Some(RootCause::MetadataDrift)
        }
        MetadataKey::EntryOrder => Some(RootCause::OrderingDrift),
        MetadataKey::Uid
        | MetadataKey::Gid
        | MetadataKey::Uname
        | MetadataKey::Gname
        | MetadataKey::Mode
        | MetadataKey::PaxHeader(_) => Some(RootCause::MetadataDrift),
        MetadataKey::GzipOs | MetadataKey::GzipFilename | MetadataKey::CompressionMethod => {
            Some(RootCause::CompressionHeaderDiff)
        }
        MetadataKey::Other(name)
            if name.starts_with("gzip-")
                || name.starts_with("bzip2-")
                || name.starts_with("zstd-")
                || name.starts_with("xz-")
                || name == "compressed-bytes" =>
        {
            Some(RootCause::CompressionHeaderDiff)
        }
        _ => None,
    }
}

fn is_compression_wrapper(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Gzip | NodeKind::Zstd | NodeKind::Xz | NodeKind::Bzip2
    )
}

fn metadata_cause_for(node: &DiffNode, key: &MetadataKey) -> Option<RootCause> {
    // Gzip/zstd/xz/bzip2 header mtime is a compression-header concern, not an
    // archive-entry timestamp drift.
    if is_compression_wrapper(node.kind) && matches!(key, MetadataKey::Mtime) {
        return Some(RootCause::CompressionHeaderDiff);
    }
    metadata_cause(key)
}

fn key_name(key: &MetadataKey) -> String {
    match key {
        MetadataKey::PaxHeader(n) => format!("pax:{n}"),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}

/// Text that differs, gathered from a node's metadata and children.
fn differing_text(node: &DiffNode) -> String {
    let mut s = String::new();
    node.walk(&mut |n| {
        for m in &n.metadata {
            if let Some(l) = &m.left {
                s.push_str(l);
                s.push('\n');
            }
            if let Some(r) = &m.right {
                s.push_str(r);
                s.push('\n');
            }
        }
        for f in &n.findings {
            if let Some(d) = &f.detail {
                s.push_str(d);
                s.push('\n');
            }
        }
    });
    s
}

fn is_executable(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Elf | NodeKind::MachO | NodeKind::Pe | NodeKind::Wasm
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodedPayload {
    Identical,
    Changed,
    Incomplete,
}

/// Determines whether a compression wrapper's decompressed payload changed.
fn decoded_payload(node: &DiffNode) -> DecodedPayload {
    if !is_compression_wrapper(node.kind) {
        return DecodedPayload::Incomplete;
    }
    let failed = node.metadata.iter().any(|m| {
        matches!(&m.key, MetadataKey::Other(name)
            if name == "left-decompress-error" || name == "right-decompress-error")
    });
    if failed || !node.warnings.is_empty() || node.status == DiffStatus::TypeChanged {
        return DecodedPayload::Incomplete;
    }
    let Some(child) = node.children.first() else {
        return DecodedPayload::Incomplete;
    };
    match (child.left_digest, child.right_digest) {
        (Some(l), Some(r)) if l != r => DecodedPayload::Changed,
        (Some(_), Some(_)) => DecodedPayload::Identical,
        _ if child.status == DiffStatus::Identical && child.is_identical() => {
            // Trees without recorded digests: only a fully identical wrapper
            // payload supports treating the difference as compression noise.
            DecodedPayload::Identical
        }
        _ => DecodedPayload::Changed,
    }
}

fn classify_compression(node: &mut DiffNode, decoded: DecodedPayload) {
    match decoded {
        DecodedPayload::Identical => {
            if node.status != DiffStatus::Identical
                && !has_cause(node, RootCause::CompressionHeaderDiff)
            {
                add(
                    node,
                    RootCause::CompressionHeaderDiff,
                    Some(format!(
                        "{} decompressed content is identical; compressed bytes or header differ",
                        node.kind.as_str()
                    )),
                );
            }
        }
        DecodedPayload::Incomplete => {
            node.findings
                .retain(|f| f.cause != RootCause::CompressionHeaderDiff);
            if !has_cause(node, RootCause::ContentDiff) {
                let detail = if node.status == DiffStatus::TypeChanged {
                    "artifact kind changed".to_string()
                } else {
                    format!(
                        "{} content differs; decompressed equality could not be established",
                        node.kind.as_str()
                    )
                };
                add(node, RootCause::ContentDiff, Some(detail));
            }
        }
        DecodedPayload::Changed => {
            node.findings
                .retain(|f| f.cause != RootCause::CompressionHeaderDiff);
            let inner = node.children.first();
            let inner_causes = inner.map(DiffNode::causes).unwrap_or_default();
            let generic = inner.is_none_or(|c| {
                matches!(
                    c.kind,
                    NodeKind::Text | NodeKind::Binary | NodeKind::File | NodeKind::ArchiveEntry
                )
            });
            let has_content = inner_causes.contains(&RootCause::ContentDiff);
            // Structured inner artifacts keep their specific causes (for example
            // a timestamp change inside a .tar.gz). Generic payloads and changes
            // that no inner finding explains are content differences.
            if (generic || inner_causes.is_empty())
                && !has_content
                && !has_cause(node, RootCause::ContentDiff)
            {
                add(
                    node,
                    RootCause::ContentDiff,
                    Some(format!(
                        "{} decompressed content differs",
                        node.kind.as_str()
                    )),
                );
            }
        }
    }
}

fn classify_node(node: &mut DiffNode) {
    for child in &mut node.children {
        classify_node(child);
    }
    if node.status == DiffStatus::Identical && node.children.is_empty() {
        return;
    }

    // Metadata differences imply drift causes.
    let metas = node.metadata.clone();
    for m in &metas {
        if let Some(cause) = metadata_cause_for(node, &m.key) {
            add(
                node,
                cause,
                Some(format!(
                    "{} differs: {} vs {}",
                    key_name(&m.key),
                    m.left.as_deref().unwrap_or("<absent>"),
                    m.right.as_deref().unwrap_or("<absent>")
                )),
            );
        }
    }

    let changed = node.status != DiffStatus::Identical
        || node
            .children
            .iter()
            .any(|c| c.status != DiffStatus::Identical);
    if !changed {
        return;
    }

    let compression = is_compression_wrapper(node.kind)
        && !matches!(node.status, DiffStatus::Added | DiffStatus::Removed);
    let decoded = decoded_payload(node);
    if compression {
        classify_compression(node, decoded);
    }

    // Path leaks in textual differences.
    if matches!(node.kind, NodeKind::Text | NodeKind::Json | NodeKind::Toml)
        || node
            .metadata
            .iter()
            .any(|m| m.key == MetadataKey::Other("fallback".to_string()))
    {
        let text = differing_text(node);
        let paths = find_build_paths(&text);
        if !paths.is_empty() && !has_cause(node, RootCause::PathLeak) {
            add(
                node,
                RootCause::PathLeak,
                Some(format!("embedded build path: {}", paths.join(", "))),
            );
        }
    }

    // Propagate child causes that describe the parent difference? No: reports
    // collect causes across the subtree, so children keep their own findings.

    if node.status == DiffStatus::TypeChanged && !has_cause(node, RootCause::ContentDiff) {
        add(
            node,
            RootCause::ContentDiff,
            Some("artifact kind changed".into()),
        );
    }
    let causes_now = subtree_causes(node);
    let ordering = causes_now.contains(&RootCause::OrderingDrift);
    let text_like = matches!(node.kind, NodeKind::Text | NodeKind::Json | NodeKind::Toml);
    // Only a synthetic formatting detail is explained by its parent.
    // A real archive member may itself be called formatting.txt.
    let detail_of_classified_parent = node
        .metadata
        .iter()
        .any(|m| matches!(&m.key, MetadataKey::Other(k) if k == "formatting-bytes"));
    if node.status != DiffStatus::Identical
        && !detail_of_classified_parent
        && !compression
        && (!subtree_has_findings(node)
            || (text_like && !ordering && !causes_now.contains(&RootCause::ContentDiff)))
    {
        let cause = if is_executable(node.kind) {
            RootCause::BinaryStructureDiff
        } else {
            RootCause::ContentDiff
        };
        let detail = match node.status {
            DiffStatus::Added => "present only on the right".to_string(),
            DiffStatus::Removed => "present only on the left".to_string(),
            DiffStatus::TypeChanged => "artifact kind changed".to_string(),
            _ => format!("{} content differs", node.kind.as_str()),
        };
        add(node, cause, Some(detail));
    }

    // Stable order of findings by root-cause order.
    node.findings
        .sort_by(|a, b| a.cause.cmp(&b.cause).then_with(|| a.detail.cmp(&b.detail)));
    node.findings.dedup();
}

/// Attaches root-cause findings to a diff tree in place.
pub fn classify(node: &mut DiffNode) {
    classify_node(node);
}

/// Removes findings whose cause is in `ignored`, throughout the tree.
///
/// Returns the number of findings removed.
pub fn ignore_causes(node: &mut DiffNode, ignored: &[RootCause]) -> usize {
    let before = node.findings.len();
    node.findings.retain(|f| !ignored.contains(&f.cause));
    let mut removed = before - node.findings.len();
    for c in &mut node.children {
        removed += ignore_causes(c, ignored);
    }
    removed
}

/// Causes treated as noise by `--ignore-noise`.
pub fn noise_causes() -> Vec<RootCause> {
    RootCause::ALL
        .into_iter()
        .filter(|c| c.is_noise_candidate())
        .collect()
}

/// True if the tree still has a reportable difference after filtering.
///
/// A difference is reportable when any finding remains, any truncation
/// warning exists, or a node is non-identical and neither it nor its
/// ancestors had findings removed by filtering. Nodes whose findings were
/// all ignored are treated as ignored noise, unless a descendant still has
/// findings.
pub fn has_reportable_difference(node: &DiffNode) -> bool {
    reportable(node, false)
}

fn reportable(node: &DiffNode, ignored_ancestor: bool) -> bool {
    if !node.warnings.is_empty() || !node.findings.is_empty() {
        return true;
    }
    let ignored_here = ignored_ancestor
        || node.status != DiffStatus::Identical && {
            // A non-identical node without findings is only non-reportable if
            // filtering removed its findings. That is tracked by the marker left
            // in metadata by [`mark_ignored`].
            node.metadata
                .iter()
                .any(|m| m.key == MetadataKey::Other(IGNORED_MARKER.to_string()))
        };
    if node.status != DiffStatus::Identical && !ignored_here && node.children.is_empty() {
        return true;
    }
    if node.status != DiffStatus::Identical
        && !ignored_here
        && node
            .children
            .iter()
            .all(|c| c.status == DiffStatus::Identical)
        && node.children.iter().all(|c| c.findings.is_empty())
    {
        // Modified parent whose children are identical and which has no
        // findings: report it unless it was ignored.
        return true;
    }
    node.children.iter().any(|c| reportable(c, ignored_here))
}

const IGNORED_MARKER: &str = "ignored-noise";

/// Records on nodes whose findings were all removed by noise filtering, so
/// [`has_reportable_difference`] can tell ignored noise from unclassified
/// differences.
pub fn mark_ignored(before: &DiffNode, after: &mut DiffNode) {
    if !before.findings.is_empty() && after.findings.is_empty() {
        after.metadata.push(reprodiff_core::MetadataDiff {
            key: MetadataKey::Other(IGNORED_MARKER.to_string()),
            left: None,
            right: None,
        });
    }
    for (b, a) in before.children.iter().zip(after.children.iter_mut()) {
        mark_ignored(b, a);
    }
}

/// One reproducibility hazard or structural fact from [`inspect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hazard {
    /// Short hazard identifier, e.g. `path-leak`.
    pub id: String,
    /// Root cause this hazard relates to, if any.
    pub cause: Option<RootCause>,
    /// Detail, for example the leaked path.
    pub detail: String,
}

/// Result of inspecting one artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    /// Logical path.
    pub path: String,
    /// Detected kind.
    pub kind: NodeKind,
    /// Size in bytes.
    pub size: usize,
    /// BLAKE3 digest, hex.
    pub digest: String,
    /// Structural summary lines, in stable order.
    pub summary: Vec<String>,
    /// Detected reproducibility hazards.
    pub hazards: Vec<Hazard>,
}

fn hazard(id: &str, cause: Option<RootCause>, detail: impl Into<String>) -> Hazard {
    Hazard {
        id: id.to_string(),
        cause,
        detail: detail.into(),
    }
}

fn inspection_kind(bytes: &[u8], path: &str) -> NodeKind {
    inspect_archive::container_kind(bytes).unwrap_or_else(|| detect_kind(bytes, path))
}

/// Inspects a single artifact for structure and reproducibility hazards.
///
/// Archives and compression wrappers are parsed and recursively inspected
/// within the default resource limits. Nothing is extracted to the filesystem.
pub fn inspect(path: &str, bytes: &[u8]) -> Inspection {
    let mut budget = reprodiff_core::Budget::new(reprodiff_core::ResourceLimits::default());
    inspect_at(path, bytes, 0, &mut budget)
}

fn inspect_at(
    path: &str,
    bytes: &[u8],
    depth: u32,
    budget: &mut reprodiff_core::Budget,
) -> Inspection {
    let kind = inspection_kind(bytes, path);
    let mut summary = Vec::new();
    let mut hazards = Vec::new();

    match kind {
        NodeKind::Elf | NodeKind::MachO | NodeKind::Pe => {
            let model = match kind {
                NodeKind::Elf => reprodiff_formats::elf::model(bytes),
                NodeKind::Pe => reprodiff_formats::pe::model(bytes),
                _ if reprodiff_formats::detect::macho_fat_kind(bytes) => {
                    match reprodiff_formats::macho::fat_slices(bytes) {
                        Ok(slices) => {
                            summary.push(format!("universal binary with {} slices", slices.len()));
                            for s in &slices {
                                summary.push(format!("slice {}: {} bytes", s.arch, s.data.len()));
                                let sub = inspect_at(
                                    &format!("{path}!/arch/{}", s.arch),
                                    &s.data,
                                    depth,
                                    budget,
                                );
                                for h in sub.hazards {
                                    hazards.push(Hazard {
                                        id: h.id,
                                        cause: h.cause,
                                        detail: format!("[{}] {}", s.arch, h.detail),
                                    });
                                }
                            }
                            Err("fat".to_string())
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => reprodiff_formats::macho::model(bytes),
            };
            match model {
                Ok(m) => {
                    for (k, v) in &m.header {
                        summary.push(format!("{k}: {v}"));
                    }
                    summary.push(format!("sections: {}", m.sections.len()));
                    summary.push(format!("symbols: {}", m.symbols.len()));
                    summary.push(format!("imports: {}", m.imports.len()));
                    summary.push(format!("exports: {}", m.exports.len()));
                    if !m.libraries.is_empty() {
                        summary.push(format!("libraries: {}", m.libraries.join(", ")));
                    }
                    let label = if m.build_id_label.is_empty() {
                        "build-id"
                    } else {
                        m.build_id_label
                    };
                    match &m.build_id {
                        Some(id) => {
                            summary.push(format!("{label}: {id}"));
                            if kind != NodeKind::Pe {
                                hazards.push(hazard(
                                    "build-id-present",
                                    Some(RootCause::BuildIdOrUuidDiff),
                                    format!(
                                        "{label} {id} is present; it is a hazard if derived from non-deterministic inputs"
                                    ),
                                ));
                            }
                        }
                        None => summary.push(format!("{label}: <absent>")),
                    }
                    if kind == NodeKind::Pe {
                        if let Some(ts) = reprodiff_formats::pe::pe_timestamp(bytes) {
                            summary.push(format!("coff-timestamp: {ts}"));
                            if ts != 0 {
                                hazards.push(hazard(
                                    "timestamp",
                                    Some(RootCause::TimestampDrift),
                                    format!("PE COFF TimeDateStamp is {ts}; set SOURCE_DATE_EPOCH or link with /Brepro"),
                                ));
                            }
                        }
                    }
                    for n in &m.notes {
                        summary.push(format!("note: {n}"));
                    }
                }
                Err(e) if e != "fat" => {
                    summary.push(format!("parse error: {e}"));
                    hazards.push(hazard(
                        "malformed",
                        None,
                        format!("{} could not be parsed: {e}", kind.as_str()),
                    ));
                }
                Err(_) => {}
            }
        }
        NodeKind::Wasm => match reprodiff_formats::wasm::model(bytes) {
            Ok(m) => {
                summary.push(format!("sections: {}", m.sections.len()));
                for (n, s) in m.sections.iter().take(100) {
                    summary.push(format!("section {n}: {s}"));
                }
                summary.push(format!("imports: {}", m.imports.len()));
                summary.push(format!("exports: {}", m.exports.len()));
                summary.push(format!("defined functions: {}", m.functions));
                for p in &m.producers {
                    summary.push(format!("producer: {p}"));
                }
            }
            Err(e) => {
                summary.push(format!("parse error: {e}"));
                hazards.push(hazard(
                    "malformed",
                    None,
                    format!("wasm could not be parsed: {e}"),
                ));
            }
        },
        NodeKind::Gzip
        | NodeKind::Zstd
        | NodeKind::Xz
        | NodeKind::Bzip2
        | NodeKind::Tar
        | NodeKind::Zip
        | NodeKind::Ar
        | NodeKind::Deb => {
            inspect_archive::inspect_container(
                path,
                bytes,
                kind,
                depth,
                budget,
                &mut summary,
                &mut hazards,
            );
        }
        NodeKind::Json | NodeKind::Toml | NodeKind::Text => {
            let text = String::from_utf8_lossy(bytes);
            summary.push(format!("lines: {}", text.lines().count()));
        }
        _ => {
            summary.push("unrecognized binary data".to_string());
        }
    }

    // Embedded build paths.
    let strings: Vec<String> = if is_text(bytes) {
        vec![String::from_utf8_lossy(bytes).into_owned()]
    } else {
        printable_strings(bytes)
    };
    let mut paths = Vec::new();
    for s in &strings {
        for p in find_build_paths(s) {
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    for p in paths.iter().take(100) {
        hazards.push(hazard(
            "path-leak",
            Some(RootCause::PathLeak),
            format!("embedded absolute build path: {p}"),
        ));
    }

    Inspection {
        path: path.to_string(),
        kind,
        size: bytes.len(),
        digest: digest(bytes).to_hex(),
        summary,
        hazards,
    }
}

/// Compares and classifies two in-memory artifacts with the local dispatcher.
pub fn compare_and_classify(
    left: Artifact<'_>,
    right: Artifact<'_>,
    options: &CompareOptions,
) -> Result<DiffNode, reprodiff_core::CompareError> {
    let mut node = reprodiff_formats::default_engine().compare_bytes(left, right, options)?;
    classify(&mut node);
    Ok(node)
}

/// Compares two filesystem paths with every format handler, then classifies.
pub fn compare_paths(
    left: &Path,
    right: &Path,
    options: &CompareOptions,
) -> Result<DiffNode, reprodiff_core::CompareError> {
    let mut node = reprodiff_formats::default_engine().compare_paths(left, right, options)?;
    classify(&mut node);
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_rules() {
        let mut n = DiffNode::leaf("a.tar", NodeKind::Tar, DiffStatus::Modified);
        n.metadata.push(reprodiff_core::MetadataDiff {
            key: MetadataKey::Mtime,
            left: Some("1".into()),
            right: Some("2".into()),
        });
        n.metadata.push(reprodiff_core::MetadataDiff {
            key: MetadataKey::Uid,
            left: Some("0".into()),
            right: Some("1".into()),
        });
        n.metadata.push(reprodiff_core::MetadataDiff {
            key: MetadataKey::EntryOrder,
            left: Some("0".into()),
            right: Some("3".into()),
        });
        classify(&mut n);
        assert_eq!(
            n.causes(),
            vec![
                RootCause::TimestampDrift,
                RootCause::OrderingDrift,
                RootCause::MetadataDrift
            ]
        );
    }

    #[test]
    fn text_path_leak() {
        let l = Artifact {
            path: "a.txt",
            bytes: b"built in /home/alice/src\n",
            mode: None,
        };
        let r = Artifact {
            path: "a.txt",
            bytes: b"built in /home/bob/src\n",
            mode: None,
        };
        let n = compare_and_classify(l, r, &CompareOptions::default()).unwrap();
        assert!(n.causes().contains(&RootCause::PathLeak), "{:?}", n);
        assert!(n.causes().contains(&RootCause::ContentDiff));
    }

    #[test]
    fn identical_has_no_findings() {
        let a = Artifact {
            path: "a",
            bytes: b"same\n",
            mode: None,
        };
        let n = compare_and_classify(a, a, &CompareOptions::default()).unwrap();
        assert!(n.is_identical());
        assert!(n.causes().is_empty());
        assert!(!has_reportable_difference(&n));
    }

    #[test]
    fn inspect_finds_paths_in_text() {
        let i = inspect("x.txt", b"cc -I/workspace/build/include\n");
        assert_eq!(i.kind, NodeKind::Text);
        assert!(i
            .hazards
            .iter()
            .any(|h| h.id == "path-leak" && h.detail.contains("/workspace/build/include")));
    }

    #[test]
    fn ignore_noise_marks_ordering() {
        let l = Artifact {
            path: "a.json",
            bytes: b"{\"a\":1,\"b\":2}",
            mode: None,
        };
        let r = Artifact {
            path: "a.json",
            bytes: b"{\"b\":2,\"a\":1}",
            mode: None,
        };
        let mut n = compare_and_classify(l, r, &CompareOptions::default()).unwrap();
        assert_eq!(n.kind, NodeKind::Json);
        assert_eq!(n.causes(), vec![RootCause::OrderingDrift]);
        assert!(has_reportable_difference(&n));
        let before = n.clone();
        ignore_causes(&mut n, &noise_causes());
        mark_ignored(&before, &mut n);
        assert!(!has_reportable_difference(&n), "{n:?}");
    }
}
