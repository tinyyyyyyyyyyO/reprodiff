use reprodiff_core::{Budget, MetadataKey, NodeKind, RootCause};
use reprodiff_formats::common::{
    display_bytes, find_build_paths, is_text, nested_path, printable_strings,
};
use reprodiff_formats::compress::{decompress_bounded, parse_gzip_header, WrapFormat};

use crate::{hazard, inspect_at, key_name, Hazard};

const MAX_LISTED_ENTRIES: usize = 100;
const MAX_SUMMARY_LINES: usize = 2_000;
const MAX_HAZARDS: usize = 1_000;

pub(crate) fn container_kind(bytes: &[u8]) -> Option<NodeKind> {
    use reprodiff_formats::detect;
    if detect::is_elf(bytes)
        || detect::is_macho(bytes)
        || detect::is_pe(bytes)
        || detect::is_wasm(bytes)
    {
        return None;
    }
    match WrapFormat::detect(bytes) {
        Some(WrapFormat::Gzip) => Some(NodeKind::Gzip),
        Some(WrapFormat::Zstd) => Some(NodeKind::Zstd),
        Some(WrapFormat::Xz) => Some(NodeKind::Xz),
        Some(WrapFormat::Bzip2) => Some(NodeKind::Bzip2),
        None if reprodiff_formats::ar::is_deb(bytes) => Some(NodeKind::Deb),
        None if reprodiff_formats::ar::is_ar(bytes) => Some(NodeKind::Ar),
        None if reprodiff_formats::zip::is_zip(bytes) => Some(NodeKind::Zip),
        None if reprodiff_formats::tar::is_tar(bytes) => Some(NodeKind::Tar),
        None => None,
    }
}

fn malformed(
    summary: &mut Vec<String>,
    hazards: &mut Vec<Hazard>,
    path: &str,
    kind: NodeKind,
    error: &str,
) {
    summary.push(format!("parse error: {error}"));
    hazards.push(hazard(
        "malformed",
        None,
        format!("{path}: {} could not be parsed: {error}", kind.as_str()),
    ));
}

fn limit(summary: &mut Vec<String>, hazards: &mut Vec<Hazard>, path: &str, message: &str) {
    if summary.len() < MAX_SUMMARY_LINES {
        summary.push(format!("truncated: {message}"));
    }
    push_hazard(
        hazards,
        hazard("truncated", None, format!("{path}: {message}")),
    );
}

fn append_nested(
    path: &str,
    bytes: &[u8],
    depth: u32,
    budget: &mut Budget,
    summary: &mut Vec<String>,
    hazards: &mut Vec<Hazard>,
) {
    let next = depth.saturating_add(1);
    if let Err(e) = budget
        .check_depth(next)
        .and_then(|()| budget.charge_entry())
    {
        limit(
            summary,
            hazards,
            path,
            &format!("{e}; nested artifact not inspected"),
        );
        return;
    }
    let kind = crate::inspection_kind(bytes, path);
    match kind {
        NodeKind::Text | NodeKind::Json | NodeKind::Toml | NodeKind::Binary => {
            let paths = if is_text(bytes) {
                find_build_paths(&String::from_utf8_lossy(bytes))
            } else {
                printable_strings(bytes)
                    .iter()
                    .flat_map(|s| find_build_paths(s))
                    .collect()
            };
            for p in paths.into_iter().take(100) {
                push_hazard(
                    hazards,
                    hazard(
                        "path-leak",
                        Some(RootCause::PathLeak),
                        format!("[{path}] embedded absolute build path: {p}"),
                    ),
                );
            }
        }
        _ => {
            let inner = inspect_at(path, bytes, next, budget);
            for line in inner.summary {
                if summary.len() >= MAX_SUMMARY_LINES {
                    break;
                }
                if line.starts_with(&format!("{path}!/")) {
                    summary.push(line);
                } else {
                    summary.push(format!("{path}: {line}"));
                }
            }
            for h in inner.hazards {
                let detail = if h.detail.starts_with(path)
                    || h.detail.starts_with(&format!("[{path}"))
                    || h.detail.contains(&format!("{path}!/"))
                {
                    h.detail
                } else {
                    format!("[{path}] {}", h.detail)
                };
                push_hazard(hazards, Hazard { detail, ..h });
            }
        }
    }
}

fn push_hazard(hazards: &mut Vec<Hazard>, h: Hazard) {
    if hazards.len() < MAX_HAZARDS && !hazards.contains(&h) {
        hazards.push(h);
    }
}

pub(crate) fn inspect_container(
    path: &str,
    bytes: &[u8],
    kind: NodeKind,
    depth: u32,
    budget: &mut Budget,
    summary: &mut Vec<String>,
    hazards: &mut Vec<Hazard>,
) {
    let format = match kind {
        NodeKind::Gzip => Some(WrapFormat::Gzip),
        NodeKind::Zstd => Some(WrapFormat::Zstd),
        NodeKind::Xz => Some(WrapFormat::Xz),
        NodeKind::Bzip2 => Some(WrapFormat::Bzip2),
        _ => None,
    };
    if let Some(format) = format {
        let name = kind.as_str();
        if kind == NodeKind::Gzip {
            match parse_gzip_header(bytes) {
                Some(h) => {
                    summary.push(format!("gzip-method: {}", h.method));
                    summary.push(format!("gzip-mtime: {}", h.mtime));
                    summary.push(format!("gzip-os: {}", h.os));
                    if let Some(f) = &h.filename {
                        summary.push(format!("gzip-filename: {}", display_bytes(f)));
                    }
                    if let Some(c) = &h.comment {
                        summary.push(format!("gzip-comment: {}", display_bytes(c)));
                    }
                    if h.mtime != 0 {
                        hazards.push(hazard(
                            "timestamp",
                            Some(RootCause::CompressionHeaderDiff),
                            format!("{path}: gzip header mtime is {}; use gzip -n", h.mtime),
                        ));
                    }
                }
                None => {
                    malformed(summary, hazards, path, kind, "truncated gzip header");
                }
            }
        }
        let decoded = decompress_bounded(format, bytes, budget);
        if let Some(l) = &decoded.limit {
            limit(
                summary,
                hazards,
                path,
                &format!("{name} decompression stopped: {}", l),
            );
            return;
        }
        if let Some(e) = &decoded.corrupt {
            malformed(summary, hazards, path, kind, e);
            return;
        }
        let child = nested_path(path, name);
        let inner_kind = crate::inspection_kind(&decoded.bytes, &child);
        summary.push(format!(
            "decompressed: {} bytes, {}",
            decoded.bytes.len(),
            inner_kind.as_str()
        ));
        append_nested(&child, &decoded.bytes, depth, budget, summary, hazards);
        return;
    }

    let archive = match kind {
        NodeKind::Tar => reprodiff_formats::tar::parse_tar(bytes, path, budget),
        NodeKind::Zip => reprodiff_formats::zip::parse_zip(bytes, path, budget),
        NodeKind::Ar | NodeKind::Deb => reprodiff_formats::ar::parse_ar(bytes, path, budget),
        _ => return,
    };
    summary.push(format!("entries: {}", archive.members.len()));
    for (k, v) in &archive.meta.0 {
        let name = match k {
            MetadataKey::Other(name) => name.clone(),
            other => key_name(other),
        };
        summary.push(format!("{name}: {v}"));
    }
    if let Some(e) = &archive.error {
        malformed(summary, hazards, path, kind, e);
    } else if archive
        .meta
        .get(&MetadataKey::Other("tar-checksum".into()))
        .is_some()
    {
        malformed(summary, hazards, path, kind, "invalid tar header checksum");
    }
    for w in &archive.warnings {
        limit(summary, hazards, &w.path, &w.message);
    }

    let mut timestamps = 0usize;
    for (i, m) in archive.members.iter().enumerate() {
        let child = nested_path(path, &m.name);
        let encrypted = m
            .meta
            .get(&MetadataKey::Other("zip-encrypted".into()))
            .is_some();
        let decode_error = m
            .meta
            .get(&MetadataKey::Other("zip-decode-error".into()))
            .or_else(|| m.meta.get(&MetadataKey::Other("zip-crc-mismatch".into())));
        let readable = m.has_payload && !m.truncated && !encrypted && decode_error.is_none();
        let entry_kind = if readable {
            crate::inspection_kind(&m.data, &child)
        } else {
            m.kind
        };
        let mtime = m.meta.get(&MetadataKey::Mtime);
        if mtime.is_some_and(|t| !t.is_empty() && t != "0") {
            timestamps += 1;
        }
        if i < MAX_LISTED_ENTRIES {
            let mut line = format!(
                "entry {}: {}, {} bytes",
                reprodiff_formats::common::sanitize_member(&m.name),
                entry_kind.as_str(),
                m.data.len()
            );
            if let Some(t) = mtime {
                line.push_str(&format!(", mtime={t}"));
            }
            if let Some(target) = m.meta.get(&MetadataKey::SymlinkTarget) {
                line.push_str(&format!(", -> {target}"));
            }
            if encrypted {
                line.push_str(", encrypted");
            }
            summary.push(line);
        }
        if i == MAX_LISTED_ENTRIES {
            summary.push(format!(
                "entries omitted: {}",
                archive.members.len() - MAX_LISTED_ENTRIES
            ));
        }
        for w in &m.warnings {
            if hazards.len() < MAX_HAZARDS {
                limit(summary, hazards, &w.path, &w.message);
            }
        }
        if let Some(e) = decode_error {
            if hazards.len() < MAX_HAZARDS {
                malformed(summary, hazards, &child, kind, e);
            }
        }
        if encrypted && hazards.len() < MAX_HAZARDS {
            push_hazard(
                hazards,
                hazard(
                    "encrypted",
                    None,
                    format!("{child}: encrypted member was not inspected"),
                ),
            );
        }
        if readable && !m.data.is_empty() && m.kind != NodeKind::Symlink {
            append_nested(&child, &m.data, depth, budget, summary, hazards);
        }
    }
    if timestamps != 0 {
        push_hazard(
            hazards,
            hazard(
                "timestamp",
                Some(RootCause::TimestampDrift),
                format!(
                    "{path}: {timestamps} archive entries have non-normalized timestamps; set SOURCE_DATE_EPOCH or normalize them"
                ),
            ),
        );
    }
}
