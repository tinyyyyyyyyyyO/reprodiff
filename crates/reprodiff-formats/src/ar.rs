//! Unix ar and Debian .deb handlers.

use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, MetadataDiff,
    MetadataKey, NodeKind, Probe,
};

use crate::common::{
    compare_members, diff_meta, display_bytes, finalize, nested_path, warning, Member, MetaList,
    ParsedArchive,
};

/// Comparator for ar archives and Debian packages.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArComparator;

const MAGIC: &[u8] = b"!<arch>\n";

/// True if the buffer is a Unix ar archive.
pub fn is_ar(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

struct RawMember {
    name: String,
    meta: MetaList,
    data: Vec<u8>,
}

fn parse_decimal(field: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field).ok()?.trim();
    if s.is_empty() {
        return Some(0);
    }
    s.parse().ok()
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field).ok()?.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn parse_ar_members(
    data: &[u8],
    path: &str,
    budget: &mut reprodiff_core::Budget,
) -> (
    Vec<RawMember>,
    Option<String>,
    Vec<reprodiff_core::TruncationWarning>,
) {
    let mut members = Vec::new();
    let mut warnings = Vec::new();
    let mut error = None;
    if !is_ar(data) {
        return (members, Some("missing ar magic".into()), warnings);
    }
    let mut pos = MAGIC.len();
    let mut gnu_table: Vec<u8> = Vec::new();
    while pos < data.len() {
        if data[pos..].iter().all(|&b| b == b'\n' || b == 0) {
            break;
        }
        if pos + 60 > data.len() {
            error = Some("truncated ar header".into());
            break;
        }
        let h = &data[pos..pos + 60];
        if &h[58..60] != b"\x60\n" {
            error = Some("bad ar header terminator".into());
            break;
        }
        let raw_name = String::from_utf8_lossy(&h[0..16]).trim_end().to_string();
        let mtime = parse_decimal(&h[16..28]);
        let uid = parse_decimal(&h[28..34]);
        let gid = parse_decimal(&h[34..40]);
        let mode = parse_octal(&h[40..48]);
        let size = match parse_decimal(&h[48..58]) {
            Some(s) => s as usize,
            None => {
                error = Some("invalid ar size".into());
                break;
            }
        };
        let start = pos + 60;
        if start.saturating_add(size) > data.len() {
            error = Some("truncated ar member".into());
        }
        let end = start.saturating_add(size).min(data.len());
        let mut payload = data[start.min(data.len())..end].to_vec();
        let mut name = raw_name.clone();

        if raw_name == "//" {
            gnu_table = payload;
            pos = end + (size % 2);
            continue;
        }
        if raw_name == "/" || raw_name == "/SYM64/" {
            pos = end + (size % 2);
            continue;
        }
        if let Some(rest) = raw_name.strip_prefix("#1/") {
            if let Ok(n) = rest.trim().parse::<usize>() {
                if n <= payload.len() {
                    name = display_bytes(&payload[..n])
                        .trim_end_matches('\0')
                        .to_string();
                    payload = payload[n..].to_vec();
                }
            }
        } else if let Some(off) = raw_name.strip_prefix('/') {
            if let Ok(off) = off.trim().parse::<usize>() {
                if off < gnu_table.len() {
                    let tail = &gnu_table[off..];
                    let endn = tail
                        .iter()
                        .position(|&b| b == b'/' || b == b'\n')
                        .unwrap_or(tail.len());
                    name = display_bytes(&tail[..endn]);
                }
            }
        } else {
            name = raw_name.trim_end_matches('/').to_string();
        }

        if let Err(e) = budget.charge_entry() {
            warnings.push(warning(
                e.limit,
                path,
                "entry limit reached while reading ar",
            ));
            break;
        }

        let mut meta = MetaList::new();
        if let Some(v) = mtime {
            meta.set(MetadataKey::Mtime, v.to_string());
        }
        if let Some(v) = uid {
            meta.set(MetadataKey::Uid, v.to_string());
        }
        if let Some(v) = gid {
            meta.set(MetadataKey::Gid, v.to_string());
        }
        if let Some(v) = mode {
            meta.set(MetadataKey::Mode, format!("{v:o}"));
        }
        meta.set(MetadataKey::Size, payload.len().to_string());
        members.push(RawMember {
            name,
            meta,
            data: payload,
        });
        let next = end + (size % 2);
        if next <= pos {
            error = Some("ar parser made no progress".into());
            break;
        }
        pos = next;
    }
    (members, error, warnings)
}

/// True if the ar archive is a Debian package.
pub fn is_deb(data: &[u8]) -> bool {
    if !is_ar(data) {
        return false;
    }
    // First member name is debian-binary.
    if data.len() < 8 + 60 {
        return false;
    }
    let name = String::from_utf8_lossy(&data[8..24]);
    name.trim_end().trim_end_matches('/') == "debian-binary"
}

/// Parses a Unix ar archive or Debian package for single-artifact inspection.
pub fn parse_ar(data: &[u8], path: &str, budget: &mut reprodiff_core::Budget) -> ParsedArchive {
    let (members, error, warnings) = parse_ar_members(data, path, budget);
    let mut archive = to_archive(members);
    archive.error = error;
    archive.warnings = warnings;
    archive
}

fn to_archive(raw: Vec<RawMember>) -> ParsedArchive {
    let mut a = ParsedArchive::default();
    for (i, m) in raw.into_iter().enumerate() {
        a.members.push(Member {
            name: m.name,
            order: i,
            meta: m.meta,
            data: m.data,
            mode: None,
            has_payload: true,
            kind: NodeKind::ArchiveEntry,
            warnings: Vec::new(),
            truncated: false,
        });
    }
    a
}

impl Comparator for ArComparator {
    fn name(&self) -> &'static str {
        "ar"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_ar(left.bytes) || is_ar(right.bytes) {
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
        if !is_ar(left.bytes) || !is_ar(right.bytes) {
            return Ok(DiffNode::leaf(
                left.path,
                NodeKind::Ar,
                DiffStatus::TypeChanged,
            ));
        }
        let deb = is_deb(left.bytes) || is_deb(right.bytes);
        let kind = if deb { NodeKind::Deb } else { NodeKind::Ar };
        let (lm, le, lw) = parse_ar_members(left.bytes, left.path, ctx.budget);
        let (rm, re, rw) = parse_ar_members(right.bytes, right.path, ctx.budget);
        let lp = to_archive(lm);
        let rp = to_archive(rm);
        let mut node = DiffNode::leaf(left.path, kind, DiffStatus::Identical);
        node.warnings.extend(lw);
        node.warnings.extend(rw);
        if let Some(e) = le {
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Other("left-parse-error".into()),
                left: Some(e),
                right: None,
            });
        }
        if let Some(e) = re {
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Other("right-parse-error".into()),
                left: None,
                right: Some(e),
            });
        }
        if deb {
            // Record debian-binary version text as archive metadata.
            if let Some(m) = lp.members.iter().find(|m| m.name == "debian-binary") {
                node.metadata.push(MetadataDiff {
                    key: MetadataKey::Other("debian-binary".into()),
                    left: Some(display_bytes(&m.data).trim().to_string()),
                    right: rp
                        .members
                        .iter()
                        .find(|m| m.name == "debian-binary")
                        .map(|m| display_bytes(&m.data).trim().to_string()),
                });
                if node.metadata.last().is_some_and(|d| d.left == d.right) {
                    node.metadata.pop();
                }
            }
            let _ = nested_path;
        }
        compare_members(ctx, left.path, &lp, &rp, &mut node)?;
        let _ = diff_meta;
        finalize(&mut node);
        Ok(node)
    }
}
