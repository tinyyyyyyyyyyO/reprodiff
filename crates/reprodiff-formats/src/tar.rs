//! tar archive handler: POSIX ustar, PAX, and GNU formats.

use std::collections::BTreeMap;

use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, MetadataKey,
    NodeKind, Probe,
};

use crate::common::{
    compare_members, diff_meta, display_bytes, finalize, warning, Member, MetaList, ParsedArchive,
};

/// Comparator for tar archives.
#[derive(Clone, Copy, Debug, Default)]
pub struct TarComparator;

const BLOCK: usize = 512;

/// True if the buffer looks like a tar archive.
pub fn is_tar(data: &[u8]) -> bool {
    if data.len() < BLOCK {
        return false;
    }
    let magic = &data[257..263.min(data.len())];
    if magic.starts_with(b"ustar") {
        return true;
    }
    // GNU tar without magic but with a valid checksum.
    checksum_ok(&data[..BLOCK]) && data[156] != 0 && looks_like_header(&data[..BLOCK])
}

fn looks_like_header(h: &[u8]) -> bool {
    // size field octal or base-256, and name non-empty
    h[0] != 0 && parse_number(&h[124..136]).is_some()
}

fn checksum_ok(h: &[u8]) -> bool {
    let stored = match parse_number(&h[148..156]) {
        Some(v) => v,
        None => return false,
    };
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, &b) in h.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += u64::from(v);
        signed += i64::from(v as i8);
    }
    stored == unsigned || stored as i64 == signed
}

fn parse_number(field: &[u8]) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    if field[0] & 0x80 != 0 {
        // base-256
        let mut v: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            v = v.checked_shl(8)?.checked_add(u64::from(b))?;
        }
        return Some(v);
    }
    let s = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<u8>>();
    if s.is_empty() {
        return Some(0);
    }
    let mut v: u64 = 0;
    for b in s {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn cstr(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

fn parse_pax(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let rest = &data[pos..];
        let sp = match rest.iter().position(|&b| b == b' ') {
            Some(i) => i,
            None => break,
        };
        let len: usize = match std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|s| s.parse().ok())
        {
            Some(n) if n > sp + 1 => n,
            _ => break,
        };
        if pos + len > data.len() {
            break;
        }
        let record = &data[pos + sp + 1..pos + len];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&record[..eq]).into_owned();
            let val = display_bytes(&record[eq + 1..]);
            out.push((key, val));
        }
        pos += len;
    }
    out
}

/// Parses a tar archive.
pub fn parse_tar(data: &[u8], path: &str, budget: &mut reprodiff_core::Budget) -> ParsedArchive {
    let mut archive = ParsedArchive::default();
    let mut pos = 0usize;
    let mut global_pax: Vec<(String, String)> = Vec::new();
    let mut next_pax: Vec<(String, String)> = Vec::new();
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut order = 0usize;
    let mut zero_blocks = 0usize;
    let mut format_flags: BTreeMap<&'static str, bool> = BTreeMap::new();

    while pos + BLOCK <= data.len() {
        let h = &data[pos..pos + BLOCK];
        if h.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            pos += BLOCK;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        if !checksum_ok(h) {
            archive
                .meta
                .set(MetadataKey::Other("tar-checksum".into()), "invalid");
            // Continue if the header still looks structured; otherwise stop.
            if parse_number(&h[124..136]).is_none() {
                archive.error = Some("invalid tar header checksum".into());
                break;
            }
        }
        let size = match parse_number(&h[124..136]) {
            Some(s) => s,
            None => {
                archive.error = Some("invalid tar size field".into());
                break;
            }
        };
        let data_start = pos + BLOCK;
        let size_usize = match usize::try_from(size) {
            Ok(s) => s,
            Err(_) => {
                archive.error = Some("tar size overflow".into());
                break;
            }
        };
        if data_start.saturating_add(size_usize) > data.len() {
            archive.error = Some("truncated tar member".into());
            // keep going with available bytes
        }
        let avail_end = data_start.saturating_add(size_usize).min(data.len());
        let payload = &data[data_start.min(data.len())..avail_end];
        let padded = size_usize.div_ceil(BLOCK).saturating_mul(BLOCK);
        let next = data_start.saturating_add(padded);

        let typeflag = h[156];
        match typeflag {
            b'g' => {
                global_pax.extend(parse_pax(payload));
                format_flags.insert("pax", true);
                pos = next.max(pos + BLOCK);
                continue;
            }
            b'x' => {
                next_pax = parse_pax(payload);
                format_flags.insert("pax", true);
                pos = next.max(pos + BLOCK);
                continue;
            }
            b'L' => {
                long_name = Some(cstr(payload).to_vec());
                format_flags.insert("gnu", true);
                pos = next.max(pos + BLOCK);
                continue;
            }
            b'K' => {
                long_link = Some(cstr(payload).to_vec());
                format_flags.insert("gnu", true);
                pos = next.max(pos + BLOCK);
                continue;
            }
            _ => {}
        }

        if let Err(e) = budget.charge_entry() {
            archive.warnings.push(warning(
                e.limit,
                path,
                "entry limit reached while reading tar",
            ));
            break;
        }

        let mut name_bytes = if let Some(n) = long_name.take() {
            n
        } else {
            let prefix = cstr(&h[345..500]);
            let name = cstr(&h[0..100]);
            if !prefix.is_empty() && h[257..262] == *b"ustar" {
                let mut v = prefix.to_vec();
                v.push(b'/');
                v.extend_from_slice(name);
                v
            } else {
                name.to_vec()
            }
        };
        let mut link_bytes = long_link
            .take()
            .unwrap_or_else(|| cstr(&h[157..257]).to_vec());

        let mut pax: Vec<(String, String)> = global_pax.clone();
        pax.append(&mut next_pax);

        for (k, v) in &pax {
            if k == "path" {
                name_bytes = v.as_bytes().to_vec();
            } else if k == "linkpath" {
                link_bytes = v.as_bytes().to_vec();
            }
        }

        let magic = &h[257..263];
        if magic.starts_with(b"ustar") {
            if h[263..265] == *b" \0" || &h[263..265] == b" \0" {
                format_flags.insert("ustar", true);
            }
            if &h[257..265] == b"ustar  \0" {
                format_flags.insert("gnu", true);
            }
        }

        let mut meta = MetaList::new();
        let mode = pax_num(&pax, "mode").or_else(|| parse_number(&h[100..108]));
        let uid = pax_num(&pax, "uid").or_else(|| parse_number(&h[108..116]));
        let gid = pax_num(&pax, "gid").or_else(|| parse_number(&h[116..124]));
        let mtime =
            pax_str(&pax, "mtime").or_else(|| parse_number(&h[136..148]).map(|v| v.to_string()));
        if let Some(v) = mode {
            meta.set(MetadataKey::Mode, format!("{v:o}"));
        }
        if let Some(v) = uid {
            meta.set(MetadataKey::Uid, v.to_string());
        }
        if let Some(v) = gid {
            meta.set(MetadataKey::Gid, v.to_string());
        }
        if let Some(v) = mtime {
            meta.set(MetadataKey::Mtime, v);
        }
        let uname = pax_str(&pax, "uname").unwrap_or_else(|| display_bytes(cstr(&h[265..297])));
        let gname = pax_str(&pax, "gname").unwrap_or_else(|| display_bytes(cstr(&h[297..329])));
        meta.set(MetadataKey::Uname, uname);
        meta.set(MetadataKey::Gname, gname);
        let pax_size = pax_num(&pax, "size");
        let effective_size = pax_size.unwrap_or(size);
        meta.set(MetadataKey::Size, effective_size.to_string());
        meta.set(
            MetadataKey::Other("tar-typeflag".into()),
            typeflag_name(typeflag),
        );
        for (k, v) in &pax {
            meta.set(MetadataKey::PaxHeader(k.clone()), v.clone());
        }

        let is_link = typeflag == b'2' || typeflag == b'1';
        if typeflag == b'2' {
            meta.set(MetadataKey::SymlinkTarget, display_bytes(&link_bytes));
        } else if typeflag == b'1' {
            meta.set(
                MetadataKey::Other("hardlink-target".into()),
                display_bytes(&link_bytes),
            );
        }

        let kind = if typeflag == b'2' {
            NodeKind::Symlink
        } else {
            NodeKind::ArchiveEntry
        };
        let has_payload = matches!(typeflag, 0 | b'0' | b'7' | b'S');
        let member_data = if has_payload {
            payload.to_vec()
        } else {
            Vec::new()
        };

        archive.members.push(Member {
            name: display_bytes(&name_bytes),
            order,
            meta,
            data: member_data,
            mode: mode.map(|m| m as u32),
            has_payload,
            kind,
            warnings: Vec::new(),
            truncated: avail_end < data_start.saturating_add(size_usize),
        });
        let _ = is_link;
        order += 1;
        if next <= pos {
            archive.error = Some("tar parser made no progress".into());
            break;
        }
        pos = next;
    }

    if zero_blocks >= 2 && pos < data.len() && data[pos..].iter().all(|&b| b == 0) {
        archive.meta.set(
            MetadataKey::Other("tar-padding".into()),
            (data.len() - pos).to_string(),
        );
    } else if pos < data.len() && data[pos..].iter().any(|&b| b != 0) && archive.error.is_none() {
        archive.meta.set(
            MetadataKey::Other("tar-trailing-bytes".into()),
            (data.len() - pos).to_string(),
        );
    }
    let fmt = if format_flags.get("pax").copied().unwrap_or(false) {
        "pax"
    } else if format_flags.get("gnu").copied().unwrap_or(false) {
        "gnu"
    } else {
        "ustar"
    };
    archive
        .meta
        .set(MetadataKey::Other("tar-format".into()), fmt);
    archive
}

fn pax_str(pax: &[(String, String)], key: &str) -> Option<String> {
    pax.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

fn pax_num(pax: &[(String, String)], key: &str) -> Option<u64> {
    pax_str(pax, key)
        .and_then(|v| v.parse::<f64>().ok())
        .map(|v| v as u64)
}

fn typeflag_name(t: u8) -> String {
    match t {
        0 | b'0' => "file".into(),
        b'1' => "hardlink".into(),
        b'2' => "symlink".into(),
        b'3' => "char".into(),
        b'4' => "block".into(),
        b'5' => "directory".into(),
        b'6' => "fifo".into(),
        b'7' => "contiguous".into(),
        b'S' => "sparse".into(),
        other => format!("{other:#04x}"),
    }
}

impl Comparator for TarComparator {
    fn name(&self) -> &'static str {
        "tar"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_tar(left.bytes) || is_tar(right.bytes) {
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
        let l_ok = is_tar(left.bytes);
        let r_ok = is_tar(right.bytes);
        if !l_ok || !r_ok {
            let node = DiffNode::leaf(left.path, NodeKind::Tar, DiffStatus::TypeChanged);
            return Ok(node);
        }
        let lp = parse_tar(left.bytes, left.path, ctx.budget);
        let rp = parse_tar(right.bytes, right.path, ctx.budget);
        let mut node = DiffNode::leaf(left.path, NodeKind::Tar, DiffStatus::Identical);
        node.metadata = diff_meta(&lp.meta, &rp.meta);
        node.warnings.extend(lp.warnings.iter().cloned());
        node.warnings.extend(rp.warnings.iter().cloned());
        if let Some(e) = &lp.error {
            node.metadata.push(reprodiff_core::MetadataDiff {
                key: MetadataKey::Other("left-parse-error".into()),
                left: Some(e.clone()),
                right: None,
            });
        }
        if let Some(e) = &rp.error {
            node.metadata.push(reprodiff_core::MetadataDiff {
                key: MetadataKey::Other("right-parse-error".into()),
                left: None,
                right: Some(e.clone()),
            });
        }
        compare_members(ctx, left.path, &lp, &rp, &mut node)?;
        if (lp.error.is_some() || rp.error.is_some()) && left.bytes != right.bytes {
            node.status = DiffStatus::Modified;
        }
        finalize(&mut node);
        Ok(node)
    }
}
