//! zip archive handler, including .whl, .jar, and .crate files.

use std::io::{Cursor, Read};

use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, MetadataKey,
    NodeKind, Probe,
};
use zip::HasZipMetadata;

use crate::common::{
    compare_members, diff_meta, display_bytes, finalize, hex, warning, BoundedWriter, DecodeError,
    Member, MetaList, ParsedArchive,
};

/// Comparator for zip archives.
#[derive(Clone, Copy, Debug, Default)]
pub struct ZipComparator;

/// True if the buffer starts with a zip local header, empty EOCD, or spanned marker.
pub fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4
        && data[0] == b'P'
        && data[1] == b'K'
        && matches!((data[2], data[3]), (3, 4) | (5, 6) | (7, 8))
}

fn method_code(m: zip::CompressionMethod) -> u16 {
    #[allow(deprecated)]
    m.to_u16()
}

fn dos_datetime(dt: zip::DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn extra_unix_mtime(extra: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + len > extra.len() {
            break;
        }
        let body = &extra[pos..pos + len];
        if id == 0x5455 && body.len() >= 5 && body[0] & 1 != 0 {
            return Some(u32::from_le_bytes([body[1], body[2], body[3], body[4]]));
        }
        pos += len;
    }
    None
}

fn extra_unix_ids(extra: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut pos = 0usize;
    let mut uid = None;
    let mut gid = None;
    while pos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + len > extra.len() {
            break;
        }
        let body = &extra[pos..pos + len];
        // Info-ZIP Unix extra field 0x7875: version, uid size, uid, gid size, gid
        if id == 0x7875 && body.len() >= 4 {
            let mut p = 1usize;
            let us = body[p] as usize;
            p += 1;
            if p + us <= body.len() && us <= 4 {
                let mut b = [0u8; 4];
                b[..us].copy_from_slice(&body[p..p + us]);
                uid = Some(u32::from_le_bytes(b));
                p += us;
                if p < body.len() {
                    let gs = body[p] as usize;
                    p += 1;
                    if p + gs <= body.len() && gs <= 4 {
                        let mut g = [0u8; 4];
                        g[..gs].copy_from_slice(&body[p..p + gs]);
                        gid = Some(u32::from_le_bytes(g));
                    }
                }
            }
        }
        pos += len;
    }
    (uid, gid)
}

fn inflate_raw(data: &[u8], writer: &mut BoundedWriter<'_>) -> Result<(), DecodeError> {
    use flate2::{Decompress, FlushDecompress, Status};
    let mut d = Decompress::new(false);
    let mut out = [0u8; 32 * 1024];
    let mut in_pos = 0usize;
    loop {
        let before_in = d.total_in();
        let before_out = d.total_out();
        let status = d
            .decompress(&data[in_pos..], &mut out, FlushDecompress::None)
            .map_err(|e| DecodeError::Corrupt(e.to_string()))?;
        let consumed = (d.total_in() - before_in) as usize;
        let produced = (d.total_out() - before_out) as usize;
        in_pos += consumed;
        if produced > 0 {
            use std::io::Write;
            if writer.write_all(&out[..produced]).is_err() {
                if let Some(hit) = crate::common::writer_limit(writer) {
                    return Err(DecodeError::Limit(hit));
                }
                return Err(DecodeError::Corrupt("output failed".into()));
            }
        }
        if status == Status::StreamEnd {
            return Ok(());
        }
        if consumed == 0 && produced == 0 {
            return Err(DecodeError::Corrupt("deflate stream truncated".into()));
        }
    }
}

fn decode_member(
    method: u16,
    compressed: &[u8],
    budget: &mut reprodiff_core::Budget,
) -> (
    Vec<u8>,
    Vec<reprodiff_core::TruncationWarning>,
    bool,
    Option<String>,
) {
    let mut warnings = Vec::new();
    match method {
        0 => (compressed.to_vec(), warnings, false, None),
        8 => {
            let mut w = BoundedWriter::new(budget, compressed.len() as u64);
            let res = inflate_raw(compressed, &mut w);
            finish_decode(res, w, &mut warnings)
        }
        12 => {
            let mut w = BoundedWriter::new(budget, compressed.len() as u64);
            let res = match crate::bzip2::decompress(compressed, &mut w) {
                Ok(_) => Ok(()),
                Err(e) => {
                    if let Some(hit) = crate::common::writer_limit(&w) {
                        Err(DecodeError::Limit(hit))
                    } else {
                        Err(DecodeError::Corrupt(e.to_string()))
                    }
                }
            };
            finish_decode(res, w, &mut warnings)
        }
        93 => {
            let mut w = BoundedWriter::new(budget, compressed.len() as u64);
            let mut cursor = Cursor::new(compressed);
            let res = match ruzstd::decoding::StreamingDecoder::new(&mut cursor) {
                Ok(mut dec) => crate::common::copy_bounded(&mut dec, &mut w),
                Err(e) => Err(DecodeError::Corrupt(e.to_string())),
            };
            finish_decode(res, w, &mut warnings)
        }
        14 => {
            // zip LZMA: 4 byte header then lzma stream
            let mut w = BoundedWriter::new(budget, compressed.len() as u64);
            let body = if compressed.len() > 4 {
                &compressed[4..]
            } else {
                compressed
            };
            let mut input = std::io::BufReader::new(body);
            let res = match lzma_rs::lzma_decompress(&mut input, &mut w) {
                Ok(()) => Ok(()),
                Err(e) => {
                    if let Some(hit) = crate::common::writer_limit(&w) {
                        Err(DecodeError::Limit(hit))
                    } else {
                        Err(DecodeError::Corrupt(e.to_string()))
                    }
                }
            };
            finish_decode(res, w, &mut warnings)
        }
        _ => {
            // Unsupported method: compare compressed bytes.
            (compressed.to_vec(), warnings, false, None)
        }
    }
}

fn finish_decode(
    res: Result<(), DecodeError>,
    w: BoundedWriter<'_>,
    warnings: &mut Vec<reprodiff_core::TruncationWarning>,
) -> (
    Vec<u8>,
    Vec<reprodiff_core::TruncationWarning>,
    bool,
    Option<String>,
) {
    match res {
        Ok(()) => (w.into_inner(), std::mem::take(warnings), false, None),
        Err(DecodeError::Limit(l)) => {
            warnings.push(warning(l.limit, "", "zip member decompression stopped"));
            // Drop expanded bytes on limit: keeping them would retain a zip-bomb
            // sized buffer even after truncation.
            drop(w);
            (Vec::new(), std::mem::take(warnings), true, None)
        }
        Err(DecodeError::Corrupt(m)) => {
            let limit = crate::common::writer_limit(&w);
            if let Some(l) = limit {
                warnings.push(warning(l.limit, "", "zip member decompression stopped"));
                (w.into_inner(), std::mem::take(warnings), true, None)
            } else {
                (w.into_inner(), std::mem::take(warnings), false, Some(m))
            }
        }
    }
}

/// Parses a zip archive.
pub fn parse_zip(data: &[u8], path: &str, budget: &mut reprodiff_core::Budget) -> ParsedArchive {
    let mut archive = ParsedArchive::new_empty();
    let cursor = Cursor::new(data);
    let mut za = match zip::ZipArchive::new(cursor) {
        Ok(z) => z,
        Err(e) => {
            archive.error = Some(e.to_string());
            return archive;
        }
    };
    let comment = za.comment().to_vec();
    if !comment.is_empty() {
        archive.meta.set(
            MetadataKey::Other("zip-comment".into()),
            display_bytes(&comment),
        );
    }
    let n = za.len();
    for i in 0..n {
        if let Err(e) = budget.charge_entry() {
            archive.warnings.push(warning(
                e.limit,
                path,
                "entry limit reached while reading zip",
            ));
            break;
        }
        let mut file = match za.by_index_raw(i) {
            Ok(f) => f,
            Err(e) => {
                archive.error = Some(e.to_string());
                break;
            }
        };
        let md = file.get_metadata();
        let name = display_bytes(file.name_raw());
        let method = method_code(file.compression());
        let encrypted = file.encrypted();
        let external = md.external_attributes;
        let extra = file.extra_data().unwrap_or(&[]).to_vec();
        let crc = file.crc32();
        let usize_ = file.size();
        let csize = file.compressed_size();
        let dt = file.last_modified();
        let unix_mode = file.unix_mode();
        let is_symlink = file.is_symlink();
        let is_dir = file.is_dir();

        let mut compressed = Vec::new();
        if let Err(e) = file.read_to_end(&mut compressed) {
            archive.error = Some(e.to_string());
        }
        drop(file);

        let mut meta = MetaList::new();
        if let Some(t) = extra_unix_mtime(&extra) {
            meta.set(MetadataKey::Mtime, t.to_string());
        } else if let Some(dt) = dt {
            meta.set(MetadataKey::Mtime, dos_datetime(dt));
        }
        if let Some(dt) = dt {
            meta.set(MetadataKey::Other("zip-dos-time".into()), dos_datetime(dt));
        }
        meta.set(MetadataKey::CompressionMethod, method.to_string());
        meta.set(
            MetadataKey::ZipExternalAttributes,
            format!("{external:#010x}"),
        );
        if let Some(mode) = unix_mode {
            meta.set(MetadataKey::Mode, format!("{mode:o}"));
        }
        meta.set(MetadataKey::Size, usize_.to_string());
        meta.set(
            MetadataKey::Other("zip-compressed-size".into()),
            csize.to_string(),
        );
        meta.set(MetadataKey::Other("zip-crc32".into()), format!("{crc:08x}"));
        let (uid, gid) = extra_unix_ids(&extra);
        if let Some(u) = uid {
            meta.set(MetadataKey::Uid, u.to_string());
        }
        if let Some(g) = gid {
            meta.set(MetadataKey::Gid, g.to_string());
        }
        if encrypted {
            meta.set(MetadataKey::Other("zip-encrypted".into()), "true");
        }
        if !extra.is_empty() {
            meta.set(MetadataKey::Other("zip-extra".into()), hex(&extra));
        }

        let mut warnings = Vec::new();
        let mut truncated = false;
        let mut payload = Vec::new();
        let mut has_payload = !is_dir;
        if encrypted {
            payload = compressed;
        } else if has_payload {
            // Refuse to expand members whose declared size already exceeds the
            // compression-ratio or remaining uncompressed budget. Without this
            // check, a zip bomb can still allocate ~ratio * compressed_len
            // (hundreds of MiB under the ADR defaults) before BoundedWriter stops.
            let ratio_limit = u64::from(budget.limits().max_compression_ratio);
            let remaining = budget
                .limits()
                .max_uncompressed_bytes
                .saturating_sub(budget.uncompressed_bytes());
            let declared = usize_;
            let csz = csize.max(1);
            let declared_over_ratio = declared > 0 && declared / csz > ratio_limit;
            let declared_over_budget = declared > remaining;
            if !encrypted && method != 0 && (declared_over_ratio || declared_over_budget) {
                let limit = if declared_over_ratio {
                    reprodiff_core::LimitKind::CompressionRatio
                } else {
                    reprodiff_core::LimitKind::UncompressedBytes
                };
                warnings.push(warning(
                    limit,
                    &crate::common::nested_path(path, &name),
                    format!(
                        "zip member declared uncompressed size {declared} exceeds limits before decompression (compressed {csize})"
                    ),
                ));
                truncated = true;
                payload = Vec::new();
                // Charge nothing: we did not expand.
            } else {
                let (bytes, w, trunc, err) = decode_member(method, &compressed, budget);
                payload = bytes;
                warnings = w;
                for w in &mut warnings {
                    w.path = crate::common::nested_path(path, &name);
                }
                truncated = trunc;
                if let Some(e) = err {
                    meta.set(MetadataKey::Other("zip-decode-error".into()), e);
                } else if !trunc && (method == 0 || matches!(method, 8 | 12 | 93 | 14)) {
                    let actual = crc32fast::hash(&payload);
                    if actual != crc && !payload.is_empty()
                        || (crc != 0 && actual != crc && payload.is_empty())
                    {
                        meta.set(
                            MetadataKey::Other("zip-crc-mismatch".into()),
                            format!("{actual:08x}"),
                        );
                    }
                }
            } // end else (declared size ok)
        }
        if is_symlink {
            meta.set(MetadataKey::SymlinkTarget, display_bytes(&payload));
        }
        let kind = if is_symlink {
            NodeKind::Symlink
        } else {
            NodeKind::ArchiveEntry
        };
        if is_dir {
            has_payload = false;
        }
        archive.members.push(Member {
            name,
            order: i,
            meta,
            data: payload,
            mode: unix_mode,
            has_payload,
            kind,
            warnings,
            truncated,
        });
    }
    archive
}

trait EmptyArchive {
    fn new_empty() -> Self;
}
impl EmptyArchive for ParsedArchive {
    fn new_empty() -> Self {
        ParsedArchive::default()
    }
}

impl Comparator for ZipComparator {
    fn name(&self) -> &'static str {
        "zip"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_zip(left.bytes) || is_zip(right.bytes) {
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
        if !is_zip(left.bytes) || !is_zip(right.bytes) {
            return Ok(DiffNode::leaf(
                left.path,
                NodeKind::Zip,
                DiffStatus::TypeChanged,
            ));
        }
        let lp = parse_zip(left.bytes, left.path, ctx.budget);
        let rp = parse_zip(right.bytes, right.path, ctx.budget);
        let mut node = DiffNode::leaf(left.path, NodeKind::Zip, DiffStatus::Identical);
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
