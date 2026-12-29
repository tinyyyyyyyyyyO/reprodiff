//! Compression wrapper handlers: gzip, zstd, xz, and bzip2.

use std::io::{Cursor, Read};

use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, MetadataDiff,
    MetadataKey, NodeKind, Probe,
};

use crate::bzip2;
use crate::common::{
    copy_bounded, diff_meta, display_bytes, hex, nested_path, raw_status, warning, BoundedWriter,
    DecodeError, Decoded, MetaList,
};

/// Compression format handled by a wrapper comparator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapFormat {
    /// gzip.
    Gzip,
    /// zstd.
    Zstd,
    /// xz.
    Xz,
    /// bzip2.
    Bzip2,
}

impl WrapFormat {
    fn kind(self) -> NodeKind {
        match self {
            WrapFormat::Gzip => NodeKind::Gzip,
            WrapFormat::Zstd => NodeKind::Zstd,
            WrapFormat::Xz => NodeKind::Xz,
            WrapFormat::Bzip2 => NodeKind::Bzip2,
        }
    }

    fn name(self) -> &'static str {
        match self {
            WrapFormat::Gzip => "gzip",
            WrapFormat::Zstd => "zstd",
            WrapFormat::Xz => "xz",
            WrapFormat::Bzip2 => "bzip2",
        }
    }

    /// Detects the wrapper format from magic bytes.
    pub fn detect(bytes: &[u8]) -> Option<WrapFormat> {
        if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
            Some(WrapFormat::Gzip)
        } else if bytes.len() >= 4 && bytes[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
            Some(WrapFormat::Zstd)
        } else if bytes.len() >= 6 && bytes[..6] == [0xfd, b'7', b'z', b'X', b'Z', 0x00] {
            Some(WrapFormat::Xz)
        } else if bzip2::is_bzip2(bytes) {
            Some(WrapFormat::Bzip2)
        } else {
            None
        }
    }
}

/// Comparator for one compression wrapper format.
#[derive(Clone, Copy, Debug)]
pub struct CompressionComparator {
    format: WrapFormat,
}

impl CompressionComparator {
    /// Creates a comparator for the given wrapper format.
    pub const fn new(format: WrapFormat) -> Self {
        CompressionComparator { format }
    }
}

/// gzip comparator.
pub const GZIP: CompressionComparator = CompressionComparator::new(WrapFormat::Gzip);
/// zstd comparator.
pub const ZSTD: CompressionComparator = CompressionComparator::new(WrapFormat::Zstd);
/// xz comparator.
pub const XZ: CompressionComparator = CompressionComparator::new(WrapFormat::Xz);
/// bzip2 comparator.
pub const BZIP2: CompressionComparator = CompressionComparator::new(WrapFormat::Bzip2);

/// gzip header fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GzipHeader {
    /// Compression method byte.
    pub method: u8,
    /// Flags byte.
    pub flags: u8,
    /// Modification time.
    pub mtime: u32,
    /// Extra flags.
    pub xfl: u8,
    /// Operating system byte.
    pub os: u8,
    /// Extra field.
    pub extra: Option<Vec<u8>>,
    /// Original file name.
    pub filename: Option<Vec<u8>>,
    /// Comment.
    pub comment: Option<Vec<u8>>,
    /// Header length in bytes.
    pub header_len: usize,
}

fn read_cstr(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let start = *pos;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        if b == 0 {
            return Some(data[start..*pos - 1].to_vec());
        }
    }
    None
}

/// Parses the first gzip member header.
pub fn parse_gzip_header(data: &[u8]) -> Option<GzipHeader> {
    if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b {
        return None;
    }
    let flags = data[3];
    let mut h = GzipHeader {
        method: data[2],
        flags,
        mtime: u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
        xfl: data[8],
        os: data[9],
        ..GzipHeader::default()
    };
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        if pos + 2 > data.len() {
            return None;
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > data.len() {
            return None;
        }
        h.extra = Some(data[pos..pos + xlen].to_vec());
        pos += xlen;
    }
    if flags & 0x08 != 0 {
        h.filename = Some(read_cstr(data, &mut pos)?);
    }
    if flags & 0x10 != 0 {
        h.comment = Some(read_cstr(data, &mut pos)?);
    }
    if flags & 0x02 != 0 {
        if pos + 2 > data.len() {
            return None;
        }
        pos += 2;
    }
    h.header_len = pos;
    Some(h)
}

fn gzip_meta(data: &[u8]) -> MetaList {
    let mut m = MetaList::new();
    if let Some(h) = parse_gzip_header(data) {
        m.set(MetadataKey::Mtime, h.mtime.to_string());
        m.set(MetadataKey::GzipOs, h.os.to_string());
        if let Some(f) = &h.filename {
            m.set(MetadataKey::GzipFilename, display_bytes(f));
        }
        m.set(MetadataKey::CompressionMethod, h.method.to_string());
        m.set(
            MetadataKey::Other("gzip-flags".into()),
            format!("{:#04x}", h.flags),
        );
        m.set(MetadataKey::Other("gzip-xfl".into()), h.xfl.to_string());
        if let Some(c) = &h.comment {
            m.set(MetadataKey::Other("gzip-comment".into()), display_bytes(c));
        }
        if let Some(e) = &h.extra {
            m.set(MetadataKey::Other("gzip-extra".into()), hex(e));
        }
    }
    m
}

fn wrapper_meta(format: WrapFormat, data: &[u8]) -> MetaList {
    match format {
        WrapFormat::Gzip => gzip_meta(data),
        WrapFormat::Bzip2 => {
            let mut m = MetaList::new();
            if let Some(h) = bzip2::header(data) {
                m.set(
                    MetadataKey::Other("bzip2-block-size".into()),
                    h.level.to_string(),
                );
            }
            m
        }
        WrapFormat::Xz => {
            let mut m = MetaList::new();
            if data.len() >= 8 {
                m.set(
                    MetadataKey::Other("xz-stream-flags".into()),
                    hex(&data[6..8]),
                );
                m.set(
                    MetadataKey::Other("xz-check".into()),
                    (data[7] & 0x0f).to_string(),
                );
            }
            m
        }
        WrapFormat::Zstd => {
            let mut m = MetaList::new();
            if data.len() >= 5 {
                let d = data[4];
                m.set(
                    MetadataKey::Other("zstd-frame-header".into()),
                    format!("{d:#04x}"),
                );
                m.set(
                    MetadataKey::Other("zstd-content-checksum".into()),
                    ((d >> 2) & 1).to_string(),
                );
            }
            m
        }
    }
}

/// Decompresses a wrapper stream with budget bounds.
pub fn decompress_bounded(
    format: WrapFormat,
    data: &[u8],
    budget: &mut reprodiff_core::Budget,
) -> Decoded {
    let mut writer = BoundedWriter::new(budget, data.len() as u64);
    let result: Result<(), DecodeError> = match format {
        WrapFormat::Gzip => {
            let mut dec = flate2::bufread::MultiGzDecoder::new(data);
            copy_bounded(&mut dec, &mut writer)
        }
        WrapFormat::Zstd => decompress_zstd(data, &mut writer),
        WrapFormat::Xz => {
            let mut input = Cursor::new(data);
            match lzma_rs::xz_decompress(&mut input, &mut writer) {
                Ok(()) => Ok(()),
                Err(e) => {
                    if let Some(hit) = crate::common::writer_limit(&writer) {
                        Err(DecodeError::Limit(hit))
                    } else {
                        Err(DecodeError::Corrupt(e.to_string()))
                    }
                }
            }
        }
        WrapFormat::Bzip2 => match bzip2::decompress(data, &mut writer) {
            Ok(_) => Ok(()),
            Err(bzip2::BzError::Sink(_, msg)) => {
                if let Some(hit) = crate::common::writer_limit(&writer) {
                    Err(DecodeError::Limit(hit))
                } else {
                    Err(DecodeError::Corrupt(msg))
                }
            }
            Err(e) => {
                if let Some(hit) = crate::common::writer_limit(&writer) {
                    Err(DecodeError::Limit(hit))
                } else {
                    Err(DecodeError::Corrupt(e.to_string()))
                }
            }
        },
    };
    match result {
        Ok(()) => Decoded {
            bytes: writer.into_inner(),
            limit: None,
            corrupt: None,
        },
        Err(DecodeError::Limit(l)) => Decoded {
            bytes: writer.into_inner(),
            limit: Some(l),
            corrupt: None,
        },
        Err(DecodeError::Corrupt(m)) => {
            let limit = crate::common::writer_limit(&writer);
            let corrupt = if limit.is_some() { None } else { Some(m) };
            Decoded {
                bytes: writer.into_inner(),
                limit,
                corrupt,
            }
        }
    }
}

struct CountingCursor<'a> {
    inner: Cursor<&'a [u8]>,
    count: u64,
}

impl Read for CountingCursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

fn decompress_zstd(data: &[u8], writer: &mut BoundedWriter<'_>) -> Result<(), DecodeError> {
    let mut pos = 0usize;
    let mut frames = 0usize;
    while pos < data.len() {
        let rest = &data[pos..];
        if rest.len() >= 4 && rest[..4] == [0x50, 0x2a, 0x4d, 0x18] {
            // Skippable frame.
            if rest.len() < 8 {
                return Err(DecodeError::Corrupt("truncated skippable frame".into()));
            }
            let n = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
            pos = pos.saturating_add(8).saturating_add(n);
            if pos > data.len() {
                return Err(DecodeError::Corrupt("truncated skippable frame".into()));
            }
            continue;
        }
        if rest.iter().all(|&b| b == 0) && frames > 0 {
            break;
        }
        let mut cursor = CountingCursor {
            inner: Cursor::new(rest),
            count: 0,
        };
        {
            let mut dec = match ruzstd::decoding::StreamingDecoder::new(&mut cursor) {
                Ok(d) => d,
                Err(e) => {
                    if frames == 0 {
                        return Err(DecodeError::Corrupt(e.to_string()));
                    }
                    break;
                }
            };
            copy_bounded(&mut dec, writer)?;
        }
        let consumed = cursor.count as usize;
        frames += 1;
        if consumed == 0 {
            return Err(DecodeError::Corrupt("zstd decoder made no progress".into()));
        }
        pos += consumed;
    }
    if frames == 0 {
        return Err(DecodeError::Corrupt("no zstd frame".into()));
    }
    Ok(())
}

impl Comparator for CompressionComparator {
    fn name(&self) -> &'static str {
        self.format.name()
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        let l = WrapFormat::detect(left.bytes) == Some(self.format);
        let r = WrapFormat::detect(right.bytes) == Some(self.format);
        if l || r {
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
        let format = self.format;
        let kind = format.kind();
        let l_ok = WrapFormat::detect(left.bytes) == Some(format);
        let r_ok = WrapFormat::detect(right.bytes) == Some(format);
        if !l_ok || !r_ok {
            let mut node = DiffNode::leaf(left.path, kind, DiffStatus::TypeChanged);
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Other("detected-format".into()),
                left: Some(if l_ok { format.name() } else { "other" }.into()),
                right: Some(if r_ok { format.name() } else { "other" }.into()),
            });
            return Ok(node);
        }

        let mut node = DiffNode::leaf(left.path, kind, DiffStatus::Identical);
        let ld = decompress_bounded(format, left.bytes, ctx.budget);
        let rd = decompress_bounded(format, right.bytes, ctx.budget);

        // Compare decompressed payloads before considering wrapper metadata.
        let left_decoded = crate::common::digest(&ld.bytes);
        let right_decoded = crate::common::digest(&rd.bytes);
        let same_decoded = left_decoded == right_decoded && ld.bytes == rd.bytes;

        let lm = wrapper_meta(format, left.bytes);
        let rm = wrapper_meta(format, right.bytes);
        node.metadata = diff_meta(&lm, &rm);

        for (side, d) in [("left", &ld), ("right", &rd)] {
            if let Some(l) = &d.limit {
                node.warnings.push(warning(
                    l.limit,
                    left.path,
                    format!("{side} {name} decompression stopped", name = format.name()),
                ));
            }
            if let Some(c) = &d.corrupt {
                node.metadata.push(MetadataDiff {
                    key: MetadataKey::Other(format!("{side}-decompress-error")),
                    left: if side == "left" {
                        Some(c.clone())
                    } else {
                        None
                    },
                    right: if side == "right" {
                        Some(c.clone())
                    } else {
                        None
                    },
                });
            }
        }

        let truncated = ld.limit.is_some() || rd.limit.is_some();
        let corrupt = ld.corrupt.is_some() || rd.corrupt.is_some();

        if corrupt {
            // Fall back to raw byte comparison of the compressed streams.
            if left.bytes != right.bytes {
                node.status = DiffStatus::Modified;
            }
            crate::common::finalize(&mut node);
            if left.bytes != right.bytes {
                node.status = DiffStatus::Modified;
            }
            return Ok(node);
        }

        let child_path = nested_path(left.path, format.name());
        let next_depth = ctx.depth.saturating_add(1);
        let mut child = if same_decoded && !truncated {
            DiffNode::leaf(child_path, NodeKind::Binary, DiffStatus::Identical)
        } else if let Err(e) = ctx.budget.check_depth(next_depth) {
            let mut c = DiffNode::leaf(
                child_path,
                NodeKind::Binary,
                raw_status(&ld.bytes, &rd.bytes),
            );
            c.warnings
                .push(warning(e.limit, left.path, "depth limit reached"));
            c
        } else {
            ctx.dispatcher.compare_nested(
                ctx.budget,
                next_depth,
                Artifact {
                    path: &child_path,
                    bytes: &ld.bytes,
                    mode: left.mode,
                },
                Artifact {
                    path: &child_path,
                    bytes: &rd.bytes,
                    mode: right.mode,
                },
            )?
        };
        // Record the decompressed digests so the classifier can distinguish
        // compression-only changes, including wrappers stored inside archives.
        child.left_digest = Some(left_decoded);
        child.right_digest = Some(right_decoded);
        if truncated {
            child.status = if same_decoded {
                child.status
            } else {
                DiffStatus::Modified
            };
        }
        let child_diff = child.status != DiffStatus::Identical || !child.warnings.is_empty();
        node.children.push(child);

        if left.bytes != right.bytes || child_diff || !node.metadata.is_empty() {
            node.status = DiffStatus::Modified;
        }
        if !node.warnings.is_empty() {
            node.status = DiffStatus::Modified;
        }
        // Identical decompressed content with different compressed bytes is
        // still a modification of the wrapper; metadata captures header fields.
        if same_decoded && !truncated && left.bytes != right.bytes && node.metadata.is_empty() {
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Other("compressed-bytes".into()),
                left: Some(format!("{} bytes", left.bytes.len())),
                right: Some(format!("{} bytes", right.bytes.len())),
            });
        }
        Ok(node)
    }
}

// Silence unused import if Read is only used through trait methods.
#[allow(unused_imports)]
use Read as _;
