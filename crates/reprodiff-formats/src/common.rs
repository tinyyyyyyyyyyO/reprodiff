//! Shared helpers for archive and compression handlers: bounded output,
//! metadata bookkeeping, member matching, and nested recursion.

use std::io::{self, Write};

use reprodiff_core::{
    Artifact, Budget, CompareContext, CompareError, DiffNode, DiffStatus, LimitExceeded, LimitKind,
    MetadataDiff, MetadataKey, NodeKind, TruncationWarning,
};

/// Ordered list of metadata fields rendered for display.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetaList(pub Vec<(MetadataKey, String)>);

impl MetaList {
    /// Creates an empty list.
    pub fn new() -> Self {
        MetaList(Vec::new())
    }

    /// Sets a field, replacing any earlier value with the same key.
    pub fn set(&mut self, key: MetadataKey, value: impl Into<String>) {
        let value = value.into();
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.0.push((key, value));
        }
    }

    /// Returns the value of a field.
    pub fn get(&self, key: &MetadataKey) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Computes field-level differences between two metadata lists.
///
/// Keys are reported in left order first, then right-only keys in right order.
pub fn diff_meta(left: &MetaList, right: &MetaList) -> Vec<MetadataDiff> {
    let mut out = Vec::new();
    for (k, lv) in &left.0 {
        let rv = right.get(k);
        if rv != Some(lv.as_str()) {
            out.push(MetadataDiff {
                key: k.clone(),
                left: Some(lv.clone()),
                right: rv.map(str::to_string),
            });
        }
    }
    for (k, rv) in &right.0 {
        if left.get(k).is_none() {
            out.push(MetadataDiff {
                key: k.clone(),
                left: None,
                right: Some(rv.clone()),
            });
        }
    }
    out
}

/// Renders bytes as a lossy string, escaping non-printable bytes.
pub fn display_bytes(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        if (0x20..0x7f).contains(&c) && c != b'\\' {
            s.push(c as char);
        } else if c == b'\\' {
            s.push_str("\\\\");
        } else {
            s.push_str(&format!("\\x{c:02x}"));
        }
    }
    s
}

/// Renders bytes as lowercase hex.
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Nested logical path using the outer!/member convention.
pub fn nested_path(outer: &str, member: &str) -> String {
    format!("{outer}!/{member}")
}

/// Builds a truncation warning.
pub fn warning(limit: LimitKind, path: &str, message: impl Into<String>) -> TruncationWarning {
    TruncationWarning {
        limit,
        path: path.to_string(),
        message: message.into(),
    }
}

/// Error raised by bounded decompression.
#[derive(Debug)]
pub enum DecodeError {
    /// A resource limit stopped decompression.
    Limit(LimitExceeded),
    /// The compressed stream is malformed.
    Corrupt(String),
}

impl From<LimitExceeded> for DecodeError {
    fn from(e: LimitExceeded) -> Self {
        DecodeError::Limit(e)
    }
}

/// A writer that charges every output chunk against the shared budget and
/// enforces the cumulative compression ratio for one stream.
pub struct BoundedWriter<'a> {
    buf: Vec<u8>,
    budget: &'a mut Budget,
    compressed_len: u64,
    produced: u64,
    hit: Option<LimitExceeded>,
}

impl<'a> BoundedWriter<'a> {
    /// Creates a writer for a stream whose compressed size is compressed_len.
    pub fn new(budget: &'a mut Budget, compressed_len: u64) -> Self {
        BoundedWriter {
            buf: Vec::new(),
            budget,
            compressed_len,
            produced: 0,
            hit: None,
        }
    }

    /// Bytes produced so far.
    pub fn produced(&self) -> u64 {
        self.produced
    }

    /// Finishes and returns the decompressed bytes.
    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    fn charge(&mut self, n: u64) -> io::Result<()> {
        if let Err(e) = self.budget.charge_uncompressed(n, 0) {
            self.hit = Some(e.clone());
            return Err(io::Error::other(e.to_string()));
        }
        self.produced = self.produced.saturating_add(n);
        let ratio = u64::from(self.budget.limits().max_compression_ratio);
        if self.compressed_len > 0 && self.produced / self.compressed_len.max(1) > ratio {
            let e = LimitExceeded {
                limit: LimitKind::CompressionRatio,
            };
            self.hit = Some(e.clone());
            return Err(io::Error::other(e.to_string()));
        }
        Ok(())
    }
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Charge in small chunks so a single huge write cannot bypass limits.
        const CHUNK: usize = 64 * 1024;
        let mut written = 0;
        while written < data.len() {
            let end = (written + CHUNK).min(data.len());
            let piece = &data[written..end];
            self.charge(piece.len() as u64)?;
            self.buf.extend_from_slice(piece);
            written = end;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Copies from a reader into a bounded writer in chunks.
pub fn copy_bounded<R: io::Read>(
    reader: &mut R,
    writer: &mut BoundedWriter<'_>,
) -> Result<(), DecodeError> {
    let mut buf = [0u8; 32 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if let Err(e) = writer.write_all(&buf[..n]) {
                    return Err(map_io(writer, e, "read failed"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if let Some(hit) = writer.hit.clone() {
                    return Err(DecodeError::Limit(hit));
                }
                return Err(DecodeError::Corrupt(e.to_string()));
            }
        }
    }
}

fn map_io(writer: &BoundedWriter<'_>, e: io::Error, _ctx: &str) -> DecodeError {
    if let Some(hit) = writer.hit.clone() {
        DecodeError::Limit(hit)
    } else {
        DecodeError::Corrupt(e.to_string())
    }
}

/// Converts a writer error from a push-style decoder.
pub fn writer_limit(writer: &BoundedWriter<'_>) -> Option<LimitExceeded> {
    writer.hit.clone()
}

/// Result of decompressing one side.
pub struct Decoded {
    /// Decompressed bytes (partial if truncated).
    pub bytes: Vec<u8>,
    /// Limit hit while decoding, if any.
    pub limit: Option<LimitExceeded>,
    /// Corruption message, if decoding failed.
    pub corrupt: Option<String>,
}

/// One member of an archive.
#[derive(Clone, Debug)]
pub struct Member {
    /// Member name as stored (lossy UTF-8).
    pub name: String,
    /// Zero-based position among members.
    pub order: usize,
    /// Metadata fields.
    pub meta: MetaList,
    /// Payload bytes for regular files (already decompressed for zip).
    pub data: Vec<u8>,
    /// Mode to pass to nested comparators.
    pub mode: Option<u32>,
    /// Whether the payload should be compared recursively.
    pub has_payload: bool,
    /// Node kind for this member.
    pub kind: NodeKind,
    /// Warnings gathered while reading this member (for example zip bombs).
    pub warnings: Vec<TruncationWarning>,
    /// True if reading the payload stopped because of a limit.
    pub truncated: bool,
}

/// Parsed archive.
#[derive(Debug, Default)]
pub struct ParsedArchive {
    /// Members in archive order.
    pub members: Vec<Member>,
    /// Archive-level metadata.
    pub meta: MetaList,
    /// Warnings.
    pub warnings: Vec<TruncationWarning>,
    /// Fatal parse problem; members parsed before it are kept.
    pub error: Option<String>,
}

fn occurrence_key(members: &[Member], idx: usize) -> (String, usize) {
    let name = &members[idx].name;
    let occ = members[..idx].iter().filter(|m| m.name == *name).count();
    (name.clone(), occ)
}

/// Compares two parsed archives and builds the children of the archive node.
pub fn compare_members(
    ctx: &mut CompareContext<'_>,
    archive_path: &str,
    left: &ParsedArchive,
    right: &ParsedArchive,
    node: &mut DiffNode,
) -> Result<(), CompareError> {
    let mut right_index: Vec<Option<usize>> = Vec::new();
    let mut used = vec![false; right.members.len()];
    let mut right_keys: Vec<(String, usize)> = (0..right.members.len())
        .map(|i| occurrence_key(&right.members, i))
        .collect();
    for i in 0..left.members.len() {
        let key = occurrence_key(&left.members, i);
        let found = right_keys
            .iter()
            .position(|k| *k == key)
            .filter(|&j| !used[j]);
        if let Some(j) = found {
            used[j] = true;
            right_keys[j].0 = String::from("\u{0}matched");
            right_index.push(Some(j));
        } else {
            right_index.push(None);
        }
    }

    // Entry order: identical member multisets stored in different order.
    let mut lnames: Vec<&str> = left.members.iter().map(|m| m.name.as_str()).collect();
    let mut rnames: Vec<&str> = right.members.iter().map(|m| m.name.as_str()).collect();
    let lseq = lnames.join("\n");
    let rseq = rnames.join("\n");
    lnames.sort_unstable();
    rnames.sort_unstable();
    if lnames == rnames && lseq != rseq {
        node.metadata.push(MetadataDiff {
            key: MetadataKey::EntryOrder,
            left: Some(lseq),
            right: Some(rseq),
        });
    }

    for (i, lm) in left.members.iter().enumerate() {
        if let Err(e) = ctx.budget.charge_entry() {
            node.warnings
                .push(warning(e.limit, archive_path, "entry limit reached"));
            return Ok(());
        }
        let path = nested_path(archive_path, &lm.name);
        match right_index[i] {
            Some(j) => {
                let rm = &right.members[j];
                let child = compare_member_pair(ctx, &path, lm, rm)?;
                node.children.push(child);
            }
            None => {
                let mut child = DiffNode::leaf(path, lm.kind, DiffStatus::Removed);
                child.warnings.extend(lm.warnings.iter().cloned());
                node.children.push(child);
            }
        }
    }
    for (j, rm) in right.members.iter().enumerate() {
        if used[j] {
            continue;
        }
        if let Err(e) = ctx.budget.charge_entry() {
            node.warnings
                .push(warning(e.limit, archive_path, "entry limit reached"));
            return Ok(());
        }
        let path = nested_path(archive_path, &rm.name);
        let mut child = DiffNode::leaf(path, rm.kind, DiffStatus::Added);
        child.warnings.extend(rm.warnings.iter().cloned());
        node.children.push(child);
    }
    Ok(())
}

fn compare_member_pair(
    ctx: &mut CompareContext<'_>,
    path: &str,
    lm: &Member,
    rm: &Member,
) -> Result<DiffNode, CompareError> {
    let mut metadata = diff_meta(&lm.meta, &rm.meta);
    if lm.order != rm.order {
        metadata.push(MetadataDiff {
            key: MetadataKey::EntryOrder,
            left: Some(lm.order.to_string()),
            right: Some(rm.order.to_string()),
        });
    }
    let mut warnings = lm.warnings.clone();
    warnings.extend(rm.warnings.iter().cloned());

    let mut children = Vec::new();
    let mut content_differs = false;
    let mut kind = if lm.kind == rm.kind {
        lm.kind
    } else {
        NodeKind::ArchiveEntry
    };

    if lm.has_payload || rm.has_payload {
        if lm.data == rm.data && !lm.truncated && !rm.truncated {
            // Identical payload bytes: still identical content.
        } else if lm.truncated || rm.truncated {
            content_differs = lm.data != rm.data;
        } else {
            let next_depth = ctx.depth.saturating_add(1);
            if let Err(e) = ctx.budget.check_depth(next_depth) {
                warnings.push(warning(
                    e.limit,
                    path,
                    "depth limit reached; nested payload not expanded",
                ));
                content_differs = lm.data != rm.data;
            } else {
                let nested = ctx.dispatcher.compare_nested(
                    ctx.budget,
                    next_depth,
                    Artifact {
                        path,
                        bytes: &lm.data,
                        mode: lm.mode,
                    },
                    Artifact {
                        path,
                        bytes: &rm.data,
                        mode: rm.mode,
                    },
                )?;
                if nested.status != DiffStatus::Identical || !nested.warnings.is_empty() {
                    content_differs = true;
                }
                // Keep nested structure only when it adds information.
                if nested.kind != NodeKind::Binary && nested.kind != NodeKind::File
                    || !nested.children.is_empty()
                    || !nested.metadata.is_empty()
                {
                    kind = if lm.kind == rm.kind && lm.kind != NodeKind::ArchiveEntry {
                        lm.kind
                    } else {
                        nested.kind
                    };
                    children = nested.children;
                    metadata.extend(nested.metadata);
                    warnings.extend(nested.warnings);
                } else {
                    content_differs = content_differs || nested.status != DiffStatus::Identical;
                    warnings.extend(nested.warnings);
                }
                if nested.status == DiffStatus::TypeChanged {
                    content_differs = true;
                }
            }
        }
    }

    let status = if content_differs
        || !metadata.is_empty()
        || lm.kind != rm.kind
        || children.iter().any(|c| c.status != DiffStatus::Identical)
    {
        DiffStatus::Modified
    } else {
        DiffStatus::Identical
    };
    let mut node = DiffNode::leaf(path, kind, status);
    node.metadata = metadata;
    node.children = children;
    node.warnings = warnings;
    if !node.warnings.is_empty() && node.status == DiffStatus::Identical {
        node.status = DiffStatus::Modified;
    }
    Ok(node)
}

/// Finalizes an archive node status from its metadata, children, and warnings.
pub fn finalize(node: &mut DiffNode) {
    let child_diff = node
        .children
        .iter()
        .any(|c| c.status != DiffStatus::Identical || !c.warnings.is_empty());
    if (!node.metadata.is_empty() || child_diff || !node.warnings.is_empty())
        && node.status == DiffStatus::Identical
    {
        node.status = DiffStatus::Modified;
    }
}

/// Compares raw bytes as a fallback node.
pub fn raw_status(left: &[u8], right: &[u8]) -> DiffStatus {
    if left == right {
        DiffStatus::Identical
    } else {
        DiffStatus::Modified
    }
}
