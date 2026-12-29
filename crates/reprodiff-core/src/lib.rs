//! Core contracts for the reprodiff build-artifact diff engine.
//!
//! Phase 0 freezes the types in this crate: [DiffNode], [Comparator],
//! [RootCause], and [ResourceLimits]. Format handlers, classification,
//! and reporters are implemented in later phases against these contracts.
//! See docs/adr/0001-architecture-and-ir.md.
//!
//! Phase 1 adds the comparison engine: [Engine] implements the dispatcher,
//! strongest-probe selection, the BLAKE3 identical-content and
//! identical-subtree fast paths, and filesystem traversal. The only
//! dependency is blake3.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod engine;
mod fallback;
mod fscompare;

pub use engine::{digest_bytes, Engine};

use std::fmt;
use std::path::{Path, PathBuf};

/// The product name, read from the workspace product-name.txt at build time.
pub const PRODUCT_NAME: &str = env!("REPRODIFF_PRODUCT_NAME");

/// Version of the JSON representation of [DiffNode] emitted by reporters.
pub const IR_SCHEMA_VERSION: u32 = 1;

/// A BLAKE3-256 digest used for the content-addressed fast path.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Lowercase hex encoding.
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({}...)", &self.to_hex()[..16])
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// What kind of artifact a node represents, as detected by content probing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NodeKind {
    /// A filesystem directory.
    Directory,
    /// A regular file with no more specific format detected.
    File,
    /// A symbolic link.
    Symlink,
    /// A gzip stream (wraps one decompressed payload).
    Gzip,
    /// A zstd stream.
    Zstd,
    /// An xz stream.
    Xz,
    /// A bzip2 stream.
    Bzip2,
    /// A tar archive.
    Tar,
    /// A zip archive, including .whl, .jar, and .crate files.
    Zip,
    /// A Unix ar archive.
    Ar,
    /// A Debian binary package (.deb).
    Deb,
    /// One member of an archive or package.
    ArchiveEntry,
    /// An ELF object.
    Elf,
    /// A Mach-O object, including universal binaries.
    MachO,
    /// A PE/COFF object.
    Pe,
    /// A WebAssembly module.
    Wasm,
    /// A JSON document.
    Json,
    /// A TOML document.
    Toml,
    /// UTF-8 text compared line by line.
    Text,
    /// Unrecognized binary data compared as bytes.
    Binary,
}

impl NodeKind {
    /// Stable lowercase identifier used in JSON and SARIF output.
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Directory => "directory",
            NodeKind::File => "file",
            NodeKind::Symlink => "symlink",
            NodeKind::Gzip => "gzip",
            NodeKind::Zstd => "zstd",
            NodeKind::Xz => "xz",
            NodeKind::Bzip2 => "bzip2",
            NodeKind::Tar => "tar",
            NodeKind::Zip => "zip",
            NodeKind::Ar => "ar",
            NodeKind::Deb => "deb",
            NodeKind::ArchiveEntry => "archive-entry",
            NodeKind::Elf => "elf",
            NodeKind::MachO => "mach-o",
            NodeKind::Pe => "pe",
            NodeKind::Wasm => "wasm",
            NodeKind::Json => "json",
            NodeKind::Toml => "toml",
            NodeKind::Text => "text",
            NodeKind::Binary => "binary",
        }
    }
}

/// How a node differs between the left and right inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiffStatus {
    /// Both sides exist and are identical, including all descendants.
    Identical,
    /// Present only on the right.
    Added,
    /// Present only on the left.
    Removed,
    /// Present on both sides with different content, metadata, or descendants.
    Modified,
    /// Present on both sides but detected as different kinds.
    TypeChanged,
}

/// A metadata field that can differ independently of payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MetadataKey {
    /// Unix permission and file-type mode bits.
    Mode,
    /// Modification time, seconds since the Unix epoch.
    Mtime,
    /// Numeric owner.
    Uid,
    /// Numeric group.
    Gid,
    /// Owner name stored in an archive header.
    Uname,
    /// Group name stored in an archive header.
    Gname,
    /// Symbolic link target.
    SymlinkTarget,
    /// Size in bytes.
    Size,
    /// Zero-based position of an entry within its archive.
    EntryOrder,
    /// Compression method identifier.
    CompressionMethod,
    /// gzip header operating-system byte.
    GzipOs,
    /// gzip header stored file name.
    GzipFilename,
    /// A PAX extended header record, keyed by record name.
    PaxHeader(String),
    /// Zip external file attributes.
    ZipExternalAttributes,
    /// Any other format-specific field.
    Other(String),
}

/// One metadata field whose value differs between the two sides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataDiff {
    /// The field that differs.
    pub key: MetadataKey,
    /// Left value rendered for display; None if the field is absent.
    pub left: Option<String>,
    /// Right value rendered for display; None if the field is absent.
    pub right: Option<String>,
}

/// Automated reproducibility root-cause classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RootCause {
    /// Timestamp differences in tar, zip, gzip, or ar metadata.
    TimestampDrift,
    /// Identical member sets stored in a different order.
    OrderingDrift,
    /// UID, GID, owner names, mode, PAX records, or OS-byte differences.
    MetadataDrift,
    /// Identical decompressed content but different compressed bytes or header.
    CompressionHeaderDiff,
    /// Embedded absolute build paths such as /home/... or /Users/....
    PathLeak,
    /// ELF build-id or Mach-O LC_UUID differences.
    BuildIdOrUuidDiff,
    /// Section, symbol, import, or export changes in executables or Wasm.
    BinaryStructureDiff,
    /// Actual payload, code, or data divergence.
    ContentDiff,
}

impl RootCause {
    /// Every root cause, in the stable order used by reports.
    pub const ALL: [RootCause; 8] = [
        RootCause::TimestampDrift,
        RootCause::OrderingDrift,
        RootCause::MetadataDrift,
        RootCause::CompressionHeaderDiff,
        RootCause::PathLeak,
        RootCause::BuildIdOrUuidDiff,
        RootCause::BinaryStructureDiff,
        RootCause::ContentDiff,
    ];

    /// Stable screaming-snake identifier used in reports and CLI flags.
    pub fn as_str(self) -> &'static str {
        match self {
            RootCause::TimestampDrift => "TIMESTAMP_DRIFT",
            RootCause::OrderingDrift => "ORDERING_DRIFT",
            RootCause::MetadataDrift => "METADATA_DRIFT",
            RootCause::CompressionHeaderDiff => "COMPRESSION_HEADER_DIFF",
            RootCause::PathLeak => "PATH_LEAK",
            RootCause::BuildIdOrUuidDiff => "BUILD_ID_OR_UUID_DIFF",
            RootCause::BinaryStructureDiff => "BINARY_STRUCTURE_DIFF",
            RootCause::ContentDiff => "CONTENT_DIFF",
        }
    }

    /// Lowercase CLI token accepted by --ignore-noise and --fail-on.
    pub fn cli_token(self) -> &'static str {
        match self {
            RootCause::TimestampDrift => "timestamp",
            RootCause::OrderingDrift => "ordering",
            RootCause::MetadataDrift => "metadata",
            RootCause::CompressionHeaderDiff => "compression",
            RootCause::PathLeak => "path-leak",
            RootCause::BuildIdOrUuidDiff => "build-id",
            RootCause::BinaryStructureDiff => "binary-structure",
            RootCause::ContentDiff => "content",
        }
    }

    /// Parses a CLI token or screaming-snake identifier, case-insensitively.
    pub fn parse(token: &str) -> Option<RootCause> {
        let t = token.trim().to_ascii_lowercase();
        if t == "compression-header" {
            return Some(RootCause::CompressionHeaderDiff);
        }
        RootCause::ALL
            .into_iter()
            .find(|c| c.cli_token() == t || c.as_str().to_ascii_lowercase() == t)
    }

    /// Whether this cause is normally considered reproducibility noise rather
    /// than a semantic change.
    pub fn is_noise_candidate(self) -> bool {
        matches!(
            self,
            RootCause::TimestampDrift
                | RootCause::OrderingDrift
                | RootCause::MetadataDrift
                | RootCause::CompressionHeaderDiff
        )
    }

    /// Short remediation hint attached to findings.
    pub fn remediation(self) -> &'static str {
        match self {
            RootCause::TimestampDrift => {
                "Normalize timestamps, for example with SOURCE_DATE_EPOCH or by clamping mtimes."
            }
            RootCause::OrderingDrift => {
                "Write archive members in a deterministic order, for example tar --sort=name."
            }
            RootCause::MetadataDrift => {
                "Normalize ownership and permissions, for example tar --owner=0 --group=0 --numeric-owner and a fixed umask."
            }
            RootCause::CompressionHeaderDiff => {
                "Pin the compressor and level, and omit gzip header names and timestamps, for example gzip -n."
            }
            RootCause::PathLeak => {
                "Remap build paths, for example with -ffile-prefix-map or --remap-path-prefix."
            }
            RootCause::BuildIdOrUuidDiff => {
                "Check whether the build id or UUID is derived from non-deterministic inputs."
            }
            RootCause::BinaryStructureDiff => {
                "Inspect the changed sections, symbols, or imports; the compiled output differs structurally."
            }
            RootCause::ContentDiff => "Inspect the payload difference; the content itself differs.",
        }
    }
}

impl fmt::Display for RootCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A root cause attached to a node, with optional supporting detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The classified cause.
    pub cause: RootCause,
    /// Human-readable detail, for example the leaked path.
    pub detail: Option<String>,
}

/// Which resource limit was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LimitKind {
    /// Nesting depth of archives or directories.
    Depth,
    /// Total number of entries visited.
    Entries,
    /// Total decompressed bytes produced.
    UncompressedBytes,
    /// Ratio of decompressed to compressed size.
    CompressionRatio,
}

/// A structured notice that comparison stopped early because of a limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TruncationWarning {
    /// The limit that was hit.
    pub limit: LimitKind,
    /// Logical path of the node where the limit was hit.
    pub path: String,
    /// Detail for the report.
    pub message: String,
}

/// Limits that bound work on untrusted artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum nesting depth. The top-level inputs are depth 0.
    pub max_depth: u32,
    /// Maximum number of nodes visited across the whole comparison.
    pub max_entries: u64,
    /// Maximum total decompressed bytes across the whole comparison.
    pub max_uncompressed_bytes: u64,
    /// Maximum allowed decompressed/compressed size ratio for one stream.
    pub max_compression_ratio: u32,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        ResourceLimits {
            max_depth: 32,
            max_entries: 1_000_000,
            max_uncompressed_bytes: 4 * 1024 * 1024 * 1024,
            max_compression_ratio: 1_000,
        }
    }
}

/// Mutable budget shared by all comparators during one comparison.
///
/// Handlers must call the charge methods before expanding input and must turn
/// a returned [LimitExceeded] into a [TruncationWarning] on the node instead of
/// panicking or continuing.
#[derive(Clone, Debug)]
pub struct Budget {
    limits: ResourceLimits,
    pub(crate) entries: u64,
    pub(crate) uncompressed_bytes: u64,
}

/// Returned when a [Budget] charge would exceed its [ResourceLimits].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitExceeded {
    /// The limit that would be exceeded.
    pub limit: LimitKind,
}

impl fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "resource limit exceeded: {:?}", self.limit)
    }
}

impl std::error::Error for LimitExceeded {}

impl Budget {
    /// Creates a budget from limits.
    pub fn new(limits: ResourceLimits) -> Self {
        Budget {
            limits,
            entries: 0,
            uncompressed_bytes: 0,
        }
    }

    /// The limits this budget enforces.
    pub fn limits(&self) -> &ResourceLimits {
        &self.limits
    }

    /// Entries charged so far.
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Decompressed bytes charged so far.
    pub fn uncompressed_bytes(&self) -> u64 {
        self.uncompressed_bytes
    }

    /// Checks that depth is within max_depth.
    pub fn check_depth(&self, depth: u32) -> Result<(), LimitExceeded> {
        if depth > self.limits.max_depth {
            Err(LimitExceeded {
                limit: LimitKind::Depth,
            })
        } else {
            Ok(())
        }
    }

    /// Charges one visited entry.
    pub fn charge_entry(&mut self) -> Result<(), LimitExceeded> {
        let next = self.entries.saturating_add(1);
        if next > self.limits.max_entries {
            return Err(LimitExceeded {
                limit: LimitKind::Entries,
            });
        }
        self.entries = next;
        Ok(())
    }

    /// Charges bytes of decompressed output, checking both the total byte
    /// limit and, when compressed_len is non-zero, the compression ratio.
    pub fn charge_uncompressed(
        &mut self,
        bytes: u64,
        compressed_len: u64,
    ) -> Result<(), LimitExceeded> {
        let next = self.uncompressed_bytes.saturating_add(bytes);
        if next > self.limits.max_uncompressed_bytes {
            return Err(LimitExceeded {
                limit: LimitKind::UncompressedBytes,
            });
        }
        if compressed_len > 0
            && bytes / compressed_len > u64::from(self.limits.max_compression_ratio)
        {
            return Err(LimitExceeded {
                limit: LimitKind::CompressionRatio,
            });
        }
        self.uncompressed_bytes = next;
        Ok(())
    }
}

/// A node in the typed diff tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffNode {
    /// Logical path: filesystem path or outer!/inner/member for nested entries.
    pub path: String,
    /// Detected kind.
    pub kind: NodeKind,
    /// Difference status.
    pub status: DiffStatus,
    /// BLAKE3 digest of the left payload or subtree, if computed.
    pub left_digest: Option<Digest>,
    /// BLAKE3 digest of the right payload or subtree, if computed.
    pub right_digest: Option<Digest>,
    /// Metadata fields that differ.
    pub metadata: Vec<MetadataDiff>,
    /// Root-cause findings attached by the classifier.
    pub findings: Vec<Finding>,
    /// Child nodes, in deterministic order.
    pub children: Vec<DiffNode>,
    /// Limits hit while comparing this node or its descendants.
    pub warnings: Vec<TruncationWarning>,
}

impl DiffNode {
    /// Creates a leaf node with no metadata, findings, children, or warnings.
    pub fn leaf(path: impl Into<String>, kind: NodeKind, status: DiffStatus) -> Self {
        DiffNode {
            path: path.into(),
            kind,
            status,
            left_digest: None,
            right_digest: None,
            metadata: Vec::new(),
            findings: Vec::new(),
            children: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// True if this node and all descendants are identical and no limit was hit.
    pub fn is_identical(&self) -> bool {
        self.status == DiffStatus::Identical
            && self.warnings.is_empty()
            && self.children.iter().all(DiffNode::is_identical)
    }

    /// Visits this node and every descendant, parents before children.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a DiffNode)) {
        f(self);
        for c in &self.children {
            c.walk(f);
        }
    }

    /// Collects distinct root causes found in this subtree, in RootCause::ALL order.
    pub fn causes(&self) -> Vec<RootCause> {
        let mut seen = Vec::new();
        self.walk(&mut |n| {
            for f in &n.findings {
                if !seen.contains(&f.cause) {
                    seen.push(f.cause);
                }
            }
        });
        RootCause::ALL
            .into_iter()
            .filter(|c| seen.contains(c))
            .collect()
    }
}

/// One side of a comparison, held in memory.
#[derive(Clone, Copy, Debug)]
pub struct Artifact<'a> {
    /// Logical path used in reports.
    pub path: &'a str,
    /// Raw bytes.
    pub bytes: &'a [u8],
    /// Unix mode if known from the filesystem or an archive header.
    pub mode: Option<u32>,
}

/// Context passed to every [Comparator].
pub struct CompareContext<'a> {
    /// Shared resource budget.
    pub budget: &'a mut Budget,
    /// Current nesting depth.
    pub depth: u32,
    /// Dispatcher used to recurse into nested payloads.
    pub dispatcher: &'a dyn Dispatcher,
}

/// Routes nested payloads to the comparator that recognizes them.
pub trait Dispatcher: Send + Sync {
    /// Compares two nested payloads and returns their diff node.
    fn compare_nested(
        &self,
        budget: &mut Budget,
        depth: u32,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError>;
}

/// How strongly a comparator recognizes an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Probe {
    /// The comparator does not handle this input.
    No,
    /// The comparator can handle this input as a fallback (text, binary).
    Fallback,
    /// The comparator recognizes the format, for example by magic bytes.
    Strong,
}

/// Compares two artifacts of one format and produces a [DiffNode].
///
/// Implementations must be deterministic, must not panic on malformed input,
/// must respect [Budget], and must not shell out to external programs.
pub trait Comparator: Send + Sync {
    /// Stable handler name, for diagnostics.
    fn name(&self) -> &'static str;

    /// Reports whether this comparator handles the given pair. The strongest
    /// match wins, and ties keep registration order.
    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe;

    /// Compares the pair. Called only if probe did not return Probe::No.
    fn compare(
        &self,
        ctx: &mut CompareContext<'_>,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError>;
}

/// Operational errors. Differences between inputs are not errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum CompareError {
    /// Reading an input failed.
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// No comparator accepted the input, or the engine is not wired up yet.
    NoComparator {
        /// Logical path or explanation.
        path: String,
    },
}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompareError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            CompareError::NoComparator { path } => write!(f, "no comparator for {path}"),
        }
    }
}

impl std::error::Error for CompareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CompareError::Io { source, .. } => Some(source),
            CompareError::NoComparator { .. } => None,
        }
    }
}

/// Options for [compare_paths] and [compare_bytes].
#[derive(Clone, Debug, Default)]
pub struct CompareOptions {
    /// Resource limits.
    pub limits: ResourceLimits,
}

/// Compares two filesystem paths with the default [Engine].
///
/// Directories are traversed without following symbolic links. Symbolic links
/// are compared by target. Permission bits and presence or absence of entries
/// are reported. Regular files are dispatched to the strongest comparator.
/// A missing root path is an I/O error. Limits that are hit become
/// [TruncationWarning] values on the affected node rather than errors.
pub fn compare_paths(
    left: &Path,
    right: &Path,
    options: &CompareOptions,
) -> Result<DiffNode, CompareError> {
    Engine::new().compare_paths(left, right, options)
}

/// Compares two in-memory artifacts with the default [Engine].
///
/// Byte-identical inputs with compatible modes return Identical without
/// invoking a comparator. Otherwise the registered comparator with the
/// strongest probe is used, falling back to byte comparison.
pub fn compare_bytes(
    left: Artifact<'_>,
    right: Artifact<'_>,
    options: &CompareOptions,
) -> Result<DiffNode, CompareError> {
    Engine::new().compare_bytes(left, right, options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_name_is_parameterized() {
        assert_ne!(PRODUCT_NAME, "");
        assert!(PRODUCT_NAME
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '-'));
    }

    #[test]
    fn root_cause_tokens_round_trip() {
        for c in RootCause::ALL {
            assert_eq!(RootCause::parse(c.cli_token()), Some(c));
            assert_eq!(RootCause::parse(c.as_str()), Some(c));
            assert_eq!(RootCause::parse(&c.as_str().to_ascii_lowercase()), Some(c));
        }
        assert_eq!(RootCause::parse("nope"), None);
    }

    #[test]
    fn budget_enforces_limits() {
        let limits = ResourceLimits {
            max_depth: 1,
            max_entries: 2,
            max_uncompressed_bytes: 100,
            max_compression_ratio: 10,
        };
        let mut b = Budget::new(limits);
        assert!(b.check_depth(1).is_ok());
        assert_eq!(b.check_depth(2).unwrap_err().limit, LimitKind::Depth);
        assert!(b.charge_entry().is_ok());
        assert!(b.charge_entry().is_ok());
        assert_eq!(b.charge_entry().unwrap_err().limit, LimitKind::Entries);
        assert!(b.charge_uncompressed(50, 10).is_ok());
        assert_eq!(
            b.charge_uncompressed(60, 10).unwrap_err().limit,
            LimitKind::UncompressedBytes
        );
        let mut b = Budget::new(ResourceLimits::default());
        assert_eq!(
            b.charge_uncompressed(10_000, 5).unwrap_err().limit,
            LimitKind::CompressionRatio
        );
        assert!(b.charge_uncompressed(10, 0).is_ok());
    }

    #[test]
    fn node_helpers() {
        let mut root = DiffNode::leaf("a.tar", NodeKind::Tar, DiffStatus::Modified);
        let mut child = DiffNode::leaf("a.tar!/x", NodeKind::ArchiveEntry, DiffStatus::Modified);
        child.findings.push(Finding {
            cause: RootCause::ContentDiff,
            detail: None,
        });
        root.findings.push(Finding {
            cause: RootCause::TimestampDrift,
            detail: None,
        });
        root.children.push(child);
        assert!(!root.is_identical());
        assert_eq!(
            root.causes(),
            vec![RootCause::TimestampDrift, RootCause::ContentDiff]
        );
        let same = DiffNode::leaf("b", NodeKind::File, DiffStatus::Identical);
        assert!(same.is_identical());
    }

    #[test]
    fn digest_hex() {
        let d = Digest([0xab; 32]);
        assert_eq!(d.to_hex(), "ab".repeat(32));
        assert_eq!(format!("{d:?}"), "Digest(abababababababab...)");
    }

    #[test]
    fn entry_points_compare_identical_bytes() {
        let opts = CompareOptions::default();
        let a = Artifact {
            path: "a",
            bytes: b"x",
            mode: None,
        };
        let node = compare_bytes(a, a, &opts).unwrap();
        assert_eq!(node.status, DiffStatus::Identical);
        assert!(node.is_identical());
    }
}
