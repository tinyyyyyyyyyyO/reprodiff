//! Recursive comparison engine: comparator registry, strongest-probe
//! selection, the BLAKE3 identical-content fast path, and budget plumbing.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::fallback::ByteFallback;
use crate::fscompare;
use crate::{
    Artifact, Budget, Comparator, CompareContext, CompareError, CompareOptions, DiffNode,
    DiffStatus, Digest, Dispatcher, LimitExceeded, MetadataDiff, MetadataKey, NodeKind, Probe,
    TruncationWarning,
};

/// BLAKE3-256 digest of a byte slice.
pub fn digest_bytes(bytes: &[u8]) -> Digest {
    Digest(*blake3::hash(bytes).as_bytes())
}

/// Counters describing what the engine did, for tests and diagnostics.
#[derive(Debug, Default)]
pub(crate) struct EngineStats {
    /// Number of times a comparator compare method ran on in-memory bytes.
    pub(crate) comparator_calls: AtomicU64,
    /// Number of times the identical-content fast path answered.
    pub(crate) fast_path_hits: AtomicU64,
}

/// A registry of comparators that routes each pair to the strongest match.
///
/// The built-in byte fallback is always kept last. Ties keep registration
/// order, and the fallback only probes [Probe::Fallback], so any comparator
/// that probes [Probe::Strong] wins over it.
pub struct Engine {
    comparators: Vec<Box<dyn Comparator>>,
    pub(crate) stats: EngineStats,
}

impl Default for Engine {
    fn default() -> Self {
        Engine::new()
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("comparators", &self.comparator_names())
            .finish()
    }
}

impl Engine {
    /// Creates an engine with only the built-in byte fallback comparator.
    pub fn new() -> Self {
        Engine {
            comparators: vec![Box::new(ByteFallback)],
            stats: EngineStats::default(),
        }
    }

    /// Registers a comparator after earlier registrations and before the
    /// built-in byte fallback.
    pub fn register(&mut self, comparator: Box<dyn Comparator>) {
        let fallback_index = self.comparators.len().saturating_sub(1);
        self.comparators.insert(fallback_index, comparator);
    }

    /// Names of registered comparators, in registration order.
    pub fn comparator_names(&self) -> Vec<&'static str> {
        self.comparators.iter().map(|c| c.name()).collect()
    }

    /// Index of the comparator that wins strongest-probe selection, if any.
    pub fn select(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Option<usize> {
        let mut best: Option<(Probe, usize)> = None;
        for (i, c) in self.comparators.iter().enumerate() {
            let p = c.probe(left, right);
            if p == Probe::No {
                continue;
            }
            match best {
                Some((bp, _)) if p <= bp => {}
                _ => best = Some((p, i)),
            }
        }
        best.map(|(_, i)| i)
    }

    /// Compares two in-memory artifacts with this engine's comparators.
    pub fn compare_bytes(
        &self,
        left: Artifact<'_>,
        right: Artifact<'_>,
        options: &CompareOptions,
    ) -> Result<DiffNode, CompareError> {
        let mut budget = Budget::new(options.limits.clone());
        self.dispatch(&mut budget, 0, left, right, true)
    }

    /// Compares two filesystem paths with this engine's comparators.
    pub fn compare_paths(
        &self,
        left: &Path,
        right: &Path,
        options: &CompareOptions,
    ) -> Result<DiffNode, CompareError> {
        let mut budget = Budget::new(options.limits.clone());
        fscompare::compare_roots(self, &mut budget, left, right)
    }

    /// Dispatches one in-memory pair.
    ///
    /// The identical-content fast path compares BLAKE3 digests and then the
    /// bytes themselves. Equal payloads need only a metadata comparison.
    ///
    /// charge is false when the caller (directory traversal) has already
    /// charged this node as a visited entry.
    pub(crate) fn dispatch(
        &self,
        budget: &mut Budget,
        depth: u32,
        left: Artifact<'_>,
        right: Artifact<'_>,
        charge: bool,
    ) -> Result<DiffNode, CompareError> {
        if let Err(e) = budget.check_depth(depth) {
            return Ok(truncated(
                left.path,
                NodeKind::File,
                e,
                depth_message(depth),
            ));
        }
        if charge {
            if let Err(e) = budget.charge_entry() {
                return Ok(truncated(
                    left.path,
                    NodeKind::File,
                    e,
                    "entry limit reached before this input was compared".to_string(),
                ));
            }
        }

        let left_digest = digest_bytes(left.bytes);
        let right_digest = digest_bytes(right.bytes);
        let same_bytes = left_digest == right_digest && left.bytes == right.bytes;
        let mode_diff = mode_difference(left.mode, right.mode);
        if same_bytes {
            self.stats.fast_path_hits.fetch_add(1, Ordering::Relaxed);
            let mut node = DiffNode::leaf(left.path, NodeKind::File, DiffStatus::Identical);
            node.left_digest = Some(left_digest);
            node.right_digest = Some(right_digest);
            if let Some(diff) = mode_diff {
                node.metadata.push(diff);
                node.status = DiffStatus::Modified;
            }
            return Ok(node);
        }

        let Some(index) = self.select(&left, &right) else {
            return Err(CompareError::NoComparator {
                path: left.path.to_string(),
            });
        };
        self.stats.comparator_calls.fetch_add(1, Ordering::Relaxed);
        let comparator = &self.comparators[index];
        let mut ctx = CompareContext {
            budget,
            depth,
            dispatcher: self,
        };
        let mut node = comparator.compare(&mut ctx, left, right)?;
        if node.left_digest.is_none() {
            node.left_digest = Some(left_digest);
        }
        if node.right_digest.is_none() {
            node.right_digest = Some(right_digest);
        }
        // A handler may not model every physical byte. Never certify
        // different inputs as byte-identical when parsed fields match.
        if node.is_identical() {
            node.status = DiffStatus::Modified;
            node.findings.push(crate::Finding {
                cause: crate::RootCause::ContentDiff,
                detail: Some("raw bytes differ outside the parsed fields".into()),
            });
        }
        if let Some(diff) = mode_diff {
            if !node.metadata.iter().any(|m| m.key == MetadataKey::Mode) {
                node.metadata.push(diff);
            }
        }
        Ok(node)
    }
}

impl Dispatcher for Engine {
    fn compare_nested(
        &self,
        budget: &mut Budget,
        depth: u32,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        self.dispatch(budget, depth, left, right, true)
    }
}

/// Mode difference when both modes are known and differ.
pub(crate) fn mode_difference(left: Option<u32>, right: Option<u32>) -> Option<MetadataDiff> {
    match (left, right) {
        (Some(l), Some(r)) if (l & 0o7777) != (r & 0o7777) => Some(MetadataDiff {
            key: MetadataKey::Mode,
            left: Some(format_mode(l)),
            right: Some(format_mode(r)),
        }),
        _ => None,
    }
}

/// Octal rendering of permission bits, for example 0644.
pub(crate) fn format_mode(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

pub(crate) fn depth_message(depth: u32) -> String {
    format!("depth {depth} exceeds max_depth; not compared")
}

/// A node standing for input that was not compared because a limit was hit.
/// The status is Modified so the node is never mistaken for identical.
pub(crate) fn truncated(path: &str, kind: NodeKind, e: LimitExceeded, message: String) -> DiffNode {
    let mut node = DiffNode::leaf(path, kind, DiffStatus::Modified);
    node.warnings.push(TruncationWarning {
        limit: e.limit,
        path: path.to_string(),
        message,
    });
    node
}
