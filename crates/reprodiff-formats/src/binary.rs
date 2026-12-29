//! Byte-level fallback comparator for unrecognized binary data.

use crate::common::{
    check_depth, child_path, detail_node, first_diff_offset, push_child, set_digests, Truncation,
};
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, NodeKind, Probe,
};

/// Number of bytes of context shown on each side of the first difference.
const CONTEXT: usize = 16;

/// Compares unrecognized bytes as bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct BinaryComparator;

impl Comparator for BinaryComparator {
    fn name(&self) -> &'static str {
        "binary"
    }

    fn probe(&self, _left: &Artifact<'_>, _right: &Artifact<'_>) -> Probe {
        Probe::Fallback
    }

    fn compare(
        &self,
        ctx: &mut CompareContext<'_>,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        Ok(compare_binary(ctx, left, right, NodeKind::Binary))
    }
}

fn hex_context(bytes: &[u8], at: usize) -> String {
    let start = at.saturating_sub(CONTEXT);
    let end = at.saturating_add(CONTEXT).min(bytes.len());
    if start >= end {
        return format!("<end of input, {} bytes>", bytes.len());
    }
    let slice = &bytes[start..end];
    let hex: Vec<String> = slice.iter().map(|b| format!("{b:02x}")).collect();
    let ascii: String = slice
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    format!("offset {start}: {} |{ascii}|", hex.join(" "))
}

/// Compares two byte slices and produces a node of the given kind with a
/// bounded hex-context child describing the first difference.
pub fn compare_binary(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    kind: NodeKind,
) -> DiffNode {
    let mut trunc = Truncation::default();
    check_depth(ctx, &mut trunc);
    let status = if left.bytes == right.bytes {
        DiffStatus::Identical
    } else {
        DiffStatus::Modified
    };
    let mut node = DiffNode::leaf(left.path, kind, status);
    set_digests(&mut node, left.bytes, right.bytes);
    if status == DiffStatus::Modified {
        if let Some(off) = first_diff_offset(left.bytes, right.bytes) {
            let detail = format!(
                "first difference at offset {off} (0x{off:x}); left {} bytes, right {} bytes",
                left.bytes.len(),
                right.bytes.len()
            );
            let mut child = detail_node(
                child_path(left.path, &format!("offset/{off}")),
                kind,
                DiffStatus::Modified,
                "bytes",
                Some(hex_context(left.bytes, off)),
                Some(hex_context(right.bytes, off)),
            );
            child.metadata.push(reprodiff_core::MetadataDiff {
                key: reprodiff_core::MetadataKey::Size,
                left: Some(left.bytes.len().to_string()),
                right: Some(right.bytes.len().to_string()),
            });
            child.metadata.push(reprodiff_core::MetadataDiff {
                key: reprodiff_core::MetadataKey::Other("summary".to_string()),
                left: Some(detail),
                right: None,
            });
            push_child(&mut node, child, ctx, &mut trunc);
        }
    }
    trunc.apply(&mut node);
    node
}

#[cfg(test)]
mod tests {
    use super::*;
    use reprodiff_core::{Budget, Dispatcher, LimitKind, ResourceLimits};

    struct NoDispatch;
    impl Dispatcher for NoDispatch {
        fn compare_nested(
            &self,
            _b: &mut Budget,
            _d: u32,
            left: Artifact<'_>,
            _r: Artifact<'_>,
        ) -> Result<DiffNode, CompareError> {
            Err(CompareError::NoComparator {
                path: left.path.to_string(),
            })
        }
    }

    fn run(a: &[u8], b: &[u8], limits: ResourceLimits) -> DiffNode {
        let d = NoDispatch;
        let mut budget = Budget::new(limits);
        let mut ctx = CompareContext {
            budget: &mut budget,
            depth: 0,
            dispatcher: &d,
        };
        BinaryComparator
            .compare(
                &mut ctx,
                Artifact {
                    path: "a.bin",
                    bytes: a,
                    mode: None,
                },
                Artifact {
                    path: "b.bin",
                    bytes: b,
                    mode: None,
                },
            )
            .unwrap()
    }

    #[test]
    fn identical() {
        let n = run(b"\x00\x01\x02", b"\x00\x01\x02", ResourceLimits::default());
        assert_eq!(n.status, DiffStatus::Identical);
        assert!(n.children.is_empty());
        assert_eq!(n.left_digest, n.right_digest);
    }

    #[test]
    fn reports_first_offset() {
        let n = run(
            b"\x00\x01\x02\x03",
            b"\x00\x01\x09\x03",
            ResourceLimits::default(),
        );
        assert_eq!(n.status, DiffStatus::Modified);
        assert_eq!(n.children.len(), 1);
        assert_eq!(n.children[0].path, "a.bin!/offset/2");
        let summary = &n.children[0].metadata[2].left.clone().unwrap();
        assert!(summary.contains("offset 2"), "{summary}");
    }

    #[test]
    fn prefix_difference() {
        let n = run(b"\x00\x01", b"\x00\x01\x02", ResourceLimits::default());
        assert_eq!(n.children[0].path, "a.bin!/offset/2");
    }

    #[test]
    fn budget_limits_children() {
        let limits = ResourceLimits {
            max_entries: 0,
            ..ResourceLimits::default()
        };
        let n = run(b"\x00\x01", b"\x00\x02", limits);
        assert!(n.children.is_empty());
        assert_eq!(n.warnings.len(), 1);
        assert_eq!(n.warnings[0].limit, LimitKind::Entries);
    }

    #[test]
    fn depth_limit() {
        let d = NoDispatch;
        let mut budget = Budget::new(ResourceLimits {
            max_depth: 0,
            ..ResourceLimits::default()
        });
        let mut ctx = CompareContext {
            budget: &mut budget,
            depth: 1,
            dispatcher: &d,
        };
        let n = compare_binary(
            &mut ctx,
            Artifact {
                path: "x",
                bytes: b"\x00",
                mode: None,
            },
            Artifact {
                path: "x",
                bytes: b"\x00",
                mode: None,
            },
            NodeKind::Binary,
        );
        assert_eq!(n.warnings[0].limit, LimitKind::Depth);
    }
}
