//! UTF-8 text comparator using line diffs from the `similar` crate.

use crate::common::{
    check_depth, child_path, detail_node, is_text, push_child, sanitize_member, set_digests,
    Truncation,
};
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, NodeKind, Probe,
};
use similar::{ChangeTag, TextDiff};

/// Maximum number of changed-line children emitted for one text comparison.
pub const MAX_TEXT_HUNKS: usize = 2_000;

/// Compares UTF-8 text line by line.
#[derive(Debug, Default, Clone, Copy)]
pub struct TextComparator;

impl Comparator for TextComparator {
    fn name(&self) -> &'static str {
        "text"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_text(left.bytes) && is_text(right.bytes) {
            Probe::Fallback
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
        Ok(compare_text(ctx, left, right, NodeKind::Text))
    }
}

fn line_no(n: Option<usize>) -> String {
    n.map(|i| (i + 1).to_string())
        .unwrap_or_else(|| "-".to_string())
}

/// Line-by-line comparison producing a node of `kind`. Non-UTF-8 input is
/// compared lossily, so this never fails.
pub fn compare_text(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    kind: NodeKind,
) -> DiffNode {
    let mut trunc = Truncation::default();
    let depth_ok = check_depth(ctx, &mut trunc);
    let status = if left.bytes == right.bytes {
        DiffStatus::Identical
    } else {
        DiffStatus::Modified
    };
    let mut node = DiffNode::leaf(left.path, kind, status);
    set_digests(&mut node, left.bytes, right.bytes);
    if status == DiffStatus::Identical || !depth_ok {
        trunc.apply(&mut node);
        return node;
    }
    let l = String::from_utf8_lossy(left.bytes);
    let r = String::from_utf8_lossy(right.bytes);
    let diff = TextDiff::from_lines(l.as_ref(), r.as_ref());
    let mut emitted = 0usize;
    let mut omitted = 0usize;
    // Group consecutive changed lines into hunks.
    let mut hunk_left: Vec<String> = Vec::new();
    let mut hunk_right: Vec<String> = Vec::new();
    let mut hunk_start: Option<(Option<usize>, Option<usize>)> = None;
    let mut hunk_index = 0usize;

    let flush = |node: &mut DiffNode,
                 ctx: &mut CompareContext<'_>,
                 trunc: &mut Truncation,
                 hl: &mut Vec<String>,
                 hr: &mut Vec<String>,
                 start: &mut Option<(Option<usize>, Option<usize>)>,
                 idx: &mut usize,
                 emitted: &mut usize,
                 omitted: &mut usize| {
        if hl.is_empty() && hr.is_empty() {
            return;
        }
        if *emitted >= MAX_TEXT_HUNKS {
            *omitted += 1;
        } else {
            let (ll, rl) = start.unwrap_or((None, None));
            let st = if hl.is_empty() {
                DiffStatus::Added
            } else if hr.is_empty() {
                DiffStatus::Removed
            } else {
                DiffStatus::Modified
            };
            let member = format!("hunk/{}:L{}:R{}", *idx, line_no(ll), line_no(rl));
            let child = detail_node(
                child_path(left.path, &sanitize_member(&member)),
                kind,
                st,
                "lines",
                Some(hl.join("\n")),
                Some(hr.join("\n")),
            );
            push_child(node, child, ctx, trunc);
            *emitted += 1;
        }
        *idx += 1;
        hl.clear();
        hr.clear();
        *start = None;
    };

    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Equal => flush(
                &mut node,
                ctx,
                &mut trunc,
                &mut hunk_left,
                &mut hunk_right,
                &mut hunk_start,
                &mut hunk_index,
                &mut emitted,
                &mut omitted,
            ),
            ChangeTag::Delete => {
                if hunk_start.is_none() {
                    hunk_start = Some((change.old_index(), change.new_index()));
                }
                hunk_left.push(format!(
                    "-{}",
                    change.value().trim_end_matches(['\n', '\r'])
                ));
            }
            ChangeTag::Insert => {
                if hunk_start.is_none() {
                    hunk_start = Some((change.old_index(), change.new_index()));
                } else if hunk_start.and_then(|s| s.1).is_none() {
                    if let Some(s) = hunk_start.as_mut() {
                        s.1 = change.new_index();
                    }
                }
                hunk_right.push(format!(
                    "+{}",
                    change.value().trim_end_matches(['\n', '\r'])
                ));
            }
        }
    }
    flush(
        &mut node,
        ctx,
        &mut trunc,
        &mut hunk_left,
        &mut hunk_right,
        &mut hunk_start,
        &mut hunk_index,
        &mut emitted,
        &mut omitted,
    );

    if node.children.is_empty() && !trunc.is_hit() {
        // Bytes differ but lines compare equal, e.g. line-ending or trailing
        // newline differences, or lossy decoding of invalid UTF-8.
        let reason = if l == r {
            "bytes differ but decode to the same text"
        } else {
            "line contents are equal but line endings or the trailing newline differ"
        };
        let child = detail_node(
            child_path(left.path, "bytes"),
            kind,
            DiffStatus::Modified,
            "text",
            Some(reason.to_string()),
            None,
        );
        push_child(&mut node, child, ctx, &mut trunc);
    }
    if omitted > 0 {
        node.metadata.push(reprodiff_core::MetadataDiff {
            key: reprodiff_core::MetadataKey::Other("omitted-hunks".to_string()),
            left: Some(omitted.to_string()),
            right: None,
        });
    }
    trunc.apply(&mut node);
    node
}

#[cfg(test)]
mod tests {
    use super::*;
    use reprodiff_core::{Budget, Dispatcher, ResourceLimits};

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

    pub(crate) fn run_text(a: &[u8], b: &[u8], limits: ResourceLimits) -> DiffNode {
        let d = NoDispatch;
        let mut budget = Budget::new(limits);
        let mut ctx = CompareContext {
            budget: &mut budget,
            depth: 0,
            dispatcher: &d,
        };
        TextComparator
            .compare(
                &mut ctx,
                Artifact {
                    path: "t.txt",
                    bytes: a,
                    mode: None,
                },
                Artifact {
                    path: "t.txt",
                    bytes: b,
                    mode: None,
                },
            )
            .unwrap()
    }

    #[test]
    fn probe_requires_text_on_both_sides() {
        let t = Artifact {
            path: "a",
            bytes: b"hello",
            mode: None,
        };
        let b = Artifact {
            path: "b",
            bytes: b"\0\xff",
            mode: None,
        };
        assert_eq!(TextComparator.probe(&t, &t), Probe::Fallback);
        assert_eq!(TextComparator.probe(&t, &b), Probe::No);
    }

    #[test]
    fn identical_text() {
        let n = run_text(b"a\nb\n", b"a\nb\n", ResourceLimits::default());
        assert_eq!(n.status, DiffStatus::Identical);
    }

    #[test]
    fn changed_line() {
        let n = run_text(b"a\nb\nc\n", b"a\nB\nc\nd\n", ResourceLimits::default());
        assert_eq!(n.status, DiffStatus::Modified);
        assert_eq!(n.children.len(), 2);
        assert_eq!(n.children[0].status, DiffStatus::Modified);
        assert_eq!(n.children[0].metadata[0].left.as_deref(), Some("-b"));
        assert_eq!(n.children[0].metadata[0].right.as_deref(), Some("+B"));
        assert_eq!(n.children[1].status, DiffStatus::Added);
        assert_eq!(n.children[1].path, "t.txt!/hunk/1:L-:R4");
    }

    #[test]
    fn trailing_newline_only() {
        let n = run_text(b"a\n", b"a", ResourceLimits::default());
        assert_eq!(n.status, DiffStatus::Modified);
        assert_eq!(n.children.len(), 1);
    }

    #[test]
    fn budget_truncates() {
        let limits = ResourceLimits {
            max_entries: 1,
            ..ResourceLimits::default()
        };
        let n = run_text(b"a\nb\nc\n", b"A\nb\nC\n", limits);
        assert_eq!(n.children.len(), 1);
        assert_eq!(n.warnings.len(), 1);
    }
}
