//! Built-in byte fallback comparator.
//!
//! Used when no registered format handler recognizes the pair. It reports
//! whether the bytes differ; format-aware handlers registered by later phases
//! probe stronger and take precedence.

use crate::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, NodeKind, Probe,
};

/// Compares any pair of artifacts byte for byte.
pub(crate) struct ByteFallback;

impl Comparator for ByteFallback {
    fn name(&self) -> &'static str {
        "bytes"
    }

    fn probe(&self, _left: &Artifact<'_>, _right: &Artifact<'_>) -> Probe {
        Probe::Fallback
    }

    fn compare(
        &self,
        _ctx: &mut CompareContext<'_>,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        if left.bytes == right.bytes {
            return Ok(DiffNode::leaf(
                left.path,
                NodeKind::File,
                DiffStatus::Identical,
            ));
        }
        let mut node = DiffNode::leaf(left.path, NodeKind::Binary, DiffStatus::Modified);
        node.metadata.push(crate::MetadataDiff {
            key: crate::MetadataKey::Size,
            left: Some(left.bytes.len().to_string()),
            right: Some(right.bytes.len().to_string()),
        });
        if left.bytes.len() == right.bytes.len() {
            node.metadata.pop();
        }
        Ok(node)
    }
}
