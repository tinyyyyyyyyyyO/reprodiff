//! PE/COFF comparator.

use crate::detect::{detect_kind, is_pe};
use crate::exec::{compare_models, fill_common, malformed, type_changed, Model};
use object::Object;
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, NodeKind, Probe,
};

/// Compares PE images.
#[derive(Debug, Default, Clone, Copy)]
pub struct PeComparator;

/// Builds the structural model of a PE image.
pub fn model(bytes: &[u8]) -> Result<Model, String> {
    let file = object::File::parse(bytes).map_err(|e| e.to_string())?;
    if !matches!(
        file.format(),
        object::BinaryFormat::Pe | object::BinaryFormat::Coff
    ) {
        return Err("not a PE image".to_string());
    }
    let mut m = Model {
        build_id_label: "pdb-guid",
        ..Model::default()
    };
    fill_common(&file, &mut m);
    if let Ok(Some(cv)) = file.pdb_info() {
        m.build_id = Some(format!(
            "{} age {}",
            crate::common::hex(&cv.guid()),
            cv.age()
        ));
    }
    if let Some(ts) = pe_timestamp(bytes) {
        m.header
            .push(("coff-timestamp".to_string(), format!("{ts}")));
    }
    m.libraries.sort();
    Ok(m)
}

/// COFF header `TimeDateStamp`, if the PE headers are readable.
pub fn pe_timestamp(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") {
        return None;
    }
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().ok()?) as usize;
    let off = lfanew.checked_add(8)?;
    let b = bytes.get(off..off.checked_add(4)?)?;
    if bytes.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

impl Comparator for PeComparator {
    fn name(&self) -> &'static str {
        "pe"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_pe(left.bytes) || is_pe(right.bytes) {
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
        if is_pe(left.bytes) != is_pe(right.bytes) {
            return Ok(type_changed(
                ctx,
                left,
                right,
                detect_kind(left.bytes, left.path),
                detect_kind(right.bytes, right.path),
            ));
        }
        match (model(left.bytes), model(right.bytes)) {
            (Ok(lm), Ok(rm)) => Ok(compare_models(ctx, left, right, NodeKind::Pe, &lm, &rm)),
            (l, r) => {
                let reason = l.err().or(r.err()).unwrap_or_default();
                Ok(malformed(
                    ctx,
                    left,
                    right,
                    NodeKind::Pe,
                    &format!("PE parse failed: {reason}"),
                ))
            }
        }
    }
}
