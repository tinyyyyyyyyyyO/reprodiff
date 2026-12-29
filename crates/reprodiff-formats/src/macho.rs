//! Mach-O comparator, including universal (fat) binaries.

use crate::common::{check_depth, child_path, hex, push_child, set_digests, Truncation};
use crate::detect::{detect_kind, is_macho, macho_fat_kind};
use crate::exec::{compare_models, fill_common, malformed, type_changed, Model};
use object::macho;
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::Object;
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, NodeKind, Probe,
};

/// Compares Mach-O objects and universal binaries.
#[derive(Debug, Default, Clone, Copy)]
pub struct MachOComparator;

/// Builds the structural model of a thin Mach-O object.
pub fn model(bytes: &[u8]) -> Result<Model, String> {
    let file = object::File::parse(bytes).map_err(|e| e.to_string())?;
    if file.format() != object::BinaryFormat::MachO {
        return Err("not a Mach-O object".to_string());
    }
    let mut m = Model {
        build_id_label: "uuid",
        ..Model::default()
    };
    fill_common(&file, &mut m);
    match file.mach_uuid() {
        Ok(Some(id)) => m.build_id = Some(hex(&id)),
        Ok(None) => {}
        Err(e) => m.notes.push(format!("LC_UUID unreadable: {e}")),
    }
    m.build_id_sections.push("__LINKEDIT".to_string());
    m.libraries.sort();
    Ok(m)
}

/// One architecture slice of a universal binary.
#[derive(Clone, Debug)]
pub struct Slice {
    /// Architecture name.
    pub arch: String,
    /// Slice bytes.
    pub data: Vec<u8>,
}

fn arch_name(a: object::Architecture, cputype: u32) -> String {
    if a == object::Architecture::Unknown {
        format!("cpu-{cputype}")
    } else {
        format!("{a:?}").to_ascii_lowercase()
    }
}

/// Parses the slices of a universal binary.
pub fn fat_slices(bytes: &[u8]) -> Result<Vec<Slice>, String> {
    let mut out = Vec::new();
    if let Ok(fat) = MachOFatFile32::parse(bytes) {
        for a in fat.arches().iter().take(64) {
            let data = a.data(bytes).map_err(|e| e.to_string())?;
            out.push(Slice {
                arch: arch_name(a.architecture(), a.cputype()),
                data: data.to_vec(),
            });
        }
        return Ok(out);
    }
    if let Ok(fat) = MachOFatFile64::parse(bytes) {
        for a in fat.arches().iter().take(64) {
            let data = a.data(bytes).map_err(|e| e.to_string())?;
            out.push(Slice {
                arch: arch_name(a.architecture(), a.cputype()),
                data: data.to_vec(),
            });
        }
        return Ok(out);
    }
    let _ = macho::FAT_MAGIC;
    Err("invalid universal binary".to_string())
}

fn compare_fat(
    ctx: &mut CompareContext<'_>,
    left: Artifact<'_>,
    right: Artifact<'_>,
    ls: Result<Vec<Slice>, String>,
    rs: Result<Vec<Slice>, String>,
) -> DiffNode {
    let (ls, rs) = match (ls, rs) {
        (Ok(l), Ok(r)) => (l, r),
        (l, r) => {
            let reason = l.err().or(r.err()).unwrap_or_default();
            return malformed(
                ctx,
                left,
                right,
                NodeKind::MachO,
                &format!("universal binary parse failed: {reason}"),
            );
        }
    };
    let mut trunc = Truncation::default();
    let depth_ok = check_depth(ctx, &mut trunc);
    let mut node = DiffNode::leaf(
        left.path,
        NodeKind::MachO,
        if left.bytes == right.bytes {
            DiffStatus::Identical
        } else {
            DiffStatus::Modified
        },
    );
    set_digests(&mut node, left.bytes, right.bytes);
    if left.bytes == right.bytes || !depth_ok {
        trunc.apply(&mut node);
        return node;
    }
    let mut names: Vec<String> = Vec::new();
    for s in ls.iter().chain(rs.iter()) {
        if !names.contains(&s.arch) {
            names.push(s.arch.clone());
        }
    }
    for name in names {
        let l = ls.iter().find(|s| s.arch == name);
        let r = rs.iter().find(|s| s.arch == name);
        let path = child_path(left.path, &format!("arch/{name}"));
        let child = match (l, r) {
            (Some(l), Some(r)) => {
                let la = Artifact {
                    path: &path,
                    bytes: &l.data,
                    mode: None,
                };
                let ra = Artifact {
                    path: &path,
                    bytes: &r.data,
                    mode: None,
                };
                let mut budget_depth = ctx.depth;
                budget_depth = budget_depth.saturating_add(1);
                let saved = ctx.depth;
                ctx.depth = budget_depth;
                let c = match (model(&l.data), model(&r.data)) {
                    (Ok(lm), Ok(rm)) => compare_models(ctx, la, ra, NodeKind::MachO, &lm, &rm),
                    (a, b) => {
                        let reason = a.err().or(b.err()).unwrap_or_default();
                        malformed(ctx, la, ra, NodeKind::MachO, &reason)
                    }
                };
                ctx.depth = saved;
                c
            }
            (Some(_), None) => DiffNode::leaf(path, NodeKind::MachO, DiffStatus::Removed),
            (None, Some(_)) => DiffNode::leaf(path, NodeKind::MachO, DiffStatus::Added),
            (None, None) => continue,
        };
        for f in &child.findings {
            if !node.findings.contains(f) {
                node.findings.push(f.clone());
            }
        }
        for w in &child.warnings {
            node.warnings.push(w.clone());
        }
        push_child(&mut node, child, ctx, &mut trunc);
    }
    if node.status == DiffStatus::Modified
        && node
            .children
            .iter()
            .all(|c| c.status == DiffStatus::Identical)
    {
        // Same slices, different container bytes (padding or header).
        node.metadata.push(reprodiff_core::MetadataDiff {
            key: reprodiff_core::MetadataKey::Other("container".to_string()),
            left: Some("universal binary bytes differ outside slices".to_string()),
            right: None,
        });
    }
    trunc.apply(&mut node);
    node
}

impl Comparator for MachOComparator {
    fn name(&self) -> &'static str {
        "mach-o"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_macho(left.bytes) || is_macho(right.bytes) {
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
        if is_macho(left.bytes) != is_macho(right.bytes) {
            return Ok(type_changed(
                ctx,
                left,
                right,
                detect_kind(left.bytes, left.path),
                detect_kind(right.bytes, right.path),
            ));
        }
        let lf = macho_fat_kind(left.bytes);
        let rf = macho_fat_kind(right.bytes);
        if lf || rf {
            let ls = if lf {
                fat_slices(left.bytes)
            } else {
                thin_as_slice(left.bytes)
            };
            let rs = if rf {
                fat_slices(right.bytes)
            } else {
                thin_as_slice(right.bytes)
            };
            return Ok(compare_fat(ctx, left, right, ls, rs));
        }
        match (model(left.bytes), model(right.bytes)) {
            (Ok(lm), Ok(rm)) => Ok(compare_models(ctx, left, right, NodeKind::MachO, &lm, &rm)),
            (l, r) => {
                let reason = l.err().or(r.err()).unwrap_or_default();
                Ok(malformed(
                    ctx,
                    left,
                    right,
                    NodeKind::MachO,
                    &format!("Mach-O parse failed: {reason}"),
                ))
            }
        }
    }
}

fn thin_as_slice(bytes: &[u8]) -> Result<Vec<Slice>, String> {
    let arch = object::File::parse(bytes)
        .map(|f| arch_name(f.architecture(), 0))
        .unwrap_or_else(|_| "unknown".to_string());
    Ok(vec![Slice {
        arch,
        data: bytes.to_vec(),
    }])
}
