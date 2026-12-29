//! ELF comparator.

use crate::common::hex;
use crate::detect::{detect_kind, is_elf, is_macho, is_pe, is_wasm};
use crate::exec::{compare_models, fill_common, malformed, type_changed, Model};
use object::elf;
use object::read::elf::{Dyn, ElfFile, FileHeader};
use object::{Object, ObjectSection};
use reprodiff_core::{
    Artifact, Comparator, CompareContext, CompareError, DiffNode, NodeKind, Probe,
};

/// Compares ELF objects.
#[derive(Debug, Default, Clone, Copy)]
pub struct ElfComparator;

/// Builds the structural model of an ELF object.
pub fn model(bytes: &[u8]) -> Result<Model, String> {
    let file = object::File::parse(bytes).map_err(|e| e.to_string())?;
    if file.format() != object::BinaryFormat::Elf {
        return Err("not an ELF object".to_string());
    }
    let mut m = Model {
        build_id_label: "build-id",
        ..Model::default()
    };
    fill_common(&file, &mut m);
    match file.build_id() {
        Ok(Some(id)) => m.build_id = Some(hex(id)),
        Ok(None) => {}
        Err(e) => m.notes.push(format!("build-id unreadable: {e}")),
    }
    m.build_id_sections.push(".note.gnu.build-id".to_string());
    for lib in needed_libraries(bytes) {
        if !m.libraries.contains(&lib) {
            m.libraries.push(lib);
        }
    }
    m.libraries.sort();
    Ok(m)
}

fn needed<Elf: FileHeader>(elf: &ElfFile<'_, Elf>, bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let endian = elf.endian();
    let Ok(sections) = elf.elf_header().sections(endian, bytes) else {
        return out;
    };
    let Ok(Some((dyns, link))) = sections.dynamic(endian, bytes) else {
        return out;
    };
    let Ok(strings) = sections.strings(endian, bytes, link) else {
        return out;
    };
    for d in dyns {
        if d.d_tag(endian).into() == elf::DT_NEEDED.into() {
            if let Ok(off) = u32::try_from(d.d_val(endian).into()) {
                if let Ok(name) = strings.get(off) {
                    out.push(String::from_utf8_lossy(name).into_owned());
                }
            }
        }
    }
    out
}

/// Dynamic library dependencies listed by `DT_NEEDED` entries.
pub fn needed_libraries(bytes: &[u8]) -> Vec<String> {
    if let Ok(e) = ElfFile::<elf::FileHeader64<object::Endianness>>::parse(bytes) {
        return needed(&e, bytes);
    }
    if let Ok(e) = ElfFile::<elf::FileHeader32<object::Endianness>>::parse(bytes) {
        return needed(&e, bytes);
    }
    Vec::new()
}

/// True if the bytes start with the ELF magic.
pub fn probe_elf(bytes: &[u8]) -> bool {
    is_elf(bytes)
}

impl Comparator for ElfComparator {
    fn name(&self) -> &'static str {
        "elf"
    }

    fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
        if is_elf(left.bytes) || is_elf(right.bytes) {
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
        if is_elf(left.bytes) != is_elf(right.bytes) {
            let lk = detect_kind(left.bytes, left.path);
            let rk = detect_kind(right.bytes, right.path);
            let _ = (is_macho, is_pe, is_wasm);
            return Ok(type_changed(ctx, left, right, lk, rk));
        }
        match (model(left.bytes), model(right.bytes)) {
            (Ok(lm), Ok(rm)) => Ok(compare_models(ctx, left, right, NodeKind::Elf, &lm, &rm)),
            (l, r) => {
                let reason = l.err().or(r.err()).unwrap_or_default();
                Ok(malformed(
                    ctx,
                    left,
                    right,
                    NodeKind::Elf,
                    &format!("ELF parse failed: {reason}"),
                ))
            }
        }
    }
}

/// Section names, for inspect.
pub fn section_names(bytes: &[u8]) -> Vec<String> {
    let Ok(file) = object::File::parse(bytes) else {
        return Vec::new();
    };
    file.sections()
        .filter_map(|s| s.name().ok().map(str::to_string))
        .collect()
}
