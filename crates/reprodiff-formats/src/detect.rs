//! Content-based format detection by magic bytes.

use crate::common::is_text;
use reprodiff_core::NodeKind;

/// True if the bytes start with the ELF magic.
pub fn is_elf(b: &[u8]) -> bool {
    b.starts_with(b"\x7fELF")
}

/// True if the bytes are a universal (fat) Mach-O binary.
///
/// `CA FE BA BE` is also the Java class-file magic. A fat Mach-O stores the
/// architecture count there, which is small, while a class file stores a
/// minor and major version whose major part is at least 45.
pub fn macho_fat_kind(b: &[u8]) -> bool {
    if b.len() < 8 {
        return false;
    }
    let magic = [b[0], b[1], b[2], b[3]];
    let nfat = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    match magic {
        [0xca, 0xfe, 0xba, 0xbe] => (1..=45).contains(&nfat),
        [0xca, 0xfe, 0xba, 0xbf] => (1..=45).contains(&nfat),
        _ => false,
    }
}

/// True if the bytes are a thin or universal Mach-O object.
pub fn is_macho(b: &[u8]) -> bool {
    if b.len() < 4 {
        return false;
    }
    matches!(
        [b[0], b[1], b[2], b[3]],
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
    ) || macho_fat_kind(b)
}

/// True if the bytes are a PE image (`MZ` followed by a `PE\0\0` signature).
pub fn is_pe(b: &[u8]) -> bool {
    if b.len() < 0x40 || !b.starts_with(b"MZ") {
        return false;
    }
    let lfanew = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    match lfanew.checked_add(4) {
        Some(end) if end <= b.len() => &b[lfanew..end] == b"PE\0\0",
        _ => false,
    }
}

/// True if the bytes start with the WebAssembly magic.
pub fn is_wasm(b: &[u8]) -> bool {
    b.starts_with(b"\0asm")
}

/// Best-effort kind detection used for type-change reporting and inspect.
pub fn detect_kind(bytes: &[u8], path: &str) -> NodeKind {
    if is_elf(bytes) {
        NodeKind::Elf
    } else if is_macho(bytes) {
        NodeKind::MachO
    } else if is_pe(bytes) {
        NodeKind::Pe
    } else if is_wasm(bytes) {
        NodeKind::Wasm
    } else if crate::json::looks_like_json(bytes) && crate::json::parse_json(bytes).is_ok() {
        NodeKind::Json
    } else {
        let a = reprodiff_core::Artifact {
            path,
            bytes,
            mode: None,
        };
        use reprodiff_core::Comparator;
        if crate::toml::TomlComparator.probe(&a, &a) == reprodiff_core::Probe::Strong {
            NodeKind::Toml
        } else if is_text(bytes) {
            NodeKind::Text
        } else {
            NodeKind::Binary
        }
    }
}
