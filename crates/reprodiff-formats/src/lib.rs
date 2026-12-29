//! Format handlers for reprodiff.
//!
//! Archive and compression handlers: tar, zip (including .whl, .jar, and
//! .crate), Unix ar and Debian .deb, and gzip, zstd, xz, and bzip2 wrappers.
//!
//! Executable and text handlers: ELF, Mach-O, PE, Wasm, JSON, TOML, text, and
//! a structured binary fallback.
//!
//! Filesystem directory traversal belongs to the core engine.
//!
//! Register handlers with [`register_all`] or build a ready engine with
//! [`default_engine`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod ar;
pub mod binary;
pub mod bzip2;
pub mod common;
pub mod compress;
pub mod detect;
pub mod dispatch;
pub mod elf;
pub mod exec;
pub mod json;
pub mod macho;
pub mod pe;
pub mod structured;
pub mod tar;
pub mod text;
pub mod toml;
pub mod wasm;
#[path = "zipfmt.rs"]
pub mod zip;

use reprodiff_core::{Comparator, Engine};

pub use ar::ArComparator;
pub use binary::BinaryComparator;
pub use compress::{CompressionComparator, WrapFormat, BZIP2, GZIP, XZ, ZSTD};
pub use detect::detect_kind;
pub use dispatch::{compare_bytes, LocalDispatcher};
pub use elf::ElfComparator;
pub use json::JsonComparator;
pub use macho::MachOComparator;
pub use pe::PeComparator;
pub use tar::TarComparator;
pub use text::TextComparator;
pub use toml::TomlComparator;
pub use wasm::WasmComparator;
pub use zip::ZipComparator;

/// Archive and compression comparators in registration order.
///
/// Compression wrappers come first so a compressed tar is unwrapped before
/// the inner archive is compared through the dispatcher.
pub fn archive_comparators() -> Vec<Box<dyn Comparator>> {
    vec![
        Box::new(compress::GZIP),
        Box::new(compress::ZSTD),
        Box::new(compress::XZ),
        Box::new(compress::BZIP2),
        Box::new(TarComparator),
        Box::new(ZipComparator),
        Box::new(ArComparator),
    ]
}

/// Executable, bytecode, and structured-text comparators in registration order.
pub fn exec_comparators() -> Vec<Box<dyn Comparator>> {
    vec![
        Box::new(ElfComparator),
        Box::new(MachOComparator),
        Box::new(PeComparator),
        Box::new(WasmComparator),
        Box::new(JsonComparator),
        Box::new(TomlComparator),
        Box::new(TextComparator),
        Box::new(BinaryComparator),
    ]
}

/// All format comparators: archives first, then executables and text.
pub fn comparators() -> Vec<Box<dyn Comparator>> {
    let mut out = archive_comparators();
    out.extend(exec_comparators());
    out
}

/// Appends archive and compression comparators to a registry.
pub fn register(registry: &mut Vec<Box<dyn Comparator>>) {
    registry.extend(comparators());
}

/// Registers every format comparator on a core [`Engine`].
pub fn register_all(engine: &mut Engine) {
    for c in comparators() {
        engine.register(c);
    }
}

/// Builds an [`Engine`] with every format comparator registered.
pub fn default_engine() -> Engine {
    let mut engine = Engine::new();
    register_all(&mut engine);
    engine
}
