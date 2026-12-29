//! Archive and compression format handlers for reprodiff.
//!
//! This crate implements [`reprodiff_core::Comparator`] for tar, zip
//! (including .whl, .jar, and .crate), Unix ar and Debian .deb, and the
//! gzip, zstd, xz, and bzip2 compression wrappers.
//!
//! Filesystem directory traversal is not implemented here; it belongs to the
//! core engine.
//!
//! Register the handlers with [`comparators`] or [`register`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod ar;
pub mod bzip2;
pub mod common;
pub mod compress;
pub mod tar;
#[path = "zipfmt.rs"]
pub mod zip;

use reprodiff_core::Comparator;

pub use ar::ArComparator;
pub use compress::{CompressionComparator, WrapFormat, BZIP2, GZIP, XZ, ZSTD};
pub use tar::TarComparator;
pub use zip::ZipComparator;

/// Returns the archive and compression comparators in registration order.
///
/// Compression wrappers come first so a compressed tar is unwrapped before
/// the inner archive is compared through the dispatcher.
pub fn comparators() -> Vec<Box<dyn Comparator>> {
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

/// Appends the archive and compression comparators to a registry.
pub fn register(registry: &mut Vec<Box<dyn Comparator>>) {
    registry.extend(comparators());
}
