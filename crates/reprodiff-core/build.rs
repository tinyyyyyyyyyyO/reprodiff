//! Exposes the product name from the workspace `product-name.txt` as the
//! compile-time environment variable `REPRODIFF_PRODUCT_NAME`.
use std::path::Path;

fn main() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../product-name.txt");
    println!("cargo:rerun-if-changed={}", path.display());
    let name = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let name = name.trim();
    assert!(
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
        "product-name.txt must contain one lowercase ASCII name, found {name:?}"
    );
    println!("cargo:rustc-env=REPRODIFF_PRODUCT_NAME={name}");
}
