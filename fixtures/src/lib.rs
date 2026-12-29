//! Deterministic mutation fixture generator and QA helpers for reprodiff.
//!
//! See `fixtures/README.md`.

#![forbid(unsafe_code)]

pub mod archive;
pub mod generate;
pub mod license;
pub mod manifest;

use generate::Fixture;
use std::io;
use std::path::{Path, PathBuf};

/// Directory of this crate (`fixtures/`).
pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)
}

/// Writes one fixture under `root/pairs/<id>`, replacing any previous copy.
pub fn write_fixture(root: &Path, fx: &Fixture) -> io::Result<()> {
    let dir = root.join("pairs").join(fx.id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    for (rel, bytes) in &fx.left {
        write_file(&dir.join("left").join(rel), bytes)?;
    }
    for (rel, bytes) in &fx.right {
        write_file(&dir.join("right").join(rel), bytes)?;
    }
    // Symlinks are stored as git-style placeholder files whose content is the
    // link target, named `<link>.symlink`. This keeps the tree portable to
    // Windows checkouts and guarantees the generator never creates a link
    // that a walker could follow into a loop.
    for (rel, target) in &fx.symlinks {
        write_file(
            &dir.join("left").join(format!("{rel}.symlink")),
            target.as_bytes(),
        )?;
    }
    write_file(&dir.join("expected.toml"), manifest::sidecar(fx).as_bytes())?;
    Ok(())
}

/// Generates the whole fixture tree and manifest under `root`.
pub fn generate_all(root: &Path) -> io::Result<Vec<Fixture>> {
    let compiled = generate::load_compiled(&fixtures_dir())?;
    let fixtures = generate::catalog(&compiled);
    std::fs::create_dir_all(root.join("pairs"))?;
    for fx in &fixtures {
        write_fixture(root, fx)?;
    }
    write_file(
        &root.join("manifest.toml"),
        manifest::manifest(&fixtures, root).as_bytes(),
    )?;
    Ok(fixtures)
}

/// Collects every file under `dir` as sorted relative path -> bytes.
/// Symlinks are recorded as `symlink:<target>` and never followed.
pub fn snapshot(dir: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let p = entry.path();
            let meta = std::fs::symlink_metadata(&p)?;
            let rel = p
                .strip_prefix(base)
                .expect("under base")
                .to_string_lossy()
                .replace('\\', "/");
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&p)?;
                out.insert(
                    rel,
                    format!("symlink:{}", target.to_string_lossy()).into_bytes(),
                );
            } else if meta.is_dir() {
                walk(base, &p, out)?;
            } else {
                out.insert(rel, std::fs::read(&p)?);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    if dir.exists() {
        walk(dir, dir, &mut out)?;
    }
    Ok(out)
}

use std::collections::BTreeMap;
