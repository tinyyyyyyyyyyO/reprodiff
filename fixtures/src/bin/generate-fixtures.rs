//! Regenerates the fixture tree under fixtures/.
//!
//! Usage: generate-fixtures [--out DIR] [--rebuild-binaries]
//!
//! `--rebuild-binaries` recompiles the real test binaries with the local
//! `cc` into fixtures/compiled/bin before generating. Without it the
//! committed binaries are reused, so tests never need a compiler.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let mut out = reprodiff_fixtures::fixtures_dir();
    let mut rebuild = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => out = PathBuf::from(args.next().expect("--out needs a directory")),
            "--rebuild-binaries" => rebuild = true,
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    if rebuild {
        if let Err(e) = rebuild_binaries() {
            eprintln!("rebuilding compiled binaries failed: {e}");
            std::process::exit(1);
        }
    }
    match reprodiff_fixtures::generate_all(&out) {
        Ok(fx) => println!("generated {} fixtures under {}", fx.len(), out.display()),
        Err(e) => {
            eprintln!("generation failed: {e}");
            std::process::exit(1);
        }
    }
}

/// Compiles the C sources in fixtures/compiled/src with cc.
///
/// Each binary is compiled from its own temporary directory.
/// `-ffile-prefix-map` rewrites that directory to a fixed name (/build/left,
/// /build/right, or /build/src), so the output does not depend on where the
/// temporary directory lives, while the two path/build-id binaries still
/// record different build directories.
fn rebuild_binaries() -> std::io::Result<()> {
    let fixtures = reprodiff_fixtures::fixtures_dir();
    let src = fixtures.join("compiled/src");
    let bin = fixtures.join("compiled/bin");
    std::fs::create_dir_all(&bin)?;
    let tmp = std::env::temp_dir().join(format!("reprodiff-fixtures-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    let jobs: [(&str, &str, &str); 4] = [
        ("path_build_left", "path_build.c", "/build/left"),
        ("path_build_right", "path_build.c", "/build/right"),
        ("structure_base", "structure_base.c", "/build/src"),
        ("structure_extra", "structure_extra.c", "/build/src"),
    ];
    for (name, source, mapped) in jobs {
        let dir = tmp.join(name);
        std::fs::create_dir_all(&dir)?;
        std::fs::copy(src.join(source), dir.join(source))?;
        let status = Command::new("cc")
            .current_dir(&dir)
            .arg("-g1")
            .arg(format!(
                "-ffile-prefix-map={dir}={mapped}",
                dir = dir.display()
            ))
            .arg(source)
            .arg("-o")
            .arg(bin.join(name))
            .status()?;
        if !status.success() {
            return Err(std::io::Error::other(format!("cc failed for {name}")));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
