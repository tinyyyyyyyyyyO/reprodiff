#[path = "../../reprodiff-formats/tests/exec_fixtures.rs"]
mod fixtures;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn inspect(path: &Path, kind: &str) -> String {
    let json = Command::new(env!("CARGO_BIN_EXE_reprodiff"))
        .arg("inspect")
        .arg(path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let out = String::from_utf8(json.stdout).unwrap();
    assert!(json.status.success(), "{}: {out}", path.display());
    assert!(
        out.contains(&format!("\"kind\": \"{kind}\"")),
        "{}: expected {kind}: {out}",
        path.display()
    );
    assert!(!out.contains("unrecognized binary data"), "{out}");

    let tree = Command::new(env!("CARGO_BIN_EXE_reprodiff"))
        .arg("inspect")
        .arg(path)
        .output()
        .unwrap();
    assert!(tree.status.success());
    let text = String::from_utf8(tree.stdout).unwrap();
    assert!(text.contains(&format!("kind: {kind}\n")), "{text}");
    out
}

#[test]
fn inspect_parses_executables_and_wasm() {
    let t =
        Temp(std::env::temp_dir().join(format!("reprodiff-inspect-exec-{}", std::process::id())));
    fs::create_dir_all(&t.0).unwrap();
    let elf = root().join("fixtures/compiled/bin/path_build_left");
    assert!(inspect(&elf, "elf").contains("sections: "));

    let macho = fixtures::macho64(Some([1; 16]), b"\x90", &["_main"]);
    let cases = [
        ("thin.macho", macho.clone(), "mach-o", "sections: "),
        (
            "universal",
            fixtures::fat(&[(0x0100_0007, macho)]),
            "mach-o",
            "universal binary with 1 slices",
        ),
        (
            "sample.exe",
            fixtures::pe64(b"\x90", 12345),
            "pe",
            "coff-timestamp: 12345",
        ),
        (
            "sample.wasm",
            fixtures::wasm("run", &[], None),
            "wasm",
            "exports: 1",
        ),
    ];
    for (name, bytes, kind, expected) in cases {
        let p = t.0.join(name);
        fs::write(&p, bytes).unwrap();
        let out = inspect(&p, kind);
        assert!(!out.contains("parse error"), "{name}: {out}");
        assert!(out.contains(expected), "{name}: {out}");
    }
}

#[test]
fn inspect_parses_archives_and_compressed_nested_content() {
    let cases = [
        (
            "metadata-drift-tar/left/archive.tar",
            "tar",
            "entry etc/app.conf:",
        ),
        (
            "ordering-drift-whl/left/pkg-1.0-py3-none-any.whl",
            "zip",
            "entries:",
        ),
        ("ordering-drift-jar/left/app.jar", "zip", "entries:"),
        (
            "content-diff-deb/left/demo_1.0_all.deb",
            "deb",
            "entry ./etc/demo/demo.conf:",
        ),
        (
            "timestamp-drift-nested-tar-gz/left/artifact.tar.gz",
            "gzip",
            "entry pkg/config.txt:",
        ),
        (
            "compression-header-diff-gzip-level/left/payload.gz",
            "gzip",
            "decompressed:",
        ),
    ];
    for (file, kind, expected) in cases {
        let out = inspect(&root().join("fixtures/pairs").join(file), kind);
        assert!(!out.contains("parse error"), "{file}: {out}");
        assert!(out.contains(expected), "{file}: missing {expected}: {out}");
    }
}

fn ar(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}",
        format!("{name}/"),
        0,
        0,
        0,
        "100644",
        data.len()
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&[0x60, b'\n']);
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

#[test]
fn inspect_parses_ar_and_other_compression_wrappers() {
    let t =
        Temp(std::env::temp_dir().join(format!("reprodiff-inspect-other-{}", std::process::id())));
    fs::create_dir_all(&t.0).unwrap();

    let wasm = fixtures::wasm("run", &[], None);
    let p = t.0.join("lib.a");
    fs::write(&p, ar("module.wasm", &wasm)).unwrap();
    let out = inspect(&p, "ar");
    assert!(out.contains("entry module.wasm: wasm"), "{out}");
    assert!(out.contains("exports: 1"), "{out}");

    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"built in /home/alice/src\n").unwrap();
    let p = t.0.join("compressed");
    fs::write(&p, enc.finish().unwrap()).unwrap();
    let out = inspect(&p, "gzip");
    assert!(out.contains("path-leak"), "{out}");
    assert!(out.contains("/home/alice/src"), "{out}");

    let bz = root().join("crates/reprodiff-formats/tests/fixtures/bzip2/payload.l9.bz2");
    assert!(inspect(&bz, "bzip2").contains("decompressed:"));
}

#[test]
fn inspect_reports_malformed_archives_and_zip_bomb_limits() {
    let pairs = root().join("fixtures/pairs");
    for (file, kind) in [
        ("bad-checksum.tar", "tar"),
        ("bad-crc.gz", "gzip"),
        ("truncated.deb", "deb"),
        ("truncated.tar", "tar"),
        ("truncated.tar.gz", "gzip"),
        ("truncated.zip", "zip"),
    ] {
        let p = pairs.join("malformed-archives/left").join(file);
        let out = inspect(&p, kind);
        assert!(out.contains("malformed"), "{file}: {out}");
    }
    let out = inspect(&pairs.join("zip-bomb/right/bomb.zip"), "zip");
    assert!(out.contains("truncated"), "{out}");
}
