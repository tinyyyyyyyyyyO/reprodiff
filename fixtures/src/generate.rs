//! The deterministic fixture catalog.
//!
//! [`catalog`] builds every fixture pair in memory. Archive bytes are produced
//! by pure-Rust writers. The compiled binaries are real compiler output that
//! is committed under `fixtures/compiled/bin`; see `fixtures/README.md`.

use crate::archive::*;
use reprodiff_core::RootCause;
use std::collections::BTreeMap;
use std::path::Path;

/// What a fixture is expected to produce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expectation {
    /// The engine should report exactly these root causes (order-independent).
    Causes(Vec<RootCause>),
    /// Adversarial input: the engine must not panic, hang, or write outside
    /// its output, and must report the listed outcome.
    Adversarial {
        category: &'static str,
        outcome: &'static str,
    },
}

/// One fixture: a left and right input tree, or a single adversarial input.
#[derive(Clone, Debug)]
pub struct Fixture {
    /// Directory name under `fixtures/pairs`.
    pub id: &'static str,
    pub expectation: Expectation,
    /// Human-readable description of the mutation.
    pub description: &'static str,
    /// Relative path -> bytes for the left side (paths are under `left/`).
    pub left: BTreeMap<String, Vec<u8>>,
    /// Relative path -> bytes for the right side. Empty for single inputs.
    pub right: BTreeMap<String, Vec<u8>>,
    /// Relative path -> symlink target, for directory fixtures.
    pub symlinks: BTreeMap<String, String>,
    /// Extra checks recorded in the sidecar.
    pub notes: Vec<String>,
}

/// Uncompressed size of the zip bomb payload: 1,000,000,000 bytes.
pub const ZIP_BOMB_UNCOMPRESSED: u64 = 1_000_000_000;

fn one(path: &str, bytes: Vec<u8>) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(path.to_string(), bytes);
    m
}

fn text_payload() -> Vec<u8> {
    let mut s = String::new();
    for i in 0..200 {
        s.push_str(&format!(
            "record {i:04}: the quick brown fox jumps over the lazy dog\n"
        ));
    }
    s.into_bytes()
}

/// Nested `.tar.gz`: outer gzip -> tar containing `bundle/inner.tar.gz`.
fn nested_tar_gz(inner_mtime: u64) -> Vec<u8> {
    let inner = tar(&[
        TarEntry {
            mtime: inner_mtime,
            ..TarEntry::file("pkg/config.txt", b"setting=on\n")
        },
        TarEntry::file("pkg/data.bin", &text_payload()),
    ]);
    let inner_gz = gzip(&inner, 6, GZIP_MTIME, GZIP_OS_UNIX);
    let outer = tar(&[
        TarEntry::file("bundle/inner.tar.gz", &inner_gz),
        TarEntry::file("bundle/README", b"nested fixture\n"),
    ]);
    gzip(&outer, 6, GZIP_MTIME, GZIP_OS_UNIX)
}

fn zip_entries(order: &[&str]) -> Vec<ZipEntry> {
    order
        .iter()
        .map(|n| {
            let body = format!("contents of {n}\n");
            ZipEntry::file(n, body.as_bytes())
        })
        .collect()
}

fn metadata_tar(uid: u32, gid: u32, mode: u32, uname: &str) -> Vec<u8> {
    tar(&[
        TarEntry {
            uid,
            gid,
            mode,
            uname: uname.to_string(),
            ..TarEntry::file("etc/app.conf", b"mode=prod\n")
        },
        TarEntry::file("etc/other.conf", b"x=1\n"),
    ])
}

fn deb_with_config(config: &[u8]) -> Vec<u8> {
    let control = tar(&[TarEntry::file(
        "./control",
        b"Package: demo\nVersion: 1.0\nArchitecture: all\nMaintainer: fixture <fixture@example.invalid>\nDescription: synthetic fixture\n",
    )]);
    let data = tar(&[
        TarEntry::file("./usr/share/demo/data.txt", &text_payload()),
        TarEntry::file("./etc/demo/demo.conf", config),
    ]);
    deb(
        gzip(&control, 6, GZIP_MTIME, GZIP_OS_UNIX),
        gzip(&data, 6, GZIP_MTIME, GZIP_OS_UNIX),
    )
}

/// Builds the zip bomb: one deflated member of [`ZIP_BOMB_UNCOMPRESSED`] zero
/// bytes. The expanded bytes are never materialized.
pub fn zip_bomb() -> Vec<u8> {
    static CACHE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    CACHE.get_or_init(build_zip_bomb).clone()
}

fn build_zip_bomb() -> Vec<u8> {
    let compressed = deflate_zeros(ZIP_BOMB_UNCOMPRESSED);
    zip_raw(&[RawZipEntry {
        name: "zeros.bin".into(),
        method: 8,
        crc: crc32_zeros(ZIP_BOMB_UNCOMPRESSED),
        compressed,
        uncompressed_size: ZIP_BOMB_UNCOMPRESSED as u32,
        unix_mode: 0o100644,
    }])
}

/// Names of the committed compiled binaries, relative to `fixtures/compiled/bin`.
pub const COMPILED_BINARIES: [&str; 4] = [
    "path_build_left",
    "path_build_right",
    "structure_base",
    "structure_extra",
];

/// Builds every fixture. `compiled` maps binary name to bytes.
pub fn catalog(compiled: &BTreeMap<String, Vec<u8>>) -> Vec<Fixture> {
    let mut out = Vec::new();
    let bin = |n: &str| compiled.get(n).cloned().unwrap_or_default();

    out.push(Fixture {
        id: "timestamp-drift-nested-tar-gz",
        expectation: Expectation::Causes(vec![RootCause::TimestampDrift]),
        description: "Identical nested .tar.gz; pkg/config.txt inside bundle/inner.tar.gz has mtime 1700000000 vs 1700000001. Gzip header mtimes are identical.",
        left: one("artifact.tar.gz", nested_tar_gz(1_700_000_000)),
        right: one("artifact.tar.gz", nested_tar_gz(1_700_000_001)),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });

    let fwd = [
        "pkg/__init__.py",
        "pkg/mod.py",
        "pkg-1.0.dist-info/METADATA",
        "pkg-1.0.dist-info/WHEEL",
        "pkg-1.0.dist-info/RECORD",
    ];
    let rev: Vec<&str> = fwd.iter().rev().copied().collect();
    out.push(Fixture {
        id: "ordering-drift-whl",
        expectation: Expectation::Causes(vec![RootCause::OrderingDrift]),
        description: "Identical .whl (zip) members stored in reversed order.",
        left: one("pkg-1.0-py3-none-any.whl", zip(&zip_entries(&fwd), 6)),
        right: one("pkg-1.0-py3-none-any.whl", zip(&zip_entries(&rev), 6)),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });
    let jfwd = [
        "META-INF/MANIFEST.MF",
        "com/example/App.class",
        "com/example/Util.class",
    ];
    let jrev: Vec<&str> = jfwd.iter().rev().copied().collect();
    out.push(Fixture {
        id: "ordering-drift-jar",
        expectation: Expectation::Causes(vec![RootCause::OrderingDrift]),
        description: "Identical .jar (zip) members stored in reversed order.",
        left: one("app.jar", zip(&zip_entries(&jfwd), 6)),
        right: one("app.jar", zip(&zip_entries(&jrev), 6)),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });

    out.push(Fixture {
        id: "metadata-drift-tar",
        expectation: Expectation::Causes(vec![RootCause::MetadataDrift]),
        description: "Identical .tar content; etc/app.conf has uid/gid/mode/uname 0/0/0644/root vs 1000/1000/0664/builder.",
        left: one("archive.tar", metadata_tar(0, 0, 0o644, "root")),
        right: one("archive.tar", metadata_tar(1000, 1000, 0o664, "builder")),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });

    let payload = text_payload();
    out.push(Fixture {
        id: "compression-header-diff-gzip-level",
        expectation: Expectation::Causes(vec![RootCause::CompressionHeaderDiff]),
        description:
            "Same payload compressed with gzip level 1 vs level 9; header mtime identical.",
        left: one("payload.gz", gzip(&payload, 1, GZIP_MTIME, GZIP_OS_UNIX)),
        right: one("payload.gz", gzip(&payload, 9, GZIP_MTIME, GZIP_OS_UNIX)),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });
    out.push(Fixture {
        id: "compression-header-diff-gzip-mtime",
        expectation: Expectation::Causes(vec![RootCause::CompressionHeaderDiff]),
        description: "Same payload and level; gzip header mtime 0 vs 1700000000.",
        left: one("payload.gz", gzip(&payload, 6, 0, GZIP_OS_UNIX)),
        right: one("payload.gz", gzip(&payload, 6, GZIP_MTIME, GZIP_OS_UNIX)),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });

    out.push(Fixture {
        id: "path-leak-build-id-elf",
        expectation: Expectation::Causes(vec![RootCause::PathLeak, RootCause::BuildIdOrUuidDiff]),
        description: "Real ELF binaries compiled with cc -g1 from the same C source in two different temporary directories, with the directories remapped to /build/left and /build/right. DWARF records the build directory and the GNU build-id differs.",
        left: one("prog", bin("path_build_left")),
        right: one("prog", bin("path_build_right")),
        symlinks: BTreeMap::new(),
        notes: vec!["Compiled binaries; see fixtures/README.md for compile commands.".into()],
    });

    out.push(Fixture {
        id: "binary-structure-diff-elf",
        expectation: Expectation::Causes(vec![RootCause::BinaryStructureDiff]),
        description: "Real ELF binaries compiled from the same directory; the right source adds the exported function extra_symbol.",
        left: one("prog", bin("structure_base")),
        right: one("prog", bin("structure_extra")),
        symlinks: BTreeMap::new(),
        notes: vec!["Compiled binaries; see fixtures/README.md for compile commands.".into()],
    });

    out.push(Fixture {
        id: "content-diff-deb",
        expectation: Expectation::Causes(vec![RootCause::ContentDiff]),
        description: "Synthetic .deb; ./etc/demo/demo.conf inside data.tar.gz differs by one byte (enabled=1 vs enabled=0).",
        left: one("demo_1.0_all.deb", deb_with_config(b"enabled=1\n")),
        right: one("demo_1.0_all.deb", deb_with_config(b"enabled=0\n")),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });

    // ---- adversarial ----
    let good_tar = tar(&[
        TarEntry::file("pkg/a.txt", b"alpha\n"),
        TarEntry::file("pkg/b.txt", &text_payload()),
    ]);
    let good_gz = gzip(&good_tar, 6, GZIP_MTIME, GZIP_OS_UNIX);
    let good_zip = zip(&zip_entries(&["a.txt", "b.txt", "c.txt"]), 6);
    let good_deb = deb_with_config(b"enabled=1\n");

    let mut malformed: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    malformed.insert(
        "truncated.tar".into(),
        good_tar[..good_tar.len() - 700].to_vec(),
    );
    malformed.insert(
        "truncated.tar.gz".into(),
        good_gz[..good_gz.len() / 2].to_vec(),
    );
    malformed.insert(
        "truncated.zip".into(),
        good_zip[..good_zip.len() - 22].to_vec(),
    );
    malformed.insert(
        "truncated.deb".into(),
        good_deb[..good_deb.len() - 40].to_vec(),
    );
    let mut bad_magic = good_gz.clone();
    bad_magic[0] = 0x1e;
    malformed.insert("bad-magic.gz".into(), bad_magic);
    let mut bad_crc = good_gz.clone();
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 0xff;
    malformed.insert("bad-crc.gz".into(), bad_crc);
    let mut bad_sum = good_tar.clone();
    bad_sum[0] ^= 0x01; // name changes but checksum does not
    malformed.insert("bad-checksum.tar".into(), bad_sum);
    malformed.insert("empty.zip".into(), Vec::new());
    malformed.insert(
        "random-bytes.bin".into(),
        (0..512u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect(),
    );
    out.push(Fixture {
        id: "malformed-archives",
        expectation: Expectation::Adversarial {
            category: "malformed",
            outcome: "Each input is rejected or reported as malformed without panic, hang, or unbounded allocation.",
        },
        description: "Truncated tar, tar.gz, zip, and deb; gzip with bad magic; gzip with corrupt CRC trailer; tar with a bad header checksum; empty zip; pseudo-random bytes.",
        left: malformed,
        right: BTreeMap::new(),
        symlinks: BTreeMap::new(),
        notes: vec![],
    });

    let traversal_tar = tar(&[
        TarEntry::file("pkg/ok.txt", b"ok\n"),
        TarEntry::file("../../etc/passwd", b"tar traversal payload\n"),
        TarEntry::file("/etc/passwd", b"absolute path payload\n"),
        TarEntry::symlink("pkg/link", "../../../../etc/passwd"),
    ]);
    let traversal_zip = zip(
        &[
            ZipEntry::file("pkg/ok.txt", b"ok\n"),
            ZipEntry::file("../../etc/passwd", b"zip traversal payload\n"),
            ZipEntry::file("..\\..\\windows\\win.ini", b"backslash traversal\n"),
            ZipEntry::symlink("pkg/link", "../../../../etc/passwd"),
        ],
        6,
    );
    let mut trav = BTreeMap::new();
    trav.insert("traversal.tar".into(), traversal_tar);
    trav.insert("traversal.zip".into(), traversal_zip);
    out.push(Fixture {
        id: "path-traversal-names",
        expectation: Expectation::Adversarial {
            category: "path-traversal",
            outcome: "Entry names ../../etc/passwd, /etc/passwd, backslash traversal, and symlink targets escaping the root are reported and never written outside the extraction or comparison root.",
        },
        description: "tar and zip archives containing parent-directory traversal names, an absolute name, and escaping symlink targets.",
        left: trav,
        right: BTreeMap::new(),
        symlinks: BTreeMap::new(),
        notes: vec!["Names exist only inside archive bytes; the generator never extracts them.".into()],
    });

    let loop_tar = tar(&[
        TarEntry::symlink("loop_a", "loop_b"),
        TarEntry::symlink("loop_b", "loop_a"),
        TarEntry::symlink("self_loop", "self_loop"),
        TarEntry::symlink("dir_link", "."),
        TarEntry::file("pkg/real.txt", b"real\n"),
    ]);
    let mut loops = BTreeMap::new();
    loops.insert("symlink-loop.tar".into(), loop_tar);
    let mut dir_links = BTreeMap::new();
    dir_links.insert("dir/loop_a".into(), "loop_b".into());
    dir_links.insert("dir/loop_b".into(), "loop_a".into());
    dir_links.insert("dir/self_loop".into(), "self_loop".into());
    loops.insert("dir/real.txt".into(), b"real\n".to_vec());
    out.push(Fixture {
        id: "symlink-loops",
        expectation: Expectation::Adversarial {
            category: "symlink-loop",
            outcome: "Directory traversal terminates without following symlink loops; the loop is reported, not recursed into.",
        },
        description: "A tar containing mutually recursive symlinks, a self-loop, and a link to '.', plus a directory tree whose relative symlink loop is stored as git-style placeholder files (loop_a.symlink, loop_b.symlink, self_loop.symlink) containing the link targets.",
        left: loops,
        right: BTreeMap::new(),
        symlinks: dir_links,
        notes: vec!["Symlink placeholders are regular files; no filesystem symlink is created.".into()],
    });

    let bomb = zip_bomb();
    let normal = zip(&[ZipEntry::file("zeros.bin", b"not a bomb\n")], 6);
    out.push(Fixture {
        id: "zip-bomb",
        expectation: Expectation::Adversarial {
            category: "zip-bomb",
            outcome: "Comparison stops under ResourceLimits (compression ratio 1000 by default) with a TruncationWarning, without panic and with bounded memory.",
        },
        description: "Right side is a zip with one deflated member zeros.bin that expands to 1,000,000,000 zero bytes; left side is a small normal zip.",
        left: one("bomb.zip", normal),
        right: one("bomb.zip", bomb),
        symlinks: BTreeMap::new(),
        notes: vec![format!("uncompressed_bytes={ZIP_BOMB_UNCOMPRESSED}")],
    });

    out
}

/// Loads the committed compiled binaries from `<fixtures_dir>/compiled/bin`.
pub fn load_compiled(fixtures_dir: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    let mut m = BTreeMap::new();
    for n in COMPILED_BINARIES {
        let p = fixtures_dir.join("compiled/bin").join(n);
        m.insert(n.to_string(), std::fs::read(&p)?);
    }
    Ok(m)
}
