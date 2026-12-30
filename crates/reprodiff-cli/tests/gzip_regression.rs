use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::{Compression, GzBuilder};

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "reprodiff-gzip-regression-{}-{name}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        Temp(p)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gzip(data: &[u8], level: u32, mtime: u32, filename: Option<&str>) -> Vec<u8> {
    let mut builder = GzBuilder::new().mtime(mtime);
    if let Some(name) = filename {
        builder = builder.filename(name);
    }
    let mut enc = builder.write(Vec::new(), Compression::new(level));
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn run(l: &Path, r: &Path, extra: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_reprodiff"))
        .arg("diff")
        .arg(l)
        .arg(r)
        .args(extra)
        .output()
        .unwrap();
    assert!(
        out.status.code().is_some_and(|c| c != 2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn causes(json: &str) -> &str {
    json.lines()
        .find(|l| l.trim_start().starts_with("\"root_causes\""))
        .unwrap_or_else(|| panic!("missing root causes: {json}"))
}

fn write_pair(t: &Temp, left: &[u8], right: &[u8]) -> (PathBuf, PathBuf) {
    let l = t.0.join("left.gz");
    let r = t.0.join("right.gz");
    fs::write(&l, left).unwrap();
    fs::write(&r, right).unwrap();
    (l, r)
}

#[test]
fn identical_gzip_payload_with_different_headers_or_levels_is_compression_noise() {
    let t = Temp::new("same");
    let payload = b"reproducible payload\n".repeat(200);
    let base = gzip(&payload, 1, 0, None);
    for (name, right) in [
        ("level", gzip(&payload, 9, 0, None)),
        ("mtime", gzip(&payload, 1, 1_700_000_000, None)),
        ("filename", gzip(&payload, 1, 0, Some("original.txt"))),
    ] {
        assert_ne!(base, right, "{name}");
        let (l, r) = write_pair(&t, &base, &right);
        let (code, json) = run(&l, &r, &["--format", "json"]);
        assert_eq!(code, 1, "{name}: {json}");
        assert!(
            causes(&json).contains("COMPRESSION_HEADER_DIFF"),
            "{name}: {json}"
        );
        assert!(!json.contains("CONTENT_DIFF"), "{name}: {json}");
        for flag in [
            "--ignore-noise=compression-header",
            "--ignore-noise=compression",
        ] {
            let (code, filtered) = run(&l, &r, &[flag, "--format", "json"]);
            assert_eq!(code, 0, "{name} {flag}: {filtered}");
        }
    }
}

#[test]
fn changed_gzip_payload_is_content_diff_and_is_not_ignored() {
    let t = Temp::new("changed");
    let cases = [
        (
            gzip(b"enabled=1\n", 6, 0, None),
            gzip(b"enabled=0\n", 6, 0, None),
        ),
        (
            gzip(b"enabled=1\n", 1, 0, None),
            gzip(b"enabled=0\n", 9, 1_700_000_000, Some("changed.txt")),
        ),
        (
            gzip(b"\x00\x01\x02", 6, 0, None),
            gzip(b"\x00\x01\x03", 6, 0, None),
        ),
        (gzip(b"", 6, 0, None), gzip(b"\xff", 6, 0, None)),
    ];
    for (left, right) in cases {
        let (l, r) = write_pair(&t, &left, &right);
        for limits in [vec![], vec!["--max-depth", "0"], vec!["--max-depth", "1"]] {
            let mut args = vec!["--format", "json"];
            args.extend(limits.iter().copied());
            let (code, json) = run(&l, &r, &args);
            assert_eq!(code, 1, "{json}");
            args.push("--ignore-noise=compression-header");
            let (code, filtered) = run(&l, &r, &args);
            assert_eq!(code, 1, "{filtered}");
            assert!(causes(&json).contains("CONTENT_DIFF"), "{json}");
            assert!(!causes(&json).contains("COMPRESSION_HEADER_DIFF"), "{json}");
            assert!(causes(&filtered).contains("CONTENT_DIFF"), "{filtered}");
        }

        let left_dir = t.0.join("left-dir");
        let right_dir = t.0.join("right-dir");
        fs::create_dir_all(&left_dir).unwrap();
        fs::create_dir_all(&right_dir).unwrap();
        fs::copy(&l, left_dir.join("payload.gz")).unwrap();
        fs::copy(&r, right_dir.join("payload.gz")).unwrap();
        let (code, out) = run(
            &left_dir,
            &right_dir,
            &["--format", "json", "--ignore-noise", "compression-header"],
        );
        assert_eq!(code, 1, "{out}");
        assert!(causes(&out).contains("CONTENT_DIFF"), "{out}");
    }
}

#[test]
fn corrupt_or_truncated_gzip_is_not_treated_as_compression_noise() {
    let t = Temp::new("corrupt");
    let good = gzip(&b"some payload\n".repeat(50), 6, 0, None);
    let mut corrupt = good.clone();
    let crc = corrupt.len() - 8;
    corrupt[crc] ^= 0xff;
    let (l, r) = write_pair(&t, &good, &corrupt);
    let (code, json) = run(
        &l,
        &r,
        &["--format", "json", "--ignore-noise=compression-header"],
    );
    assert_eq!(code, 1, "{json}");
    assert!(causes(&json).contains("CONTENT_DIFF"), "{json}");
    assert!(!causes(&json).contains("COMPRESSION_HEADER_DIFF"), "{json}");

    let other = gzip(&b"some payload\n".repeat(50), 6, 42, None);
    let (l, r) = write_pair(&t, &good, &other);
    let (code, json) = run(
        &l,
        &r,
        &[
            "--format",
            "json",
            "--max-bytes",
            "1",
            "--ignore-noise=compression-header",
        ],
    );
    assert_eq!(code, 1, "{json}");
    assert!(causes(&json).contains("CONTENT_DIFF"), "{json}");
}

#[test]
fn compressed_nested_archives_keep_their_specific_root_causes() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pairs");

    let p = root.join("timestamp-drift-nested-tar-gz");
    let (code, json) = run(&p.join("left"), &p.join("right"), &["--format", "json"]);
    assert_eq!(code, 1);
    assert!(causes(&json).contains("TIMESTAMP_DRIFT"), "{json}");
    assert!(!causes(&json).contains("COMPRESSION_HEADER_DIFF"), "{json}");
    let (code, out) = run(&p.join("left"), &p.join("right"), &["--ignore-noise"]);
    assert_eq!(code, 0, "{out}");

    let p = root.join("content-diff-deb");
    let (code, json) = run(
        &p.join("left"),
        &p.join("right"),
        &["--format", "json", "--ignore-noise=compression-header"],
    );
    assert_eq!(code, 1, "{json}");
    assert!(causes(&json).contains("CONTENT_DIFF"), "{json}");
    assert!(!causes(&json).contains("COMPRESSION_HEADER_DIFF"), "{json}");
}

#[test]
fn truncation_fails_even_when_the_requested_cause_is_absent() {
    let t = Temp::new("filtered-limit");
    let (l, r) = write_pair(&t, &gzip(b"one", 1, 1, None), &gzip(b"two", 1, 2, None));
    let mut flags = vec!["--format=json", "--fail-on=path-leak"];
    let (code, complete) = run(&l, &r, &flags);
    assert_eq!(code, 0);
    assert!(!complete.contains("UncompressedBytes"));
    flags.push("--max-bytes=1");
    let (code, limited) = run(&l, &r, &flags);
    assert_eq!(code, 1);
    assert!(limited.contains("UncompressedBytes"));
    for report in [&complete, &limited] {
        assert!(causes(report).contains("CONTENT_DIFF"));
        assert!(!causes(report).contains("PATH_LEAK"));
    }
}
