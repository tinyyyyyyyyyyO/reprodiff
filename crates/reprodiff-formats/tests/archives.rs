//! Integration tests for archive and compression handlers.

use std::io::Write;
use std::path::Path;

use reprodiff_core::{
    Artifact, Budget, CompareContext, CompareError, DiffNode, DiffStatus, Dispatcher, MetadataKey,
    NodeKind, Probe, ResourceLimits,
};
use reprodiff_formats::comparators;

/// Test dispatcher routing to archive comparators, else raw bytes.
struct TestDispatcher {
    handlers: Vec<Box<dyn reprodiff_core::Comparator>>,
}

impl TestDispatcher {
    fn new() -> Self {
        TestDispatcher {
            handlers: comparators(),
        }
    }
}

impl Dispatcher for TestDispatcher {
    fn compare_nested(
        &self,
        budget: &mut Budget,
        depth: u32,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        if let Err(e) = budget.check_depth(depth) {
            let mut n = DiffNode::leaf(left.path, NodeKind::File, DiffStatus::Modified);
            n.warnings.push(reprodiff_core::TruncationWarning {
                limit: e.limit,
                path: left.path.into(),
                message: "depth".into(),
            });
            return Ok(n);
        }
        let mut best: Option<(Probe, usize)> = None;
        for (i, h) in self.handlers.iter().enumerate() {
            let p = h.probe(&left, &right);
            if p == Probe::No {
                continue;
            }
            match best {
                Some((bp, _)) if p <= bp => {}
                _ => best = Some((p, i)),
            }
        }
        if let Some((_, i)) = best {
            let mut ctx = CompareContext {
                budget,
                depth,
                dispatcher: self,
            };
            return self.handlers[i].compare(&mut ctx, left, right);
        }
        let status = if left.bytes == right.bytes {
            DiffStatus::Identical
        } else {
            DiffStatus::Modified
        };
        Ok(DiffNode::leaf(left.path, NodeKind::Binary, status))
    }
}

fn compare_with(left: &[u8], right: &[u8], limits: ResourceLimits) -> DiffNode {
    let d = TestDispatcher::new();
    let mut budget = Budget::new(limits);
    d.compare_nested(
        &mut budget,
        0,
        Artifact {
            path: "left",
            bytes: left,
            mode: None,
        },
        Artifact {
            path: "right",
            bytes: right,
            mode: None,
        },
    )
    .unwrap()
}

fn compare(left: &[u8], right: &[u8]) -> DiffNode {
    compare_with(left, right, ResourceLimits::default())
}

fn has_key(node: &DiffNode, key: &MetadataKey) -> bool {
    let mut found = false;
    node.walk(&mut |n| {
        if n.metadata.iter().any(|m| m.key == *key) {
            found = true;
        }
    });
    found
}

#[derive(Clone)]
struct TarEntry {
    name: String,
    data: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    uname: String,
    gname: String,
    typeflag: u8,
    link: String,
}

impl TarEntry {
    fn file(name: &str, data: &[u8]) -> Self {
        TarEntry {
            name: name.into(),
            data: data.to_vec(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 1_700_000_000,
            uname: "root".into(),
            gname: "root".into(),
            typeflag: b'0',
            link: String::new(),
        }
    }
}

fn octal(buf: &mut [u8], value: u64) {
    let s = format!("{:0width$o}", value, width = buf.len() - 1);
    buf[..s.len()].copy_from_slice(s.as_bytes());
    buf[buf.len() - 1] = 0;
}

fn tar_header(e: &TarEntry, name: &str, size: u64, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    h[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    octal(&mut h[100..108], e.mode as u64);
    octal(&mut h[108..116], e.uid as u64);
    octal(&mut h[116..124], e.gid as u64);
    octal(&mut h[124..136], size);
    octal(&mut h[136..148], e.mtime);
    h[156] = typeflag;
    let lb = e.link.as_bytes();
    h[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let ub = e.uname.as_bytes();
    h[265..265 + ub.len().min(32)].copy_from_slice(&ub[..ub.len().min(32)]);
    let gb = e.gname.as_bytes();
    h[297..297 + gb.len().min(32)].copy_from_slice(&gb[..gb.len().min(32)]);
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

fn push_padded(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    out.extend(std::iter::repeat(0).take(pad));
}

fn build_tar(entries: &[TarEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.extend_from_slice(&tar_header(e, &e.name, e.data.len() as u64, e.typeflag));
        push_padded(&mut out, &e.data);
    }
    out.extend(std::iter::repeat(0).take(1024));
    out
}

fn pax_record(key: &str, value: &str) -> String {
    let mut len = key.len() + value.len() + 3;
    loop {
        let s = format!("{len} {key}={value}\n");
        if s.len() == len {
            return s;
        }
        len = s.len();
    }
}

fn build_pax_tar(e: &TarEntry, records: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    if !records.is_empty() {
        let body: String = records.iter().map(|(k, v)| pax_record(k, v)).collect();
        out.extend_from_slice(&tar_header(e, "PaxHeader/x", body.len() as u64, b'x'));
        push_padded(&mut out, body.as_bytes());
    }
    out.extend_from_slice(&tar_header(e, &e.name, e.data.len() as u64, e.typeflag));
    push_padded(&mut out, &e.data);
    out.extend(std::iter::repeat(0).take(1024));
    out
}

fn build_gnu_longname_tar(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let e = TarEntry::file("././@LongLink", name.as_bytes());
    let mut body = name.as_bytes().to_vec();
    body.push(0);
    out.extend_from_slice(&tar_header(&e, "././@LongLink", body.len() as u64, b'L'));
    push_padded(&mut out, &body);
    let f = TarEntry::file("short", data);
    out.extend_from_slice(&tar_header(&f, "short", data.len() as u64, b'0'));
    push_padded(&mut out, data);
    out.extend(std::iter::repeat(0).take(1024));
    out
}

fn gz(data: &[u8], mtime: u32, os: u8, filename: Option<&str>) -> Vec<u8> {
    let mut b = flate2::GzBuilder::new().mtime(mtime).operating_system(os);
    if let Some(f) = filename {
        b = b.filename(f);
    }
    let mut enc = b.write(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn gz_level(data: &[u8], level: flate2::Compression) -> Vec<u8> {
    let mut enc = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(Vec::new(), level);
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzma_rs::xz_compress(&mut std::io::BufReader::new(data), &mut out).unwrap();
    out
}

/// Checked-in bzip2 streams produced ahead of time. Tests do not spawn processes.
fn bz2_fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bzip2")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn build_zip(entries: &[(&str, &[u8], bool)], date: u16, time: u16) -> Vec<u8> {
    let cursor = std::io::Cursor::new(Vec::new());
    let mut w = zip::ZipWriter::new(cursor);
    for (name, data, deflate) in entries {
        let method = if *deflate {
            zip::CompressionMethod::Deflated
        } else {
            zip::CompressionMethod::Stored
        };
        let dt = zip::DateTime::try_from_msdos(date, time).unwrap();
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(method)
            .last_modified_time(dt)
            .unix_permissions(0o644);
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn ar_member(name: &str, data: &[u8], mtime: u64) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(format!("{name:<16}").as_bytes());
    h.extend_from_slice(format!("{mtime:<12}").as_bytes());
    h.extend_from_slice(format!("{:<6}", 0).as_bytes());
    h.extend_from_slice(format!("{:<6}", 0).as_bytes());
    h.extend_from_slice(format!("{:<8}", "100644").as_bytes());
    h.extend_from_slice(format!("{:<10}", data.len()).as_bytes());
    h.extend_from_slice(b"\x60\n");
    assert_eq!(h.len(), 60);
    h.extend_from_slice(data);
    if data.len() % 2 == 1 {
        h.push(b'\n');
    }
    h
}

fn build_ar(members: &[(&str, &[u8], u64)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (n, d, t) in members {
        out.extend(ar_member(n, d, *t));
    }
    out
}

fn build_deb(control: &[u8], data: &[u8]) -> Vec<u8> {
    build_ar(&[
        ("debian-binary", b"2.0\n", 0),
        ("control.tar.gz", control, 0),
        ("data.tar.gz", data, 0),
    ])
}

fn sample_tar() -> Vec<u8> {
    build_tar(&[
        TarEntry::file("a.txt", b"hello"),
        TarEntry::file("dir/b.txt", b"world"),
    ])
}

#[test]
fn identical_tar() {
    let t = sample_tar();
    let n = compare(&t, &t);
    assert_eq!(n.kind, NodeKind::Tar);
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
}

#[test]
fn tar_content_change() {
    let a = sample_tar();
    let b = build_tar(&[
        TarEntry::file("a.txt", b"HELLO"),
        TarEntry::file("dir/b.txt", b"world"),
    ]);
    let n = compare(&a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
    let child = n.children.iter().find(|c| c.path == "left!/a.txt").unwrap();
    assert_eq!(child.status, DiffStatus::Modified);
}

#[test]
fn tar_timestamp_only() {
    let a = sample_tar();
    let mut e = TarEntry::file("a.txt", b"hello");
    e.mtime += 1;
    let b = build_tar(&[e, TarEntry::file("dir/b.txt", b"world")]);
    let n = compare(&a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
    assert!(has_key(&n, &MetadataKey::Mtime), "{n:#?}");
}

#[test]
fn tar_owner_mode_changes() {
    let a = sample_tar();
    let mut e = TarEntry::file("a.txt", b"hello");
    e.uid = 1000;
    e.gid = 1000;
    e.mode = 0o600;
    e.uname = "alice".into();
    e.gname = "staff".into();
    let b = build_tar(&[e, TarEntry::file("dir/b.txt", b"world")]);
    let n = compare(&a, &b);
    for k in [
        MetadataKey::Uid,
        MetadataKey::Gid,
        MetadataKey::Mode,
        MetadataKey::Uname,
        MetadataKey::Gname,
    ] {
        assert!(has_key(&n, &k), "missing {k:?}: {n:#?}");
    }
}

#[test]
fn tar_reorder() {
    let a = sample_tar();
    let b = build_tar(&[
        TarEntry::file("dir/b.txt", b"world"),
        TarEntry::file("a.txt", b"hello"),
    ]);
    let n = compare(&a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
    assert!(
        n.metadata.iter().any(|m| m.key == MetadataKey::EntryOrder),
        "{n:#?}"
    );
}

#[test]
fn tar_added_removed() {
    let a = sample_tar();
    let b = build_tar(&[
        TarEntry::file("a.txt", b"hello"),
        TarEntry::file("c.txt", b"new"),
    ]);
    let n = compare(&a, &b);
    assert!(n
        .children
        .iter()
        .any(|c| c.status == DiffStatus::Removed && c.path.ends_with("dir/b.txt")));
    assert!(n
        .children
        .iter()
        .any(|c| c.status == DiffStatus::Added && c.path.ends_with("c.txt")));
}

#[test]
fn tar_symlink() {
    let mut s = TarEntry::file("link", b"");
    s.typeflag = b'2';
    s.link = "a.txt".into();
    let mut s2 = s.clone();
    s2.link = "b.txt".into();
    let a = build_tar(&[s]);
    let b = build_tar(&[s2]);
    let n = compare(&a, &b);
    assert!(has_key(&n, &MetadataKey::SymlinkTarget), "{n:#?}");
    let same = compare(&a, &a);
    assert_eq!(same.status, DiffStatus::Identical);
}

#[test]
fn tar_pax_long_name_and_records() {
    let long = "p".repeat(120);
    let e = TarEntry::file("short", b"data");
    let a = build_pax_tar(
        &e,
        &[
            ("path".into(), long.clone()),
            ("mtime".into(), "1700000000.5".into()),
        ],
    );
    let b = build_pax_tar(
        &e,
        &[
            ("path".into(), long.clone()),
            ("mtime".into(), "1700000001.5".into()),
        ],
    );
    let n = compare(&a, &b);
    assert!(
        n.children.iter().any(|c| c.path == format!("left!/{long}")),
        "{:?}",
        n.children
            .iter()
            .map(|c| c.path.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        has_key(&n, &MetadataKey::PaxHeader("mtime".into())),
        "{n:#?}"
    );
}

#[test]
fn tar_gnu_long_name() {
    let long = format!("{}/{}", "g".repeat(80), "h".repeat(80));
    let a = build_gnu_longname_tar(&long, b"one");
    let b = build_gnu_longname_tar(&long, b"two");
    let n = compare(&a, &b);
    assert!(
        n.children.iter().any(|c| c.path == format!("left!/{long}")),
        "{:?}",
        n.children
            .iter()
            .map(|c| c.path.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn gzip_header_differences() {
    let payload = sample_tar();
    let a = gz(&payload, 1, 3, Some("a.tar"));
    let b = gz(&payload, 2, 0, Some("b.tar"));
    let n = compare(&a, &b);
    assert_eq!(n.kind, NodeKind::Gzip);
    assert_eq!(n.status, DiffStatus::Modified);
    assert!(has_key(&n, &MetadataKey::Mtime), "{n:#?}");
    assert!(has_key(&n, &MetadataKey::GzipOs), "{n:#?}");
    assert!(has_key(&n, &MetadataKey::GzipFilename), "{n:#?}");
    assert!(
        n.children.iter().all(|c| c.status == DiffStatus::Identical),
        "{n:#?}"
    );
}

#[test]
fn gzip_level_difference_identical_content() {
    let payload = b"compress me compress me compress me compress me";
    let a = gz_level(payload, flate2::Compression::fast());
    let b = gz_level(payload, flate2::Compression::best());
    assert_ne!(a, b);
    let n = compare(&a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
    assert!(
        n.children.iter().all(|c| c.status == DiffStatus::Identical),
        "{n:#?}"
    );
}

#[test]
fn nested_compressed_tar() {
    let a = gz(&sample_tar(), 0, 3, None);
    let changed = build_tar(&[
        TarEntry::file("a.txt", b"changed"),
        TarEntry::file("dir/b.txt", b"world"),
    ]);
    let b = gz(&changed, 0, 3, None);
    let n = compare(&a, &b);
    assert_eq!(n.kind, NodeKind::Gzip);
    assert_eq!(n.status, DiffStatus::Modified);
    let mut found = false;
    n.walk(&mut |c| {
        if c.path.contains("a.txt") && c.status == DiffStatus::Modified {
            found = true;
        }
    });
    assert!(found, "{n:#?}");
}

#[test]
fn zstd_and_xz_roundtrip() {
    let t = sample_tar();
    let a = zstd(&t);
    let n = compare(&a, &a);
    assert_eq!(n.kind, NodeKind::Zstd, "{n:#?}");
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    let x = xz(&t);
    let n = compare(&x, &x);
    assert_eq!(n.kind, NodeKind::Xz, "{n:#?}");
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    let changed = build_tar(&[
        TarEntry::file("a.txt", b"zzz"),
        TarEntry::file("dir/b.txt", b"world"),
    ]);
    let n = compare(&zstd(&t), &zstd(&changed));
    assert_eq!(n.status, DiffStatus::Modified);
    let n = compare(&xz(&t), &xz(&changed));
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn bzip2_roundtrip_and_header() {
    let data = b"bzip2 payload bzip2 payload bzip2 payload".repeat(50);
    let a = bz2_fixture("payload.l9.bz2");
    let b = bz2_fixture("payload.l1.bz2");
    let mut out = Vec::new();
    reprodiff_formats::bzip2::decompress(&a, &mut out).unwrap();
    assert_eq!(out, data);
    let n = compare(&a, &a);
    assert_eq!(n.kind, NodeKind::Bzip2, "{n:#?}");
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    if a != b {
        let n = compare(&a, &b);
        assert_eq!(n.status, DiffStatus::Modified, "{n:#?}");
    }
}

#[test]
fn zip_stored_and_deflate() {
    let a = build_zip(
        &[
            ("one.txt", b"one", false),
            ("two.txt", b"two two two", true),
        ],
        0x5a21,
        0x6000,
    );
    let n = compare(&a, &a);
    assert_eq!(n.kind, NodeKind::Zip, "{n:#?}");
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    let b = build_zip(
        &[
            ("one.txt", b"ONE", false),
            ("two.txt", b"two two two", true),
        ],
        0x5a21,
        0x6000,
    );
    let n = compare(&a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn zip_timestamp_and_order() {
    let a = build_zip(
        &[("one.txt", b"one", true), ("two.txt", b"two", false)],
        0x5a21,
        0x6000,
    );
    let b = build_zip(
        &[("one.txt", b"one", true), ("two.txt", b"two", false)],
        0x5a22,
        0x6000,
    );
    let n = compare(&a, &b);
    assert!(has_key(&n, &MetadataKey::Mtime), "{n:#?}");
    let c = build_zip(
        &[("two.txt", b"two", false), ("one.txt", b"one", true)],
        0x5a21,
        0x6000,
    );
    let n = compare(&a, &c);
    assert!(
        n.metadata.iter().any(|m| m.key == MetadataKey::EntryOrder),
        "{n:#?}"
    );
}

#[test]
fn zip_method_difference() {
    let a = build_zip(&[("one.txt", b"one one one one", false)], 0x5a21, 0x6000);
    let b = build_zip(&[("one.txt", b"one one one one", true)], 0x5a21, 0x6000);
    let n = compare(&a, &b);
    assert!(has_key(&n, &MetadataKey::CompressionMethod), "{n:#?}");
}

#[test]
fn deb_layout() {
    let control = gz(
        &build_tar(&[TarEntry::file("control", b"Package: demo\n")]),
        0,
        3,
        None,
    );
    let data_a = gz(
        &build_tar(&[TarEntry::file("usr/bin/demo", b"binary")]),
        0,
        3,
        None,
    );
    let data_b = gz(
        &build_tar(&[TarEntry::file("usr/bin/demo", b"BINARY")]),
        0,
        3,
        None,
    );
    let a = build_deb(&control, &data_a);
    let b = build_deb(&control, &data_b);
    let n = compare(&a, &a);
    assert_eq!(n.kind, NodeKind::Deb, "{n:#?}");
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    let n = compare(&a, &b);
    assert_eq!(n.kind, NodeKind::Deb);
    assert_eq!(n.status, DiffStatus::Modified);
    let mut found = false;
    n.walk(&mut |c| {
        if c.path.contains("usr/bin/demo") {
            found = true;
        }
    });
    assert!(found, "{n:#?}");
}

#[test]
fn ar_metadata() {
    let a = build_ar(&[("x.o", b"obj", 1)]);
    let b = build_ar(&[("x.o", b"obj", 2)]);
    let n = compare(&a, &b);
    assert_eq!(n.kind, NodeKind::Ar, "{n:#?}");
    assert!(has_key(&n, &MetadataKey::Mtime), "{n:#?}");
}

#[test]
fn bomb_limits() {
    let zeros = vec![0u8; 2_000_000];
    let bomb = gz(&zeros, 0, 3, None);
    let limits = ResourceLimits {
        max_depth: 32,
        max_entries: 1_000_000,
        max_uncompressed_bytes: 100_000,
        max_compression_ratio: 1_000_000,
    };
    let n = compare_with(&bomb, &bomb, limits);
    let mut warned = false;
    n.walk(&mut |c| {
        if !c.warnings.is_empty() {
            warned = true;
        }
    });
    assert!(warned, "{n:#?}");

    let limits = ResourceLimits {
        max_depth: 32,
        max_entries: 1_000_000,
        max_uncompressed_bytes: 4 * 1024 * 1024 * 1024,
        max_compression_ratio: 10,
    };
    let n = compare_with(&bomb, &bomb, limits);
    let mut warned = false;
    n.walk(&mut |c| {
        if c.warnings
            .iter()
            .any(|w| w.limit == reprodiff_core::LimitKind::CompressionRatio)
        {
            warned = true;
        }
    });
    assert!(warned, "{n:#?}");
}

#[test]
fn truncated_and_corrupt_do_not_panic() {
    let t = sample_tar();
    let inputs = vec![
        t.clone(),
        gz(&t, 0, 3, None),
        build_zip(&[("one.txt", b"one", true)], 0x5a21, 0x6000),
        xz(&t),
        zstd(&t),
        bz2_fixture("abc.l9.bz2"),
        build_deb(&gz(&t, 0, 3, None), &gz(&t, 0, 3, None)),
    ];
    for input in inputs {
        for cut in [0usize, 1, 4, input.len() / 2, input.len().saturating_sub(1)] {
            let part = &input[..cut.min(input.len())];
            let _ = compare(part, &input);
            let _ = compare(&input, part);
        }
        let mut corrupt = input.clone();
        if corrupt.len() > 12 {
            corrupt[10] ^= 0xff;
            corrupt[11] ^= 0x55;
        }
        let _ = compare(&corrupt, &input);
    }
}

#[test]
fn determinism() {
    let a = gz(&sample_tar(), 1, 3, Some("x"));
    let b = gz(
        &build_tar(&[
            TarEntry::file("a.txt", b"hello"),
            TarEntry::file("dir/b.txt", b"WORLD"),
        ]),
        2,
        0,
        None,
    );
    let n1 = compare(&a, &b);
    let n2 = compare(&a, &b);
    assert_eq!(n1, n2);
}

#[test]
fn traversal_names_are_compared_as_names() {
    let a = build_tar(&[TarEntry::file("../../etc/passwd", b"a")]);
    let b = build_tar(&[TarEntry::file("../../etc/passwd", b"b")]);
    let n = compare(&a, &b);
    assert!(
        n.children
            .iter()
            .any(|c| c.path == "left!/../../etc/passwd"),
        "{n:#?}"
    );
}

#[test]
fn bzip2_decoder_matches_checked_in_fixtures() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("a", b"a".to_vec()),
        (
            "fox",
            b"The quick brown fox jumps over the lazy dog. ".repeat(3000),
        ),
        ("bytes", (0..=255u8).cycle().take(256 * 4000).collect()),
        (
            "runs",
            [
                vec![b'a'; 100_000],
                vec![b'b'; 50_000],
                b"xyz".repeat(20_000),
            ]
            .concat(),
        ),
        (
            "rand",
            (0..300_000u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect(),
        ),
    ];
    for (name, data) in &cases {
        for level in [1u8, 5, 9] {
            let c = bz2_fixture(&format!("{name}.l{level}.bz2"));
            let mut out = Vec::new();
            reprodiff_formats::bzip2::decompress(&c, &mut out)
                .unwrap_or_else(|e| panic!("level {level} len {}: {e}", data.len()));
            assert_eq!(&out, data, "level {level}");
        }
    }
    let mut concat = bz2_fixture("first.l9.bz2");
    concat.extend(bz2_fixture("second.l1.bz2"));
    let mut out = Vec::new();
    reprodiff_formats::bzip2::decompress(&concat, &mut out).unwrap();
    assert_eq!(out, b"first stream second stream");

    // Corrupt CRC must be reported, not panic.
    let mut bad = bz2_fixture("crc.l9.bz2");
    let n = bad.len();
    bad[n - 1] ^= 0xff;
    let mut out = Vec::new();
    assert!(reprodiff_formats::bzip2::decompress(&bad, &mut out).is_err());
}

#[test]
fn zip_external_attributes_difference() {
    let a = build_zip(&[("one.txt", b"one", true)], 0x5a21, 0x6000);
    // Change unix permissions in the central directory external attributes.
    let mut b = a.clone();
    let sig = [0x50, 0x4b, 0x01, 0x02];
    let pos = b.windows(4).position(|w| w == sig).unwrap();
    b[pos + 40] ^= 0x40;
    let n = compare(&a, &b);
    assert!(has_key(&n, &MetadataKey::ZipExternalAttributes), "{n:#?}");
}

#[test]
fn entry_limit_stops_expansion() {
    let t = sample_tar();
    let limits = ResourceLimits {
        max_depth: 32,
        max_entries: 1,
        max_uncompressed_bytes: 4 * 1024 * 1024 * 1024,
        max_compression_ratio: 1000,
    };
    let n = compare_with(&t, &t, limits);
    assert!(!n.warnings.is_empty(), "{n:#?}");
}

#[test]
fn zip_bomb_does_not_buffer_declared_expansion() {
    use reprodiff_core::{Artifact, CompareOptions, LimitKind, ResourceLimits};
    use reprodiff_formats::default_engine;

    let pair =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pairs/zip-bomb");
    let left = std::fs::read(pair.join("left/bomb.zip")).expect("left");
    let right = std::fs::read(pair.join("right/bomb.zip")).expect("right bomb");
    assert!(
        right.len() < 2 * 1024 * 1024,
        "bomb on disk should stay small"
    );

    let options = CompareOptions {
        limits: ResourceLimits::default(),
    };
    let engine = default_engine();
    let node = engine
        .compare_bytes(
            Artifact {
                path: "bomb.zip",
                bytes: &left,
                mode: None,
            },
            Artifact {
                path: "bomb.zip",
                bytes: &right,
                mode: None,
            },
            &options,
        )
        .expect("compare");

    let mut saw_limit = false;
    node.walk(&mut |n| {
        for w in &n.warnings {
            if matches!(
                w.limit,
                LimitKind::CompressionRatio | LimitKind::UncompressedBytes
            ) {
                saw_limit = true;
            }
        }
    });
    assert!(
        saw_limit,
        "expected compression-ratio or uncompressed-bytes warning before expanding a zip bomb: {node:?}"
    );
}
