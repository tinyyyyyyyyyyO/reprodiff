//! Fixture self-checks that do not need the diff engine.
//!
//! `compare_paths` is not implemented in Phase 0, so these tests verify the
//! fixtures themselves: determinism, manifest coverage, and the structural
//! property each root cause or adversarial category depends on. The engine
//! check at the end only asserts classification when `compare_paths` returns
//! a result; while it reports "not implemented" it records that the engine
//! was not exercised.

use reprodiff_core::{
    compare_paths, Budget, CompareError, CompareOptions, LimitKind, ResourceLimits,
};
use reprodiff_fixtures::archive::*;
use reprodiff_fixtures::generate::{catalog, load_compiled, Expectation, ZIP_BOMB_UNCOMPRESSED};
use reprodiff_fixtures::manifest::read_key;
use reprodiff_fixtures::{fixtures_dir, generate_all, snapshot};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "reprodiff-fixtures-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pair(id: &str) -> PathBuf {
    fixtures_dir().join("pairs").join(id)
}

fn rd(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

#[test]
fn regeneration_is_deterministic_and_matches_committed_tree() {
    let a = temp_dir("det-a");
    let b = temp_dir("det-b");
    generate_all(&a).unwrap();
    generate_all(&b).unwrap();
    let sa = snapshot(&a).unwrap();
    let sb = snapshot(&b).unwrap();
    assert_eq!(sa, sb, "two generations differ");

    let committed_pairs = snapshot(&fixtures_dir().join("pairs")).unwrap();
    let regen_pairs = snapshot(&a.join("pairs")).unwrap();
    assert_eq!(
        committed_pairs, regen_pairs,
        "committed fixtures/pairs differ from regenerated output"
    );
    assert_eq!(
        rd(&fixtures_dir().join("manifest.toml")),
        rd(&a.join("manifest.toml")),
        "committed manifest differs from regenerated manifest"
    );
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

#[test]
fn manifest_covers_every_root_cause_and_adversarial_category() {
    let manifest = String::from_utf8(rd(&fixtures_dir().join("manifest.toml"))).unwrap();
    let mut covered = BTreeSet::new();
    let mut categories = BTreeSet::new();
    for line in manifest.lines() {
        if line.starts_with("expected_root_causes") {
            for c in read_key(line, "expected_root_causes").unwrap() {
                covered.insert(c);
            }
        }
        if line.starts_with("category") {
            categories.insert(read_key(line, "category").unwrap().remove(0));
        }
    }
    for cause in reprodiff_core::RootCause::ALL {
        assert!(
            covered.contains(cause.as_str()),
            "manifest does not cover {}",
            cause.as_str()
        );
    }
    for cat in ["malformed", "path-traversal", "symlink-loop", "zip-bomb"] {
        assert!(categories.contains(cat), "manifest lacks category {cat}");
    }

    // Every pair directory has a sidecar whose expectation matches the catalog.
    let compiled = load_compiled(&fixtures_dir()).unwrap();
    for fx in catalog(&compiled) {
        let side = String::from_utf8(rd(&pair(fx.id).join("expected.toml"))).unwrap();
        let id = read_key(&side, "id").unwrap();
        assert_eq!(id, vec![fx.id.to_string()]);
        match &fx.expectation {
            Expectation::Causes(c) => {
                let got = read_key(&side, "expected_root_causes").unwrap();
                let want: Vec<String> = c.iter().map(|c| c.as_str().to_string()).collect();
                assert_eq!(got, want, "{}", fx.id);
            }
            Expectation::Adversarial { category, .. } => {
                assert_eq!(
                    read_key(&side, "category").unwrap(),
                    vec![category.to_string()]
                );
            }
        }
    }
}

fn inner_tar_of_nested(tgz: &[u8]) -> Vec<TarInfo> {
    let outer_tar = gunzip(tgz).expect("outer gzip");
    let outer = read_tar(&outer_tar).expect("outer tar");
    assert_eq!(outer[0].name, "bundle/inner.tar.gz");
    // Locate member bytes by walking headers.
    let inner_gz = tar_member_bytes(&outer_tar, "bundle/inner.tar.gz");
    let inner = gunzip(&inner_gz).expect("inner gzip");
    read_tar(&inner).expect("inner tar")
}

fn tar_member_bytes(tar_bytes: &[u8], name: &str) -> Vec<u8> {
    let mut pos = 0;
    loop {
        let h = &tar_bytes[pos..pos + 512];
        let n = String::from_utf8_lossy(&h[0..100])
            .trim_end_matches('\0')
            .to_string();
        let size = u64::from_str_radix(
            std::str::from_utf8(&h[124..136])
                .unwrap()
                .trim_matches(|c| c == '\0' || c == ' '),
            8,
        )
        .unwrap() as usize;
        if n == name {
            return tar_bytes[pos + 512..pos + 512 + size].to_vec();
        }
        pos += 512 + size.div_ceil(512) * 512;
    }
}

#[test]
fn timestamp_drift_fixture_differs_only_by_one_second_mtime() {
    let l = rd(&pair("timestamp-drift-nested-tar-gz").join("left/artifact.tar.gz"));
    let r = rd(&pair("timestamp-drift-nested-tar-gz").join("right/artifact.tar.gz"));
    assert_ne!(l, r);
    assert_eq!(
        gzip_header(&l).unwrap().mtime,
        gzip_header(&r).unwrap().mtime
    );
    let lt = inner_tar_of_nested(&l);
    let rt = inner_tar_of_nested(&r);
    assert_eq!(lt.len(), rt.len());
    let lc = lt.iter().find(|e| e.name == "pkg/config.txt").unwrap();
    let rc = rt.iter().find(|e| e.name == "pkg/config.txt").unwrap();
    assert_eq!(rc.mtime, lc.mtime + 1);
    for (a, b) in lt.iter().zip(&rt) {
        assert_eq!(a.name, b.name);
        if a.name != "pkg/config.txt" {
            assert_eq!(a.mtime, b.mtime);
        }
        assert_eq!((a.uid, a.gid, a.mode), (b.uid, b.gid, b.mode));
    }
    // Inner payload bytes are identical.
    let li = gunzip(&tar_member_bytes(
        &gunzip(&l).unwrap(),
        "bundle/inner.tar.gz",
    ))
    .unwrap();
    let ri = gunzip(&tar_member_bytes(
        &gunzip(&r).unwrap(),
        "bundle/inner.tar.gz",
    ))
    .unwrap();
    let strip = |t: &[u8]| {
        let mut v = t.to_vec();
        let mut pos = 0;
        while pos + 512 <= v.len() && v[pos..pos + 512].iter().any(|&b| b != 0) {
            for b in &mut v[pos + 136..pos + 148] {
                *b = 0;
            }
            // checksum covers mtime, so clear it too
            for b in &mut v[pos + 148..pos + 156] {
                *b = 0;
            }
            let size = u64::from_str_radix(
                std::str::from_utf8(&t[pos + 124..pos + 136])
                    .unwrap()
                    .trim_matches(|c| c == '\0' || c == ' '),
                8,
            )
            .unwrap() as usize;
            pos += 512 + size.div_ceil(512) * 512;
        }
        v
    };
    assert_eq!(strip(&li), strip(&ri));
}

#[test]
fn ordering_drift_fixtures_have_same_members_in_reversed_order() {
    for (id, file) in [
        ("ordering-drift-whl", "pkg-1.0-py3-none-any.whl"),
        ("ordering-drift-jar", "app.jar"),
    ] {
        let l = read_zip(&rd(&pair(id).join("left").join(file))).unwrap();
        let r = read_zip(&rd(&pair(id).join("right").join(file))).unwrap();
        let ln: Vec<_> = l.iter().map(|e| e.name.clone()).collect();
        let mut rn: Vec<_> = r.iter().map(|e| e.name.clone()).collect();
        assert_ne!(ln, rn, "{id}");
        rn.reverse();
        assert_eq!(ln, rn, "{id}");
        for a in &l {
            let b = r.iter().find(|b| b.name == a.name).unwrap();
            assert_eq!((a.crc, a.uncompressed_size), (b.crc, b.uncompressed_size));
        }
    }
}

#[test]
fn metadata_drift_fixture_differs_in_uid_gid_mode_only() {
    let l = read_tar(&rd(&pair("metadata-drift-tar").join("left/archive.tar"))).unwrap();
    let r = read_tar(&rd(&pair("metadata-drift-tar").join("right/archive.tar"))).unwrap();
    assert!(l.iter().chain(&r).all(|e| e.checksum_ok));
    let a = l.iter().find(|e| e.name == "etc/app.conf").unwrap();
    let b = r.iter().find(|e| e.name == "etc/app.conf").unwrap();
    assert_ne!(a.uid, b.uid);
    assert_ne!(a.gid, b.gid);
    assert_ne!(a.mode, b.mode);
    assert_eq!(a.mtime, b.mtime);
    assert_eq!(a.size, b.size);
    let names_l: Vec<_> = l.iter().map(|e| &e.name).collect();
    let names_r: Vec<_> = r.iter().map(|e| &e.name).collect();
    assert_eq!(names_l, names_r);
}

#[test]
fn compression_header_fixtures_decompress_identically() {
    for id in [
        "compression-header-diff-gzip-level",
        "compression-header-diff-gzip-mtime",
    ] {
        let l = rd(&pair(id).join("left/payload.gz"));
        let r = rd(&pair(id).join("right/payload.gz"));
        assert_ne!(l, r, "{id}");
        assert_eq!(gunzip(&l).unwrap(), gunzip(&r).unwrap(), "{id}");
    }
    let l = rd(&pair("compression-header-diff-gzip-level").join("left/payload.gz"));
    let r = rd(&pair("compression-header-diff-gzip-level").join("right/payload.gz"));
    assert_ne!(gzip_header(&l).unwrap().xfl, gzip_header(&r).unwrap().xfl);
    let l = rd(&pair("compression-header-diff-gzip-mtime").join("left/payload.gz"));
    let r = rd(&pair("compression-header-diff-gzip-mtime").join("right/payload.gz"));
    assert_ne!(
        gzip_header(&l).unwrap().mtime,
        gzip_header(&r).unwrap().mtime
    );
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Reads the GNU build-id from an ELF64 little-endian file by scanning
/// section headers for .note.gnu.build-id.
fn build_id(elf: &[u8]) -> Vec<u8> {
    assert_eq!(&elf[..4], b"\x7fELF");
    assert_eq!(elf[4], 2, "ELF64");
    let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
    let shentsize = u16::from_le_bytes(elf[58..60].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(elf[60..62].try_into().unwrap()) as usize;
    let shstrndx = u16::from_le_bytes(elf[62..64].try_into().unwrap()) as usize;
    let sh = |i: usize| &elf[shoff + i * shentsize..shoff + (i + 1) * shentsize];
    let strtab_off = u64::from_le_bytes(sh(shstrndx)[24..32].try_into().unwrap()) as usize;
    for i in 0..shnum {
        let s = sh(i);
        let name_off = u32::from_le_bytes(s[0..4].try_into().unwrap()) as usize;
        let start = strtab_off + name_off;
        let end = elf[start..].iter().position(|&b| b == 0).unwrap() + start;
        if &elf[start..end] == b".note.gnu.build-id" {
            let off = u64::from_le_bytes(s[24..32].try_into().unwrap()) as usize;
            let namesz = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap()) as usize;
            let descsz = u32::from_le_bytes(elf[off + 4..off + 8].try_into().unwrap()) as usize;
            let desc = off + 12 + namesz.div_ceil(4) * 4;
            return elf[desc..desc + descsz].to_vec();
        }
    }
    panic!("no build-id note");
}

#[test]
fn path_leak_binaries_are_real_elf_with_different_build_dirs_and_build_ids() {
    let l = rd(&pair("path-leak-build-id-elf").join("left/prog"));
    let r = rd(&pair("path-leak-build-id-elf").join("right/prog"));
    assert_eq!(&l[..4], b"\x7fELF");
    assert_eq!(&r[..4], b"\x7fELF");
    assert!(contains(&l, b"/build/left"));
    assert!(!contains(&l, b"/build/right"));
    assert!(contains(&r, b"/build/right"));
    assert!(!contains(&r, b"/build/left"));
    let (bl, br) = (build_id(&l), build_id(&r));
    assert_eq!(bl.len(), 20);
    assert_ne!(bl, br);
}

#[test]
fn binary_structure_fixture_adds_extra_symbol() {
    let l = rd(&pair("binary-structure-diff-elf").join("left/prog"));
    let r = rd(&pair("binary-structure-diff-elf").join("right/prog"));
    assert_eq!(&l[..4], b"\x7fELF");
    assert_eq!(&r[..4], b"\x7fELF");
    assert!(!contains(&l, b"extra_symbol"));
    assert!(contains(&r, b"extra_symbol"));
    assert!(contains(&l, b"structure_base.c"));
    assert!(contains(&r, b"structure_extra.c"));
}

#[test]
fn content_diff_deb_config_differs_by_one_byte() {
    let l = rd(&pair("content-diff-deb").join("left/demo_1.0_all.deb"));
    let r = rd(&pair("content-diff-deb").join("right/demo_1.0_all.deb"));
    let lm = read_ar(&l).unwrap();
    let rm = read_ar(&r).unwrap();
    let names: Vec<_> = lm.iter().map(|m| m.0.clone()).collect();
    assert_eq!(
        names,
        vec!["debian-binary", "control.tar.gz", "data.tar.gz"]
    );
    assert_eq!(lm[0].1, b"2.0\n");
    assert_eq!(lm[1].1, rm[1].1, "control.tar.gz identical");
    let ld = gunzip(&lm[2].1).unwrap();
    let rd_ = gunzip(&rm[2].1).unwrap();
    let lc = tar_member_bytes(&ld, "./etc/demo/demo.conf");
    let rc = tar_member_bytes(&rd_, "./etc/demo/demo.conf");
    assert_eq!(lc.len(), rc.len());
    assert_eq!(lc.iter().zip(&rc).filter(|(a, b)| a != b).count(), 1);
    assert_eq!(
        tar_member_bytes(&ld, "./usr/share/demo/data.txt"),
        tar_member_bytes(&rd_, "./usr/share/demo/data.txt")
    );
}

#[test]
fn malformed_inputs_are_detected_by_reference_readers_without_panic() {
    let dir = pair("malformed-archives").join("left");
    assert!(read_tar(&rd(&dir.join("truncated.tar"))).is_none());
    assert!(gunzip(&rd(&dir.join("truncated.tar.gz"))).is_none());
    assert!(read_zip(&rd(&dir.join("truncated.zip"))).is_none());
    assert!(read_ar(&rd(&dir.join("truncated.deb"))).is_none());
    assert!(gzip_header(&rd(&dir.join("bad-magic.gz"))).is_none());
    assert!(gunzip(&rd(&dir.join("bad-crc.gz"))).is_none());
    let bad = read_tar(&rd(&dir.join("bad-checksum.tar"))).unwrap();
    assert!(!bad[0].checksum_ok);
    assert!(read_zip(&rd(&dir.join("empty.zip"))).is_none());
    let junk = rd(&dir.join("random-bytes.bin"));
    assert!(read_tar(&junk).is_none() || read_tar(&junk).unwrap().is_empty());
    assert!(read_zip(&junk).is_none());
}

fn escapes(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.starts_with('/') || n.split('/').any(|c| c == "..")
}

#[test]
fn path_traversal_names_are_present_only_inside_archives() {
    let dir = pair("path-traversal-names").join("left");
    let t = read_tar(&rd(&dir.join("traversal.tar"))).unwrap();
    assert!(t.iter().any(|e| e.name == "../../etc/passwd"));
    assert!(t.iter().any(|e| e.name == "/etc/passwd"));
    assert!(t.iter().any(|e| e.typeflag == b'2' && escapes(&e.linkname)));
    assert!(t.iter().filter(|e| escapes(&e.name)).count() >= 2);
    let z = read_zip(&rd(&dir.join("traversal.zip"))).unwrap();
    assert!(z.iter().any(|e| e.name == "../../etc/passwd"));
    assert!(z.iter().any(|e| escapes(&e.name)));
    // Nothing was extracted next to the fixtures.
    assert!(!fixtures_dir().join("etc").exists());
    assert!(!Path::new("/etc/passwd.reprodiff-fixture").exists());
}

#[test]
fn symlink_loops_are_relative_and_closed() {
    let dir = pair("symlink-loops").join("left");
    let t = read_tar(&rd(&dir.join("symlink-loop.tar"))).unwrap();
    let link = |n: &str| {
        t.iter()
            .find(|e| e.name == n && e.typeflag == b'2')
            .unwrap()
            .linkname
            .clone()
    };
    assert_eq!(link("loop_a"), "loop_b");
    assert_eq!(link("loop_b"), "loop_a");
    assert_eq!(link("self_loop"), "self_loop");
    let d = dir.join("dir");
    assert_eq!(rd(&d.join("loop_a.symlink")), b"loop_b");
    assert_eq!(rd(&d.join("loop_b.symlink")), b"loop_a");
    assert_eq!(rd(&d.join("self_loop.symlink")), b"self_loop");
    // No real symlink exists, so no walker can enter a loop here.
    for e in std::fs::read_dir(&d).unwrap() {
        let m = std::fs::symlink_metadata(e.unwrap().path()).unwrap();
        assert!(!m.file_type().is_symlink());
    }
}

/// Streams a raw deflate member through the frozen Budget, charging in
/// chunks, and stops at the first limit. Returns bytes produced and the limit.
fn inflate_with_budget(compressed: &[u8], limits: ResourceLimits) -> (u64, Option<LimitKind>) {
    use std::io::Read;
    let mut budget = Budget::new(limits);
    let mut dec = flate2::read::DeflateDecoder::new(compressed);
    let mut buf = vec![0u8; 64 * 1024];
    let mut produced = 0u64;
    loop {
        let n = match dec.read(&mut buf) {
            Ok(0) => return (produced, None),
            Ok(n) => n as u64,
            Err(_) => return (produced, None),
        };
        produced += n;
        if let Err(e) = budget.charge_uncompressed(n, compressed.len() as u64) {
            return (produced, Some(e.limit));
        }
    }
}

#[test]
fn zip_bomb_is_small_on_disk_and_stops_under_default_limits() {
    let bomb = rd(&pair("zip-bomb").join("right/bomb.zip"));
    assert!(
        bomb.len() < 2 * 1024 * 1024,
        "bomb should stay small on disk"
    );
    let entries = read_zip(&bomb).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        u64::from(entries[0].uncompressed_size),
        ZIP_BOMB_UNCOMPRESSED
    );
    let compressed = zip_member_compressed(&bomb, &entries[0]).unwrap();
    let ratio = ZIP_BOMB_UNCOMPRESSED / compressed.len() as u64;
    let limits = ResourceLimits::default();
    assert!(
        ratio > u64::from(limits.max_compression_ratio),
        "ratio {ratio}"
    );
    assert!(ZIP_BOMB_UNCOMPRESSED < limits.max_uncompressed_bytes);

    // Budget::charge_uncompressed checks the ratio against the `bytes`
    // argument of that one call, not against the stream total. Charging the
    // whole declared expansion in one call trips the ratio limit.
    let mut whole = Budget::new(limits.clone());
    assert_eq!(
        whole
            .charge_uncompressed(ZIP_BOMB_UNCOMPRESSED, compressed.len() as u64)
            .unwrap_err()
            .limit,
        LimitKind::CompressionRatio
    );

    // Streaming in 64 KiB chunks never trips the ratio check, because each
    // chunk is smaller than the compressed size. The default byte limit is
    // 4 GiB, so under default limits a chunked reader is only stopped by the
    // ratio if it charges cumulatively. Documented in fixtures/README.md.
    let chunked_limits = ResourceLimits {
        max_uncompressed_bytes: 8 * 1024 * 1024,
        ..limits.clone()
    };
    let (produced, hit) = inflate_with_budget(compressed, chunked_limits);
    assert_eq!(hit, Some(LimitKind::UncompressedBytes));
    assert!(
        produced <= 8 * 1024 * 1024 + 64 * 1024,
        "produced {produced}"
    );
    assert!(produced < ZIP_BOMB_UNCOMPRESSED / 10);
}

/// Engine check. While compare_paths reports that it is not implemented, this
/// test verifies that state and does not claim classification was checked.
/// Once the engine is implemented, it checks each root-cause pair.
#[test]
fn engine_classification_when_compare_paths_is_implemented() {
    let opts = CompareOptions::default();
    let compiled = load_compiled(&fixtures_dir()).unwrap();
    let mut exercised = 0;
    for fx in catalog(&compiled) {
        let Expectation::Causes(expected) = &fx.expectation else {
            continue;
        };
        let dir = pair(fx.id);
        match compare_paths(&dir.join("left"), &dir.join("right"), &opts) {
            Err(CompareError::NoComparator { path }) if path.contains("not implemented") => {}
            Err(e) => panic!("{}: unexpected error {e}", fx.id),
            Ok(node) => {
                exercised += 1;
                let mut got: Vec<_> = node.causes().iter().map(|c| c.as_str()).collect();
                got.sort_unstable();
                let mut want: Vec<_> = expected.iter().map(|c| c.as_str()).collect();
                want.sort_unstable();
                assert_eq!(got, want, "{}", fx.id);
            }
        }
    }
    if exercised == 0 {
        eprintln!("engine not implemented: classification of fixtures was not exercised");
    }
}
