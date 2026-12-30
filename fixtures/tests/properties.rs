//! Property tests on stable Rust (proptest). These stand in for cargo-fuzz
//! targets, which need a nightly toolchain.

use proptest::prelude::*;
use reprodiff_classify::compare_and_classify;
use reprodiff_core::{Artifact, CompareOptions, ResourceLimits};
use reprodiff_fixtures::archive::*;
use reprodiff_fixtures::generate::{catalog, load_compiled};
use reprodiff_fixtures::{fixtures_dir, license};

fn compiled() -> std::collections::BTreeMap<String, Vec<u8>> {
    load_compiled(&fixtures_dir()).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Building the catalog twice yields identical bytes for every file.
    #[test]
    fn catalog_is_deterministic(_seed in any::<u64>()) {
        let c = compiled();
        let a = catalog(&c);
        let b = catalog(&c);
        prop_assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(&b) {
            prop_assert_eq!(x.id, y.id);
            prop_assert_eq!(&x.left, &y.left);
            prop_assert_eq!(&x.right, &y.right);
            prop_assert_eq!(&x.symlinks, &y.symlinks);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Reference readers never panic on arbitrary bytes.
    #[test]
    fn readers_do_not_panic_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = read_tar(&data);
        let _ = read_zip(&data);
        let _ = read_ar(&data);
        let _ = gunzip(&data);
        let _ = gzip_header(&data);
        for e in read_zip(&data).unwrap_or_default() {
            let _ = zip_member_compressed(&data, &e);
        }
    }

    /// Mutating a generated archive at arbitrary positions never panics readers.
    #[test]
    fn readers_do_not_panic_on_mutated_archives(
        which in any::<usize>(),
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..16),
        cut in any::<usize>(),
    ) {
        let c = compiled();
        let fx = catalog(&c);
        let blobs: Vec<_> = fx.iter().flat_map(|f| f.left.values().chain(f.right.values())).collect();
        let original = blobs[which % blobs.len()];
        let mut data = original.clone();
        for (pos, v) in flips {
            if !data.is_empty() {
                let i = pos % data.len();
                data[i] ^= v;
            }
        }
        if !data.is_empty() {
            data.truncate(cut % (data.len() + 1));
        }
        let _ = read_tar(&data);
        let _ = read_zip(&data);
        let _ = read_ar(&data);
        let _ = gunzip(&data);

        // Exercise the actual dispatch, nested decoding and classification
        // path as well as the fixture readers. Unexplained bytes still differ.
        let opts = CompareOptions {
            limits: ResourceLimits {
                max_depth: 8,
                max_entries: 1024,
                max_uncompressed_bytes: 2 * 1024 * 1024,
                ..Default::default()
            },
        };
        let result = compare_and_classify(
            Artifact { path: "fixture", bytes: original, mode: None },
            Artifact { path: "fixture", bytes: &data, mode: None },
            &opts,
        ).unwrap();
        prop_assert_eq!(result.is_identical(), original == &data);
    }

    /// tar round trip: names, sizes, and metadata survive writing and reading.
    #[test]
    fn tar_round_trip(
        names in proptest::collection::vec("[a-z][a-z0-9/]{0,20}", 0..8),
        mtime in 0u64..0o77777777777,
        uid in 0u32..0o7777777,
    ) {
        let entries: Vec<TarEntry> = names
            .iter()
            .enumerate()
            .map(|(i, n)| TarEntry {
                mtime,
                uid,
                ..TarEntry::file(n, &vec![i as u8; i * 100])
            })
            .collect();
        let bytes = tar(&entries);
        let read = read_tar(&bytes).expect("written tar reads back");
        prop_assert_eq!(read.len(), entries.len());
        for (r, e) in read.iter().zip(&entries) {
            prop_assert_eq!(&r.name, &e.name);
            prop_assert_eq!(r.mtime, e.mtime);
            prop_assert_eq!(r.uid, e.uid);
            prop_assert_eq!(r.size, e.data.len() as u64);
            prop_assert!(r.checksum_ok);
        }
    }

    /// zip round trip preserves member order and sizes.
    #[test]
    fn zip_round_trip(names in proptest::collection::vec("[a-z][a-z0-9.]{0,12}", 0..8)) {
        let entries: Vec<ZipEntry> = names
            .iter()
            .enumerate()
            .map(|(i, n)| ZipEntry::file(&format!("{i}-{n}"), &vec![7u8; i * 50]))
            .collect();
        let bytes = zip(&entries, 6);
        let read = read_zip(&bytes).expect("written zip reads back");
        let got: Vec<String> = read.iter().map(|e| e.name.clone()).collect();
        let want: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
        prop_assert_eq!(got, want);
        for (r, e) in read.iter().zip(&entries) {
            prop_assert_eq!(r.uncompressed_size, e.data.len() as u32);
            prop_assert_eq!(r.crc, crc32(&e.data));
        }
    }

    /// License expressions: arbitrary strings never panic the evaluator, and
    /// an OR with an allowed license is always allowed.
    #[test]
    fn license_evaluator_never_panics(s in ".{0,64}") {
        let _ = license::expression_allowed(&s);
        let _ = license::parse_json(&s);
    }

    #[test]
    fn or_with_allowed_license_is_allowed(
        other in "[A-Za-z0-9.-]{1,20}".prop_filter("not an SPDX operator token", |s| {
            !matches!(s.as_str(), "OR" | "AND" | "WITH")
        }),
        allowed in 0usize..13,
    ) {
        let a = license::ALLOWED[allowed];
        // "other OR <allowed>" must be allowed whenever `other` is a normal
        // license token. SPDX operator keywords are excluded: they make the
        // expression unparsable rather than a dual-license choice.
        prop_assert!(license::expression_allowed(&[other.as_str(), " OR ", a].concat()));
        prop_assert!(license::expression_allowed(&["(", a, " OR ", other.as_str(), ")"].concat()));
    }
}
