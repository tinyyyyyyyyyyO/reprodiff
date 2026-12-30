//! End-to-end invariants for archive handling and root-cause classification.
use reprodiff_classify::{compare_and_classify, inspect};
use reprodiff_core::{Artifact, CompareOptions, DiffNode, DiffStatus, RootCause::*};
use reprodiff_fixtures::archive::{crc32, tar, zip, zip_raw, RawZipEntry, TarEntry, ZipEntry};

fn compare(left: &[u8], right: &[u8]) -> DiffNode {
    fn artifact(bytes: &[u8]) -> Artifact<'_> {
        Artifact {
            path: "artifact",
            bytes,
            mode: None,
        }
    }
    compare_and_classify(artifact(left), artifact(right), &CompareOptions::default()).unwrap()
}

#[test]
fn zip_matches_each_occurrence_in_order() {
    fn archive(first: &[u8]) -> Vec<u8> {
        zip(
            &[
                ZipEntry::file("same", first),
                ZipEntry::file("same", b"last"),
            ],
            6,
        )
    }
    let diff = compare(&archive(b"before"), &archive(b"after"));
    assert_eq!(diff.children.len(), 2);
    assert!(diff.children[0].causes().contains(&ContentDiff));
    assert!(diff.children[1].is_identical());
    assert!(!diff.causes().contains(&OrderingDrift));
}

#[test]
fn tar_padding_differs_from_trailing_content() {
    let bytes = tar(&[TarEntry::file("same", b"text")]);
    let mut extended = bytes.clone();
    extended.extend([0; 512]);
    assert_eq!(compare(&bytes, &extended).causes(), [MetadataDrift]);
    *extended.last_mut().unwrap() = 1;
    assert!(compare(&bytes, &extended).causes().contains(&ContentDiff));
}

#[test]
fn nested_comparisons_keep_findings_and_noise_classifications() {
    let elf_l = include_bytes!("../pairs/path-leak-build-id-elf/left/prog");
    let elf_r = include_bytes!("../pairs/path-leak-build-id-elf/right/prog");
    let tar_wrap = |data: &[u8]| tar(&[TarEntry::file("payload", data)]);
    let zip_wrap = |data: &[u8]| zip(&[ZipEntry::file("payload", data)], 6);
    for wrap in [tar_wrap as fn(&[u8]) -> Vec<u8>, zip_wrap] {
        let node = compare(&wrap(elf_l), &wrap(elf_r));
        for cause in [PathLeak, BuildIdOrUuidDiff, ContentDiff] {
            assert!(node.causes().contains(&cause), "{cause:?}");
        }
        let json = compare(&wrap(br#"{"a":1,"b":2}"#), &wrap(br#"{"b":2,"a":1}"#));
        assert!(json.causes().contains(&OrderingDrift));
        assert!(!json.causes().contains(&ContentDiff));
    }
}

#[test]
fn timestamp_drift_does_not_hide_link_or_text_changes() {
    for (before, mut after) in [
        (
            TarEntry::symlink("run", "v1"),
            TarEntry::symlink("run", "v2"),
        ),
        (
            TarEntry::file("formatting.txt", b"old"),
            TarEntry::file("formatting.txt", b"new"),
        ),
    ] {
        after.mtime += 1;
        let diff = compare(&tar(&[before]), &tar(&[after]));
        assert!(diff.causes().contains(&TimestampDrift));
        assert!(diff.causes().contains(&ContentDiff));
    }
}

#[test]
fn zstd_skips_all_metadata_frames_and_checks_the_suffix() {
    // A single-segment frame containing a one-byte raw block.
    let frame = |v| [0x28, 0xb5, 0x2f, 0xfd, 0x20, 1, 9, 0, 0, v];
    for id in 0x50..=0x5f {
        let skip = [id, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, b'a', b'b'];
        for prefix in [vec![], frame(b'x').to_vec()] {
            let stream = |v| [prefix.as_slice(), &skip, &frame(v)].concat();
            let diff = compare(&stream(b'a'), &stream(b'b'));
            assert_eq!(diff.status, DiffStatus::Modified);
            assert!(diff.causes().contains(&ContentDiff));
            assert!(
                !diff.children.is_empty(),
                "missing decoded payload for {id:x}"
            );
        }
    }
    let mut malformed = frame(b'x').to_vec();
    malformed.extend([0x50, 0x2a, 0x4d, 0x18, 1, 0, 0, 0]);
    let diff = compare(&frame(b'x'), &malformed);
    assert!(diff.causes().contains(&ContentDiff));
}

#[test]
fn zip_lzma_accepts_declared_size_and_end_marker() {
    // Python zipfile.ZIP_LZMA for b"abc" * 100, including the ZIP properties header.
    let compressed = vec![
        9, 4, 5, 0, 93, 0, 0, 128, 0, 0, 48, 152, 136, 173, 75, 54, 237, 47, 128, 123, 255, 255,
        246, 176, 64, 0,
    ];
    let mut bytes = zip_raw(&[RawZipEntry {
        name: "run".into(),
        method: 14,
        crc: crc32(&b"abc".repeat(100)),
        compressed,
        uncompressed_size: 300,
        unix_mode: 0o100644,
    }]);
    let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    for flags in [0, 2] {
        bytes[6] = flags;
        bytes[central + 8] = flags;
        let result = inspect("test.zip", &bytes);
        assert!(
            result.summary.iter().any(|s| s.contains("300 bytes")),
            "{result:?}"
        );
        assert!(!result.hazards.iter().any(|h| h.id == "malformed"));
    }
}

#[test]
fn unmatched_physical_bytes_are_reported() {
    let before = zip(&[ZipEntry::file("payload", b"body")], 6);
    let mut after = before.clone();
    // The local version-needed field is not part of the parsed metadata.
    after[4] += 1;
    let diff = compare(&before, &after);
    assert_ne!(diff.left_digest, diff.right_digest);
    assert_eq!(diff.status, DiffStatus::Modified);
    assert!(diff.causes().contains(&ContentDiff));
}
