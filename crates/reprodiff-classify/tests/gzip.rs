use std::io::{Cursor, Write};

use reprodiff_core::{Artifact, CompareOptions, RootCause};

fn gzip(data: &[u8], level: u32) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level));
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zip(data: Vec<u8>) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    z.start_file("payload.gz", zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(&data).unwrap();
    z.finish().unwrap().into_inner()
}

fn compare(l: &[u8], r: &[u8]) -> reprodiff_core::DiffNode {
    reprodiff_classify::compare_and_classify(
        Artifact {
            path: "a.zip",
            bytes: l,
            mode: None,
        },
        Artifact {
            path: "a.zip",
            bytes: r,
            mode: None,
        },
        &CompareOptions::default(),
    )
    .unwrap()
}

#[test]
fn gzip_inside_archive_uses_decompressed_blake3_hashes() {
    let payload = b"same payload\n".repeat(100);
    let a = zip(gzip(&payload, 1));
    let b = zip(gzip(&payload, 9));
    let mut same = compare(&a, &b);
    let child = &same.children[0].children[0];
    let expected = reprodiff_core::digest_bytes(&payload);
    assert_eq!(child.left_digest, Some(expected));
    assert_eq!(child.right_digest, Some(expected));
    assert_eq!(same.causes(), vec![RootCause::CompressionHeaderDiff]);
    reprodiff_classify::ignore_causes(&mut same, &[RootCause::CompressionHeaderDiff]);

    let c = zip(gzip(b"different payload\n", 9));
    let mut changed = compare(&a, &c);
    let child = &changed.children[0].children[0];
    assert_ne!(child.left_digest, child.right_digest);
    assert_eq!(changed.causes(), vec![RootCause::ContentDiff]);

    let before = changed.clone();
    reprodiff_classify::ignore_causes(&mut changed, &[RootCause::CompressionHeaderDiff]);
    reprodiff_classify::mark_ignored(&before, &mut changed);
    assert!(reprodiff_classify::has_reportable_difference(&changed));

    reprodiff_classify::classify(&mut changed);
    assert_eq!(changed.causes(), vec![RootCause::ContentDiff]);
}
