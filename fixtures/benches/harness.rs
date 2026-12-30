//! Run with cargo bench -p reprodiff-fixtures --bench harness.
//! Timings cover the production comparator and classifier, without rendering.

use reprodiff_classify::{compare_and_classify, compare_paths};
use reprodiff_core::{Artifact, CompareOptions, DiffNode, RootCause};
use reprodiff_fixtures::archive::{tar, TarEntry};
use reprodiff_fixtures::{fixtures_dir, generate_all};
use std::time::{Duration, Instant};

fn measure(label: &str, compare: impl Fn() -> DiffNode) {
    // Verify the warm-up and each measurement. A byte-only fallback would
    // miss the timestamp and make the timing meaningless.
    let mut times = [Duration::ZERO; 5];
    for sample in std::iter::once(None).chain(times.iter_mut().map(Some)) {
        let start = Instant::now();
        let diff = compare();
        let elapsed = start.elapsed();
        assert_eq!(diff.causes(), [RootCause::TimestampDrift]);
        if let Some(slot) = sample {
            *slot = elapsed;
        }
    }
    times.sort_unstable();
    println!(
        "{label}: {:.3} ms (median of 5)",
        times[2].as_secs_f64() * 1000.0
    );
}

fn main() {
    let out = std::env::temp_dir().join(format!("reprodiff-bench-{}", std::process::id()));
    std::fs::create_dir(&out).expect("create a fresh fixture directory");
    let start = Instant::now();
    let catalog = generate_all(&out).expect("generate fixtures");
    let elapsed = start.elapsed();
    println!(
        "generated {} fixtures in {:.3} ms",
        catalog.len(),
        elapsed.as_secs_f64() * 1000.0
    );
    std::fs::remove_dir_all(out).expect("clean up generated fixtures");

    let opts = CompareOptions::default();
    let dir = fixtures_dir().join("pairs/timestamp-drift-nested-tar-gz");
    measure("nested tar.gz from disk", || {
        compare_paths(&dir.join("left"), &dir.join("right"), &opts).unwrap()
    });

    for n in [1000, 2000, 4000, 8000, 16000] {
        let mut entries: Vec<_> = (0..n)
            .map(|i| TarEntry::file(&format!("entry-{i:05}"), b""))
            .collect();
        let left = tar(&entries);
        entries[0].mtime += 1;
        let right = tar(&entries);
        measure(&format!("TAR in memory, {n} entries"), || {
            compare_and_classify(
                Artifact {
                    path: "left.tar",
                    bytes: &left,
                    mode: None,
                },
                Artifact {
                    path: "right.tar",
                    bytes: &right,
                    mode: None,
                },
                &opts,
            )
            .unwrap()
        });
    }
}
