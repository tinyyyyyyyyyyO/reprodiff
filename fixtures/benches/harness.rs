//! Benchmark harness for reprodiff fixtures.
//!
//! This harness records no results in the repository. It prints timings only
//! for work it actually performs in the current run.
//!
//! Engine benchmarks (compare_paths on fixture pairs, large nested archives,
//! startup latency, peak RSS, comparison vs diffoscope) are pending until
//! compare_paths is implemented. Until then the harness reports that the
//! engine is not implemented and does not print engine timings.
//!
//! Run: cargo bench -p reprodiff-fixtures --bench harness

use reprodiff_core::{compare_paths, CompareError, CompareOptions};
use reprodiff_fixtures::{fixtures_dir, generate_all};
use std::time::Instant;

fn main() {
    let out = std::env::temp_dir().join(format!("reprodiff-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let start = Instant::now();
    let fixtures = generate_all(&out).expect("generate fixtures");
    let elapsed = start.elapsed();
    println!(
        "fixture generation: {} fixtures in {:.3} ms (this run only, host {})",
        fixtures.len(),
        elapsed.as_secs_f64() * 1000.0,
        std::env::consts::OS
    );

    let opts = CompareOptions::default();
    let dir = fixtures_dir().join("pairs/timestamp-drift-nested-tar-gz");
    match compare_paths(&dir.join("left"), &dir.join("right"), &opts) {
        Err(CompareError::NoComparator { path }) if path.contains("not implemented") => {
            println!("engine benchmarks: pending, compare_paths is not implemented; no engine timings measured");
        }
        Err(e) => println!("engine benchmarks: compare_paths returned error: {e}"),
        Ok(_) => {
            let start = Instant::now();
            let _ = compare_paths(&dir.join("left"), &dir.join("right"), &opts);
            println!(
                "compare_paths timestamp-drift-nested-tar-gz: {:.3} ms (this run only)",
                start.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
    let _ = std::fs::remove_dir_all(&out);
}
