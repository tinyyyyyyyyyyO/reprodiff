# reprodiff

**Working title.** Dual-licensed `MIT OR Apache-2.0`. Unpublished review candidate.

`reprodiff` compares two build artifacts and explains *why* they differ. It recurses into nested archives and packages (`.tar`, `.tar.gz`, `.zip`, `.whl`, `.jar`, `.crate`, `.ar`, `.deb`), looks inside ELF, Mach-O, PE, and WebAssembly binaries, and compares JSON, TOML, and text structurally. Each difference gets a machine-readable root cause and a remediation hint, for example `TIMESTAMP_DRIFT`, `ORDERING_DRIFT`, `METADATA_DRIFT`, `COMPRESSION_HEADER_DIFF`, `PATH_LEAK`, `BUILD_ID_OR_UUID_DIFF`, `BINARY_STRUCTURE_DIFF`, or `CONTENT_DIFF`.

It is written in pure Rust, ships as one binary, and can be embedded as a library. It does not shell out to `tar`, `unzip`, `readelf`, or `diff`.

## 60-second quickstart

```bash
cargo build --locked -p reprodiff-cli --release
./target/release/reprodiff diff left/ right/
./target/release/reprodiff diff a.whl b.whl --format json
./target/release/reprodiff diff a.tar.gz b.tar.gz --ignore-noise
./target/release/reprodiff diff a.deb b.deb --fail-on content
./target/release/reprodiff inspect prog
```

Exit codes: `0` no reportable difference, `1` differences found (or a `--fail-on` cause matched), `2` usage or I/O error.

`--ignore-noise` without a value ignores timestamp, ordering, metadata, and compression drift, while keeping findings about changed content. A clean filtered result can still mean that the bytes differ. `--format` accepts `tree`, `json`, `markdown`, and `sarif`. `--max-depth` and `--max-bytes` tighten the resource limits.

The default comparison reports extra zero padding after a TAR terminator and ZIP comments as metadata. It pairs repeated archive names in occurrence order. A byte difference with no explanation in the parsed fields produces `CONTENT_DIFF`. Files and directories use the same rules for symlink targets and file types.

## Example of timestamp drift in a nested `.tar.gz`

```text
Root causes:
  TIMESTAMP_DRIFT (1)
    - fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/config.txt: mtime differs: 1700000000 vs 1700000001
    fix: Normalize timestamps, for example with SOURCE_DATE_EPOCH or by clamping mtimes.
```

The full tree, plus JSON, Markdown, SARIF, and `inspect` output, is in [`samples/`](samples/). Directory digests include permission bits. The JSON example uses a Linux checkout with a `0022` umask.

## Compression differences

For gzip, zstd, xz, and bzip2, reprodiff first compares the BLAKE3 hashes of the decompressed payloads. `COMPRESSION_HEADER_DIFF` marks identical decompressed content with different compressed bytes or wrapper metadata; use `--ignore-noise compression-header` (or the equivalent `compression`) to ignore it. Changed text or binary payloads produce `CONTENT_DIFF`, which that filter does not remove. If decompression fails or reaches a limit, the difference is conservatively reported as `CONTENT_DIFF`.

A changed structured payload, such as a tar archive inside gzip, keeps the more specific causes found inside it. For example, a timestamp-only change inside a `.tar.gz` reports `TIMESTAMP_DRIFT`, not `CONTENT_DIFF`, even though the decompressed bytes differ. If both the payload and the gzip header change, the report gives the payload's causes; the header differences remain in the detailed metadata.

## Library usage

The crates are not published. Depend on them by path. `reprodiff_classify::compare_paths` runs every format handler and then attaches root causes. The `compare_paths` in `reprodiff-core` alone only knows directories, files, and symlinks.

```rust
use std::path::Path;
use reprodiff_core::CompareOptions;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node = reprodiff_classify::compare_paths(
        Path::new("left/artifact.tar.gz"),
        Path::new("right/artifact.tar.gz"),
        &CompareOptions::default(),
    )?;
    for cause in node.causes() {
        println!("{}: {}", cause.as_str(), cause.remediation());
    }
    print!("{}", reprodiff_report::render(&node, reprodiff_report::Format::Tree));
    Ok(())
}
```

This snippet was compiled and run against the timestamp-drift fixture on the development host.

## Verification

The [GitHub Actions run for the comparison fixes](https://github.com/tinyyyyyyyyyyO/reprodiff/actions/runs/52719751728) passed the Rust 1.85.1 workspace tests on Linux, macOS and Windows. Tests for Unix mode bits and Unix symlink creation run only on Unix. See [the workflow](.github/workflows/ci.yml) and [local checks](CONTRIBUTING.md#checks-before-a-patch) for coverage and reproduction steps.

## Benchmarks

### Archive matching on 30 December 2026

On one Linux x86-64 host, the release CLI compared two TAR files with 16,000 uniquely named empty entries and one changed timestamp in **91 ms** with indexed matching, down from **1,247 ms** at `53b652f`. Each median covers five separate processes after a warm-up with tree output sent to the null device. These timings include startup and rendering. The [benchmark harness](fixtures/benches/harness.rs) measures the comparison and classification steps separately from CLI overhead.

### Earlier measurements from 29 December 2026

These measurements predate the archive and filesystem fixes. Linux x86_64, Intel Xeon, 8 CPUs, rustc 1.85.1, release build, warm page cache. Full method and raw context: [`docs/benchmarks-2026-12-29.md`](docs/benchmarks-2026-12-29.md).

| Measurement | Result |
|---|---|
| Release binary size | 2,658,400 bytes |
| Startup, `reprodiff --version`, median of 200 | 0.57 ms |
| Nested tar of 19 `.tar.gz`, 50,155,520 bytes per side, 99.99998% of payload bytes identical, median of 10 | 171.91 ms, peak RSS 220,556 KiB |
| Same nested tar, identical inputs, median of 10 | 75.82 ms, peak RSS 100,820 KiB |
| Two directories, 10,000 files of 8 KiB, 8 threads, median of 7 | 92.48 ms |
| Same directories with `RAYON_NUM_THREADS=1` | 555.44 ms |
| Zip-bomb fixture, median of 20 | 3.17 ms, peak RSS 12,516 KiB |

`diffoscope` is not installed on the measurement host, so no comparison with it is reported. macOS and Windows were not measured.

## Architecture

`reprodiff-core` owns the `DiffNode` tree, the `Comparator` trait, the BLAKE3 identical-content fast path, resource limits, and parallel directory traversal. `reprodiff-formats` registers the format handlers. `reprodiff-classify` attaches root causes and implements `inspect`. `reprodiff-report` renders tree, JSON, Markdown, and SARIF. `reprodiff-cli` is the binary.

See [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Limitations

- **Identical-file fast path.** For byte-identical regular files, `reprodiff diff` skips unpacking and returns a plain file node (`file`, `NodeKind::File`). A change to Unix permissions alone produces `METADATA_DRIFT`. This includes identical ELF, Mach-O, PE, Wasm, and archive files. `diff` reports the specific format when the bytes differ. The separate `reprodiff inspect` command detects and parses those formats regardless. Inside two different gzip streams with identical decompressed payloads, the payload child is also recorded as identical without further unpacking.
- **Memory use.** The recorded comparison of two differing nested archives, 50,155,520 bytes per side, peaked at **220,556 KiB RSS** (about 215 MiB), roughly **4.4 times** the size of one input. The identical pair used 100,820 KiB. Both sides and their decompressed nested members are held in memory, so memory use grows with input size and nesting. This figure is one measurement, not an upper bound.
- One-sided directories (present on only one side) are listed sequentially. Two-sided directory comparison and subtree hashing run in parallel.
- Directory symlink-loop fixtures use `*.symlink` placeholder files. Real filesystem symlink loops are covered by a unit test. Symlinks are never followed.
- The name `reprodiff` was unused on crates.io and Homebrew core at the Phase 0 audit. Check again before publishing.
- It explains differences. It does not rebuild artifacts.

## Roadmap ideas for v0.2

- Streaming decompression that does not keep every nested member in memory.
- Parallel listing of one-sided directories.
- Broader fixture coverage for Windows junctions and macOS universal binaries.

## License

`MIT OR Apache-2.0`. See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).
