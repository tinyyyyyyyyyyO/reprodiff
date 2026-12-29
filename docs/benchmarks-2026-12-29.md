# Benchmarks (2026-12-29)

Host: Linux x86_64, Intel Xeon, 8 CPUs, 15 GiB RAM, Debian 13, rustc 1.85.1.
Binary: `cargo build --locked -p reprodiff-cli --release`, commit after the parallel directory change.
Not measured: macOS, Windows, Linux arm64. `diffoscope` is not installed on this host, so there is no side-by-side comparison.

Method: each timing is the wall time of a fresh `reprodiff` process, measured with `time.perf_counter` around `subprocess.Popen` and `os.wait4`. Peak RSS is the child's `ru_maxrss` from `os.wait4`, in KiB. Inputs were in the page cache (warm cache) unless noted. Medians are reported; the generator scripts are not committed because the large inputs are about 100 MB.

## Release binary

| Item | Value |
|---|---:|
| `target/release/reprodiff` size | 2,658,400 bytes (about 2.5 MiB) |
| Dynamic libraries (`ldd`) | libgcc_s, libc, linux-vdso, ld-linux; no compression or archive libraries |

## Startup latency

| Command | Runs | Median | Min | Max | Peak RSS |
|---|---:|---:|---:|---:|---:|
| `reprodiff --version` | 200 | 0.57 ms | 0.50 ms | 0.97 ms | 12,388 KiB |
| `reprodiff --help` | 200 | 0.57 ms | 0.51 ms | 0.93 ms | 12,516 KiB |

A separate first run after `posix_fadvise(POSIX_FADV_DONTNEED)` on the binary took 0.78 ms (`--version`). Dropping the kernel page cache entirely needs root, so this is not a guaranteed cold-disk start.

## Large nested archive, about 50 MB, about 99% identical

Input: an outer POSIX tar of 50,155,520 bytes per side containing 19 inner `.tar.gz` archives (20 files each, half incompressible random bytes, half repeated text) plus a README. 381 leaf files, 99,970,610 payload bytes per side.

Differences on the right side: one byte changed in `part03` `file04.bin`, one line appended to `part07` `file09.bin`, and the outer tar mtime of `part05.tar.gz` shifted by one second. Differing payload bytes: 15 of 99,970,610, so 99.99998% of payload bytes are identical.

SHA-256: left `927f8eac48c16d8da6d1bdb7b5f752f316698342f3cf2f6065dbf5012419a30e`, right `5d3525f2c67a7bb0561dfc2ebf7fe976be89d800fe4e5da70f143232dfeb41bb`.

| Workload | Runs | Median | Min | Max | Exit | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| nested 50 MB, differing | 10 | 171.91 ms | 167.25 ms | 176.66 ms | 1 | 220,556 KiB |
| nested 50 MB, identical (same file twice) | 10 | 75.82 ms | 73.15 ms | 82.78 ms | 0 | 100,820 KiB |

The differing run reported `TIMESTAMP_DRIFT` (1), `COMPRESSION_HEADER_DIFF` (2), and `CONTENT_DIFF` (2). The two `COMPRESSION_HEADER_DIFF` findings are on the inner gzip streams whose decompressed content changed; the compressed bytes differ because the payload differs, not because of a header field. Treat that label as a side effect when the payload itself changed. This classification was recorded before the compression-classification fix; the current classifier omits those side-effect labels. The timings and memory figures above are the original measurements and were not rerun after that fix.

Peak RSS is about 4.4 times the 50 MB input on the differing run, because the outer tar, each decompressed inner tar, and both sides are held in memory.

## Directory traversal, parallel vs one thread

Input: two directory trees of 10,000 files of 8 KiB each (80 MiB per side) in 40 directories with 10 subdirectories each. Every 100th file differs on the right. `RAYON_NUM_THREADS` selects the thread count.

| Workload | Threads | Runs | Median | Peak RSS |
|---|---:|---:|---:|---:|
| directories differ | 1 | 7 | 555.44 ms | 12,516 KiB |
| directories differ | 8 | 7 | 92.48 ms | 12,516 KiB |
| directories identical | 1 | 7 | 170.15 ms | 12,516 KiB |
| directories identical | 8 | 7 | 26.84 ms | 12,516 KiB |

Eight threads were about 6.0 times faster on the differing trees and about 6.3 times faster on the identical trees on this 8-CPU host.

## Small fixtures

| Workload | Runs | Median | Exit | Peak RSS |
|---|---:|---:|---:|---:|
| timestamp-drift nested tar.gz | 20 | 1.35 ms | 1 | 12,516 KiB |
| path-leak ELF | 20 | 1.81 ms | 1 | 12,516 KiB |
| zip-bomb | 20 | 3.17 ms | 1 | 12,516 KiB |
| ordering-drift whl | 20 | 1.36 ms | 1 | 12,516 KiB |
| content-diff deb | 20 | 1.39 ms | 1 | 12,516 KiB |
| metadata-drift tar | 20 | 1.20 ms | 1 | 12,516 KiB |

The zip-bomb pair stops on the declared-size check before inflating, so its peak RSS stays at the process baseline (about 12 MiB).

## Earlier single-shot numbers

An earlier version of this file recorded single-shot times for the small fixtures (0.98 ms to 2.54 ms) before parallel directory traversal. Those runs used a Python timer around the process and are superseded by the medians above.
