# Benchmarks (2026-12-29)

Host: Linux x86_64, rustc 1.85.1, release `reprodiff` binary built with `cargo build -p reprodiff-cli --release`.

Method: one `reprodiff diff … --format tree` after a prior `reprodiff --help` (pages the binary). Not a statistical harness; numbers are single-shot wall times from `time.perf_counter`.

| Workload | Wall time (ms) | Exit | Output bytes |
|---|---:|---:|---:|
| timestamp-drift nested tar.gz | 0.98 | 1 | 2266 |
| path-leak ELF | 1.37 | 1 | 4831 |
| zip-bomb | 2.54 | 1 | 763 |
| ordering-drift whl | 1.04 | 1 | 2815 |

Zip-bomb library `compare_bytes` (default `ResourceLimits`): elapsed ≈ 1 ms, process `VmHWM` ≈ 7700 KiB, compression-ratio / declared-size warning emitted. Earlier unbounded path peaked near 954000 KiB.

Gates: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` passed on this host (132 tests listed).
