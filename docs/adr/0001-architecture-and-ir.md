# ADR 0001: Architecture, dependency stack, and frozen core IR

- Status: Accepted (contracts frozen at end of Phase 0)
- Date: 2026-12-29
- Host measured: Linux x86_64, Intel Xeon, 8 CPUs, 15 GiB RAM, Debian 13, rustc 1.85.1
- Not tested: macOS Apple Silicon, Linux arm64, Windows. No macOS machine is available here.

## Decision summary

1. Workspace crates planned: "reprodiff-core" (IR and contracts, frozen here), "reprodiff-formats" (handlers), "reprodiff-classify" (root causes and inspect), "reprodiff-report" (tree, JSON, Markdown, SARIF), "reprodiff-cli" (binary). Only "reprodiff-core" exists after Phase 0, plus the benchmark spike "spikes/deps-bench".
2. Keep the candidate stack object, wasmparser, zip, tar, flate2, zstd, ar, blake3, similar, rayon, with the changes below.
3. Replace "xz2" with "lzma-rs" (pure Rust, MIT) for xz decompression. "xz2" is license-compatible, but it compiles vendored C liblzma and, by default, links a system liblzma when pkg-config finds one. "lzma-rs" avoids C compilation and system-library variation, and decoded the same xz stream correctly.
4. Use "zip" with "default-features = false" and only the compression features needed (deflate, and bzip2/zstd/lzma if required). Default features pull AES crypto and bzip2 (C), xz2 (C), zstd (C), deflate64, and zopfli.
5. Pin dependency versions in "Cargo.lock" for rustc 1.85.1. The newest releases of ruzstd (0.8.3), time (0.3.55), time-core (0.1.9), zopfli (0.8.4), and deflate64 (0.1.12) require Rust 1.87 or 1.88, or use a library feature stabilized after 1.85. The lockfile pins ruzstd 0.8.1, time 0.3.41, time-core 0.1.4, zopfli 0.8.2, and deflate64 0.1.10.

## License audit

Source: "cargo metadata" over the workspace lockfile, all targets. Full inventory: "spikes/deps-bench/results/license-inventory.txt" (111 third-party packages).

Result: every third-party package declares a permissive license, or a choice that includes a permissive license. No GPL-only, AGPL, or paid license was found.

| License expression | Packages | Compatibility |
|---|---|---|
| MIT, Apache-2.0, MIT OR Apache-2.0, MIT/Apache-2.0 | most packages | Compatible |
| Apache-2.0 only (similar 2.7.0, zopfli 0.8.2) | 2 | Compatible; Apache-2.0 code can be distributed in an MIT OR Apache-2.0 project, with Apache notice retained |
| BSD-3-Clause (zstd, zstd-safe, subtle), BSD-3-Clause AND BSD-2-Clause (zstd-sys) | 4 | Compatible (permissive) |
| Zlib (foldhash, zlib-rs), 0BSD OR MIT OR Apache-2.0 (adler2), miniz_oxide MIT OR Zlib OR Apache-2.0 | 4 | Compatible |
| CC0-1.0 OR ... (blake3, constant_time_eq), Unlicense OR MIT (byteorder, memchr) | 4 | Compatible |
| (MIT OR Apache-2.0) AND Unicode-3.0 (unicode-ident) | 1 | Compatible; Unicode-3.0 is permissive |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later (r-efi 5.3.0, 7.2.0) | 2 | Compatible by electing MIT or Apache-2.0. r-efi is a UEFI target dependency of getrandom and is not built for Linux, macOS, or Windows hosts. |

### Native code bundled by dependencies

| Crate | Bundled library | License of bundled code | Finding |
|---|---|---|---|
| xz2 0.1.7 -> lzma-sys 0.1.20 | xz-5.2 liblzma | Crate: MIT/Apache-2.0. Vendored liblzma: public domain, per xz-5.2/COPYING ("liblzma is in the public domain"). The xz source tree also contains COPYING.GPLv2, COPYING.GPLv3, and COPYING.LGPLv2.1 for the command-line tools, scripts, and build system, which lzma-sys does not compile. | Compatible, but C. On this host lzma-sys compiled the vendored sources into a static library (pkg-config is not installed). Its build script links a system liblzma when pkg-config finds one and static linking is not requested. |
| zstd 0.13.6 -> zstd-sys | zstd 1.6.0 C library | BSD (Meta), crate BSD-3-Clause AND BSD-2-Clause | Compatible, but C. Pure-Rust alternative for decompression: ruzstd (MIT), already pulled in by object. |
| zip default -> bzip2 -> bzip2-sys | bzip2 1.0.8 | BSD-style libbzip2 license | Compatible, but C. Needed only for bzip2-compressed zip members or .tar.bz2. |

The release spike binary links only libgcc_s, libm, libc, and the dynamic loader ("ldd"), so the C libraries above are linked statically.

Recommendation for Bot 4's license gate: allow MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, Zlib, ISC, CC0-1.0, MIT-0, 0BSD, Unlicense, Unicode-3.0, BSL-1.0; treat OR expressions as compatible if any option is allowed; fail on GPL, AGPL, LGPL-only, MPL, and unknown licenses.

## Measured benchmark results

Command: "cargo build --release -p deps-bench && ./spikes/deps-bench/target/release/deps-bench". Raw output: "spikes/deps-bench/results/2026-12-29-linux-x86_64.txt". Inputs are deterministic synthetic data (xorshift64* mixed with repeated runs). Times are medians. These are micro-benchmarks of the libraries, not of reprodiff itself, which does not exist yet.

| Operation | Input | Median time | Throughput |
|---|---|---|---|
| blake3 hash, single thread | 64 MiB | 11.119 ms | 5755.8 MiB/s |
| blake3, 4096 x 16 KiB, sequential | 64 MiB | 13.669 ms | 4682.2 MiB/s |
| blake3, 4096 x 16 KiB, rayon, 8 threads | 64 MiB | 1.574 ms | 40650.3 MiB/s |
| flate2 gzip compress, default level | 32 MiB | 602.279 ms | 53.1 MiB/s |
| flate2 gzip decompress | 32 MiB -> 5,694,620 bytes compressed | 29.736 ms | 1076.1 MiB/s |
| zstd compress, level 3 | 32 MiB -> 5,846,862 bytes compressed | 72.487 ms | 441.5 MiB/s |
| zstd decompress | 32 MiB | 26.003 ms | 1230.6 MiB/s |
| xz2 (liblzma) compress, preset 6 | 8 MiB -> 1,447,896 bytes compressed | 937.621 ms | 8.5 MiB/s |
| xz2 (liblzma) decompress | 8 MiB | 109.197 ms | 73.3 MiB/s |
| lzma-rs (pure Rust) decompress, same xz stream | 8 MiB | 144.996 ms | 55.2 MiB/s |
| tar read, 1000 entries x 32 KiB | 31.25 MiB payload | 3.839 ms | 8139.7 MiB/s |
| tar.gz gunzip + tar read | 31.25 MiB payload | 45.337 ms | 689.3 MiB/s |
| zip read and inflate, 1000 entries x 32 KiB | 31.25 MiB payload | 30.435 ms | 1026.8 MiB/s |
| ar read, 1000 entries x 32 KiB | 31.25 MiB payload | 3.223 ms | 9696.7 MiB/s |
| object parse of the spike's own ELF (2.93 MiB, 33 sections, about 5.1k symbols) | | 0.011 ms | |
| wasmparser parse of a 45-byte module | | 0.0005 ms | |
| similar line diff, 50,000 vs 50,000 lines, 1,000 changed lines | | 14.009 ms | |
| Peak RSS of the spike process (VmHWM) | | 362096 KiB | |
| Release spike binary size | | 3,072,640 bytes | |

Observations:
- Hashing is not the bottleneck. Decompression dominates: gzip decompression is about 5 times slower than hashing the same bytes, and xz decompression is far slower.
- lzma-rs decompression was about 33% slower than liblzma on this input (144.996 ms vs 109.197 ms). That is acceptable for a pure-Rust, no-C build.
- flate2 exposes gzip header mtime and filename, which COMPRESSION_HEADER_DIFF and TIMESTAMP_DRIFT need. Verified: a header written with mtime 1700000000 and filename "artifact.bin" was read back.
- tar exposes entry mtime. Verified: first entry mtime 1700000000.
- An earlier version of the ar measurement reported 0.229 ms because copying into "io::sink" did not force the payload to be read. The loop now reads each entry into a buffer and accumulates a checksum; the corrected 3.223 ms is reported above.
- Peak RSS is high because the spike keeps several 32-64 MiB buffers alive at once. It is not a memory figure for the product.
- Repeated runs varied by roughly 10% on hashing throughput.

## Frozen core contracts

Defined in "crates/reprodiff-core/src/lib.rs". The crate has no dependencies and forbids unsafe code.

- "Digest([u8; 32])": BLAKE3-256 digest, with hex formatting.
- "NodeKind": Directory, File, Symlink, Gzip, Zstd, Xz, Bzip2, Tar, Zip, Ar, Deb, ArchiveEntry, Elf, MachO, Pe, Wasm, Json, Toml, Text, Binary. Non-exhaustive. "as_str" gives stable lowercase identifiers.
- "DiffStatus": Identical, Added, Removed, Modified, TypeChanged.
- "MetadataKey" and "MetadataDiff": field-level metadata differences (Mode, Mtime, Uid, Gid, Uname, Gname, SymlinkTarget, Size, EntryOrder, CompressionMethod, GzipOs, GzipFilename, PaxHeader(name), ZipExternalAttributes, Other(name)).
- "RootCause": TimestampDrift, OrderingDrift, MetadataDrift, CompressionHeaderDiff, PathLeak, BuildIdOrUuidDiff, BinaryStructureDiff, ContentDiff. Provides "ALL", "as_str" (SCREAMING_SNAKE), "cli_token" (timestamp, ordering, metadata, compression, path-leak, build-id, binary-structure, content), "parse", "is_noise_candidate", and "remediation".
- "Finding { cause, detail }".
- "ResourceLimits { max_depth, max_entries, max_uncompressed_bytes, max_compression_ratio }", defaults 32, 1,000,000, 4 GiB, 1000.
- "Budget": shared counters with "check_depth", "charge_entry", and "charge_uncompressed(bytes, compressed_len)", returning "LimitExceeded { limit }". Handlers convert that into a "TruncationWarning { limit, path, message }" on the node.
- "DiffNode { path, kind, status, left_digest, right_digest, metadata, findings, children, warnings }", with "leaf", "is_identical", "walk", and "causes".
- "Artifact<'a> { path, bytes, mode }": one in-memory side.
- "Comparator" trait: "name", "probe(&Artifact, &Artifact) -> Probe" (No, Fallback, Strong), "compare(&mut CompareContext, left, right) -> Result<DiffNode, CompareError>". Must be deterministic, panic-free on malformed input, budget-respecting, and free of external processes.
- "Dispatcher" trait: "compare_nested" so handlers can recurse into members through the engine.
- "CompareContext { budget, depth, dispatcher }".
- "CompareError": Io, NoComparator. Differences are not errors.
- "CompareOptions { limits }".
- "compare_paths" and "compare_bytes": signatures frozen; in Phase 0 they return "CompareError::NoComparator" stating they are not implemented. No "todo!()" or "unimplemented!()" is used.
- "PRODUCT_NAME": from "product-name.txt" through build.rs. "IR_SCHEMA_VERSION = 1".

Nested paths use the "outer!/member" convention, matching diffoscope-style notation.

## Change control

Changes to these types after Phase 0 require an ADR amendment agreed by Bot 1, because Bots 2-4 build against them.

## Known gaps

- macOS Apple Silicon could not be tested.
- rustfmt and clippy are not installed on this host, and the Debian repositories here do not offer packages named rustfmt or clippy. Formatting was checked by hand. This must be run before the release gate.
- The product engine, handlers, classifier, reporters, and CLI are not implemented in Phase 0, by design.
