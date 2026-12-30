# Maintainer handover

Maintainer guide for verifying the repository and preparing a release.

## What you have

**reprodiff** compares build artifacts and classifies why they differ. GitHub hosts the repository. The five product crates use MIT OR Apache-2.0 and keep `publish = false`.

| Crate | What it does |
|---|---|
| `reprodiff-core` | Diff tree, comparator contract, resource limits, BLAKE3 fast path, parallel directory walk |
| `reprodiff-formats` | Format handlers for archives, compression, executables, Wasm, JSON, TOML, text, and binary fallback |
| `reprodiff-classify` | Root-cause findings, remediation hints, single-artifact `inspect` |
| `reprodiff-report` | Tree, JSON, Markdown, and SARIF output |
| `reprodiff-cli` | The `reprodiff` binary |
| `fixtures` | Deterministic mutation fixtures, property tests, license checker |

## How it was built

This repository was produced by AI-assisted engineering. A lead agent coordinated local coding agents that worked on separate Git branches (archives, executables/classifier/CLI, and QA fixtures) and merged them into `main`. Later work, including parallel directory traversal, benchmarks, and documentation, was done by an AI agent on this Linux host. Commit messages describe the real changes. Review the code and the ADRs yourself before representing the project publicly or publishing it. Third-party crates keep their own licenses; the license check covers the dependency tree.

## Verify on Linux

```bash
cd reprodiff
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --locked -p reprodiff-fixtures --bin license-check
cargo build --locked -p reprodiff-cli --release
python3 scripts/reprodiff_checks.py --bin target/release/reprodiff
./target/release/reprodiff diff fixtures/pairs/timestamp-drift-nested-tar-gz/left fixtures/pairs/timestamp-drift-nested-tar-gz/right
cargo test --locked -p reprodiff-cli --test gzip_regression --test inspect_formats
./target/release/reprodiff inspect fixtures/compiled/bin/path_build_left
./target/release/reprodiff inspect fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz
```

Sample outputs are in `samples/`. Benchmarks are in `docs/benchmarks-2026-12-29.md`.

## Verify on macOS Apple Silicon

GitHub Actions runs the workspace tests on macOS. Use the additional commands below to check a local release build and measure memory use on Apple Silicon.

```bash
# Install Rust 1.85.1 if needed: rustup toolchain install 1.85.1 --component rustfmt --component clippy
cd reprodiff
rustup run 1.85.1 cargo fmt --all -- --check
rustup run 1.85.1 cargo clippy --workspace --all-targets --locked -- -D warnings
rustup run 1.85.1 cargo test --workspace --locked
rustup run 1.85.1 cargo run --locked -p reprodiff-fixtures --bin license-check
rustup run 1.85.1 cargo build --locked -p reprodiff-cli --release
python3 scripts/reprodiff_checks.py --bin target/release/reprodiff
./target/release/reprodiff diff fixtures/pairs/path-leak-build-id-elf/left fixtures/pairs/path-leak-build-id-elf/right
./target/release/reprodiff diff fixtures/pairs/timestamp-drift-nested-tar-gz/left fixtures/pairs/timestamp-drift-nested-tar-gz/right --format json
uname -m    # expect arm64
ls -l target/release/reprodiff
/usr/bin/time -l ./target/release/reprodiff diff LEFT RIGHT   # peak memory footprint on macOS
```

The checked-in ELF fixtures are Linux binaries, so they still exercise the ELF parser on macOS. There are no checked-in Mach-O fixtures built on macOS; build two copies of a small program on the Mac and compare them, including a universal binary if you produce one with `lipo`.

## Design choices

1. **Strongest-probe dispatcher.** Handlers vote strong, fallback, or no. The strongest wins, and ties keep registration order. The byte fallback is last.
2. **Classification is a separate pass.** Handlers record structure and metadata. `reprodiff-classify` maps that to root causes.
3. **Zip-bomb defense.** A zip member's declared uncompressed size is checked before inflation. The zip-bomb fixture stays near the process baseline memory.
4. **Symlinks are never followed.** They are compared by target text.
5. **Parallel directories, sequential meaning.** Directory children are compared in parallel, then replayed in sorted order so limits and output match a sequential walk. A test compares against a sequential reference.
6. **Pure Rust.** The CLI uses `rawzip` for the ZIP directory, `lzma-rs` for xz and ZIP-LZMA, and `ruzstd` for Zstandard.

## Known edge cases

- Compression wrappers record BLAKE3 digests of their decompressed payloads. Differing wrapper bytes are labeled `COMPRESSION_HEADER_DIFF` only when those decompressed payloads are completely and successfully decoded and identical. If a structured payload changes, its inner causes are preserved: a timestamp-only change in a `.tar.gz` remains `TIMESTAMP_DRIFT`. If a payload and its wrapper header both change, only the payload causes are reported, while the header differences remain in metadata.
- ELF path-leak pairs also surface `BINARY_STRUCTURE_DIFF` or `CONTENT_DIFF` because debug and build-id bytes change. The fixture test requires the expected causes to be present, and allows extra causes.
- **Identical-file fast path.** For byte-identical regular files, `reprodiff diff` skips unpacking and returns a plain file node (`file`, `NodeKind::File`). A change to Unix permissions alone produces `METADATA_DRIFT`. This includes identical ELF, Mach-O, PE, Wasm, and archive files. `diff` reports the specific format when the bytes differ. The separate `reprodiff inspect` command detects and parses those formats regardless. Inside two different gzip streams with identical decompressed payloads, the payload child is also recorded as identical without further unpacking.
- **Memory use.** The recorded comparison of two differing nested archives, 50,155,520 bytes per side, peaked at **220,556 KiB RSS** (about 215 MiB), roughly **4.4 times** the size of one input. The identical pair used 100,820 KiB. Both sides and their decompressed nested members are held in memory, so memory use grows with input size and nesting. This figure is one measurement, not an upper bound.
- `cargo-deny` is not installed on the development host. The in-tree `license-check` binary uses the same allow-list as `deny.toml`.
- `reprodiff --help` previously claimed directories and archives were unsupported. That text was corrected.

## Pre-publication checklist

- [ ] Re-check name availability for `reprodiff` on crates.io, Homebrew, and GitHub. `artidiff` was the cleanest fallback in the Phase 0 audit. `scripts/rename.sh <new-name>` renames the product.
- [ ] Verify that the release commit passes the Linux, macOS and Windows jobs in `.github/workflows/ci.yml`.
- [ ] Re-run the license check and, if installed, `cargo deny check licenses`.
- [ ] On a clean checkout, run `python3 scripts/check-packages.py` and review the files listed by `cargo package --list -p <crate>` for each product crate.
- [ ] Decide whether internal notes such as `docs/bot-task-board.md` should stay public.
- [ ] Review AI-assisted development disclosure for the release notes.
- [ ] Tag only after you are satisfied with the audit.
