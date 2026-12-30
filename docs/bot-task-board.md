> Historical planning notes. See [the README](../README.md) for current features and verification.

# Bot task board

Parallel implementation starts only after the Phase 0 contracts are frozen. They are frozen in "crates/reprodiff-core/src/lib.rs" and "docs/adr/0001-architecture-and-ir.md".

## Roles

| Bot | Role | Owns | Branch |
|---|---|---|---|
| 1 | Lead / Architect and core engine | Phase 0 audit and crate-selection ADRs, workspace setup, "reprodiff-core" (DiffNode IR, Comparator trait, BLAKE3 fast path, ResourceLimits, recursive dispatcher), merges, final release gate | main |
| 2 | Archives and compression | directory, tar, zip/.whl/.jar, ar/.deb, gzip/zstd/xz/bzip2 handlers; exact metadata capture (timestamps, UID/GID, entry order, gzip headers); decompression-bomb safety | bot2/formats-archives |
| 3 | Executables, structured formats, classifier, CLI and reporters | ELF/Mach-O/PE (object), Wasm (wasmparser), JSON/TOML/text/hex handlers, "reprodiff-classify", "reprodiff-report", "reprodiff-cli" | bot3/exec-classify-cli |
| 4 | Adversarial QA, fixtures, fuzzing, benchmarks | "fixtures/" mutation generator, proptest/fuzz targets, license audit config, benchmarks, CI workflow | bot4/qa-fixtures |

## Phase status

| Phase | Status |
|---|---|
| Phase 0: audit, dependency spike, frozen contracts, task board | Done locally; see ADRs 0000 and 0001 |
| Phase 1: core engine, handlers, mutation suite | Not started |
| Phase 2: CLI, reporters, inspect, real-world validation | Not started |
| Phase 3: hardening, benchmarks, handover docs | Not started |

## Phase 1 assignments

- Bot 1: implement "compare_paths" and "compare_bytes", the dispatcher with strongest-probe selection, the BLAKE3 identical-subtree fast path, directory traversal, and budget plumbing.
- Bot 2: implement handlers behind "Comparator" using zip without default features and lzma-rs for xz, per ADR 0001. Capture metadata into "MetadataDiff".
- Bot 3: implement object and wasmparser handlers, structured text handlers, and classifier rules that attach "Finding" values.
- Bot 4: build deterministic fixture pairs for every "RootCause", malformed inputs, path traversal names, symlink loops, and a zip bomb that must stop under "ResourceLimits".

## Merge gate

A branch merges to main only when "cargo fmt --all -- --check", "cargo clippy --workspace --all-targets -- -D warnings", and "cargo test --workspace" all pass. rustfmt and clippy are not installed on the current host; install them before enforcing this gate.

## Recovery

If a crate fails on a real edge case or has an incompatible license, record the failing fixture in an ADR, swap or fix behind "Comparator", and add a regression test.
