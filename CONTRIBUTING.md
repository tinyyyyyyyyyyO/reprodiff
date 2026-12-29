# Contributing

## Setup

- Rust 1.85.1 (see `rust-version` in the workspace `Cargo.toml`).
- On this mission host: `export PATH="/home/box/.local/rust-1.85.1/bin:$PATH"`.

## Checks before a patch

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Fixtures

Mutation pairs live under `fixtures/pairs/`. Regenerate with:

```bash
cargo run --locked -p reprodiff-fixtures --bin generate-fixtures
```

Add `--rebuild-binaries` only when you intentionally recompile the ELF fixtures.

## Good first issues

- Better kind labeling on the identical-byte fast path.
- Per-stream uncompressed cap independent of the global 4 GiB default.
- Google/Apple notarization UUID heuristics beyond current PE/Mach-O/ELF notes.
- Windows junction / reparse-point coverage (host not available here).

## Style

- `#![forbid(unsafe_code)]` in library crates unless a future ADR says otherwise.
- No `todo!()`, no ignored failing tests, no silenced clippy warnings without justification in an ADR.
