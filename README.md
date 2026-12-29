# reprodiff

**Working title.** Dual-licensed `MIT OR Apache-2.0`. Local review candidate — not published.

`reprodiff` is a single-binary Rust tool that compares build artifacts and classifies *why* they differ: timestamps, archive ordering, ownership metadata, compression headers, embedded build paths, build-ids, and real content changes. It understands nested archives (`.tar.gz`, `.whl`, `.jar`, `.deb`), ELF/Mach-O/PE/Wasm binaries, and JSON/TOML/text.

## 60-second quickstart

```bash
export PATH="/home/box/.local/rust-1.85.1/bin:$PATH"   # if needed on this host
cargo build -p reprodiff-cli --release
./target/release/reprodiff diff left/ right/
./target/release/reprodiff diff a.whl b.whl --format json
./target/release/reprodiff diff a.whl b.whl --ignore-noise
./target/release/reprodiff inspect prog --format tree
```

Exit codes: `0` no reportable difference, `1` differences (or `--fail-on` match), `2` usage/IO error.

### Example (timestamp drift in a nested `.tar.gz`)

```text
Root causes:
  TIMESTAMP_DRIFT (1)
    - .../pkg/config.txt: mtime differs: 1700000000 vs 1700000001
    fix: Normalize timestamps, for example with SOURCE_DATE_EPOCH ...
```

More samples live under [`samples/`](samples/).

## What it does

| Capability | Status in this tree |
|---|---|
| Directory + file + symlink compare (no follow) | yes |
| tar / zip / ar / deb + gzip / zstd / xz / bzip2 | yes |
| ELF / Mach-O / PE / Wasm structure | yes |
| JSON / TOML / text line diffs | yes |
| Root-cause classification + `inspect` | yes |
| Reporters: tree / JSON / Markdown / SARIF | yes |
| `--ignore-noise` / `--fail-on` | yes |
| Zip-bomb / entry / depth / ratio limits | yes |

## Architecture (short)

`reprodiff-core` owns the `DiffNode` IR, `Engine` dispatcher, BLAKE3 fast path, and filesystem walk. `reprodiff-formats` registers format handlers. `reprodiff-classify` attaches root causes. `reprodiff-report` renders output. `reprodiff-cli` is the binary.

See [`docs/adr/0001-architecture-and-ir.md`](docs/adr/0001-architecture-and-ir.md) and [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Develop

```bash
export PATH="/home/box/.local/rust-1.85.1/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Regenerate fixtures: `cargo run --locked -p reprodiff-fixtures --bin generate-fixtures`.

## Honest limitations

- macOS / Windows CI is drafted but not executed on this Linux x86_64 host.
- Identical-byte fast path reports `NodeKind::File` even for ELF/etc.; structural kind appears once bytes differ.
- Directory symlink-loop *fixtures* use `*.symlink` placeholders; real FS symlink loops are covered by a unit test and are never followed.
- Package name `reprodiff` was clear on crates.io / Homebrew core at Phase 0 audit time — re-check before any publish.
- Not a full reproducible-builds policy engine; it explains diffs, it does not rebuild.

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
