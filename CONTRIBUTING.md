# Contributing

## Setup

- Rust 1.85.1 or newer compatible with `rust-version = "1.85"`. The lockfile pins some dependencies to versions that build on 1.85.1, so use `--locked`.
- No external archive or binary tools are needed. Fixture generation can optionally call `cc` to rebuild the ELF fixtures.

```bash
git clone https://github.com/tinyyyyyyyyyyO/reprodiff.git
cd reprodiff
cargo build --locked --workspace
```

## Checks before a patch

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --locked -p reprodiff-fixtures --bin license-check
```

For the release CLI checks, run the following from the repository root with Python 3.9+ and its `lzma` module. Five mode and symlink cases require POSIX.

```bash
cargo build --release --locked -p reprodiff-cli
python3 scripts/reprodiff_checks.py --bin target/release/reprodiff
```

### Verify unpublished packages

Run `python3 scripts/check-packages.py` on a clean checkout. The script vendors locked dependencies into a temporary directory, then runs `cargo package` with verification for each product crate in dependency order. Each verified package supplies the next crate's dependencies. This allows the check to run before any workspace crates are on crates.io. Nothing is published. To run offline after `cargo fetch --locked`, set `CARGO_NET_OFFLINE=true`.

## Fixtures

Mutation pairs live under `fixtures/pairs/`, each with an `expected.toml`.

```bash
cargo run --locked -p reprodiff-fixtures --bin generate-fixtures
```

Add `--rebuild-binaries` only when you intentionally recompile the ELF fixtures with `cc`. The regeneration test fails if committed fixtures differ from generated output.

## Adding a new format handler, step by step

1. **Create the module.** Add `crates/reprodiff-formats/src/<format>.rs` and declare `pub mod <format>;` in `crates/reprodiff-formats/src/lib.rs`. Re-export the comparator type if callers should name it.
2. **Detect the format.** Add a magic-byte or structure check in `detect.rs` if the format has a signature. Prefer content over file extension, but an extension can be a secondary hint.
3. **Implement `Comparator`.**

   ```rust
   use reprodiff_core::{
       Artifact, Comparator, CompareContext, CompareError, DiffNode, DiffStatus, NodeKind, Probe,
   };

   pub struct MyComparator;

   impl Comparator for MyComparator {
       fn name(&self) -> &'static str {
           "my-format"
       }

       fn probe(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Probe {
           if looks_like_my_format(left.bytes) || looks_like_my_format(right.bytes) {
               Probe::Strong
           } else {
               Probe::No
           }
       }

       fn compare(
           &self,
           ctx: &mut CompareContext<'_>,
           left: Artifact<'_>,
           right: Artifact<'_>,
       ) -> Result<DiffNode, CompareError> {
           // Parse both sides without panicking. If parsing fails, return a
           // node that describes the malformed input and fall back to a byte
           // or text comparison.
           // Recurse into contained payloads with:
           //   ctx.dispatcher.compare_nested(ctx.budget, ctx.depth + 1, inner_left, inner_right)
           // Before expanding data, charge ctx.budget and convert a limit error
           // into a TruncationWarning on the node.
           compare_my_format(ctx, left, right)
       }
   }
   ```

   Replace `compare_my_format` with the real comparison. `todo!()` and `unimplemented!()` are not allowed.
4. **Record metadata explicitly.** Put format metadata that differs (timestamps, owners, modes, ordering, header fields) into `node.metadata` with the matching `MetadataKey`. The classifier turns those entries into root causes, so do not invent new cause names in the handler.
5. **Register it.** Add `Box::new(MyComparator)` to `archive_comparators()` or `exec_comparators()` in `lib.rs`. Order matters for equal probe strengths: earlier registrations win ties. Wrappers that contain other formats go before the formats they contain.
6. **Respect limits.** Check `ctx.budget.check_depth(ctx.depth + 1)` before recursing, and `charge_entry` / `charge_uncompressed` before expanding. Never allocate based on an untrusted declared size without checking it against the budget first.
7. **Add tests.** Put unit tests next to the handler and integration tests under `crates/reprodiff-formats/tests/`. Cover identical input, a metadata-only difference, a content difference, truncated input, and random or mutated bytes (no panic).
8. **Add a fixture if there is a new root cause or adversarial case.** Extend the generator in `fixtures/src/`, regenerate, and make sure `engine_classification_when_compare_paths_is_implemented` still requires every expected cause.
9. **Document it.** Update the format list in `README.md` and `ARCHITECTURE.md`.
10. **Run the checks** listed above.

## Good first issues

- Label identical ELF, archive, and other structured files with their real `NodeKind` on the identical-byte fast path.
- Stream nested decompression so large archives use less memory.
- Compare children of one-sided directories in parallel with the same deterministic budget replay.
- Windows junction and reparse-point coverage.
- Mach-O and PE reproducibility heuristics beyond the current build-id and UUID checks.

## Style

- `#![forbid(unsafe_code)]` in every crate.
- No `todo!()`, no ignored failing tests, and no silenced clippy warnings without a written justification.
- No `std::process::Command` in product code. Format parsing stays pure Rust.
- Keep output deterministic: sorted names, stable ordering, no dependence on thread scheduling.
