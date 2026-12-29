# reprodiff fixtures

Deterministic mutation fixture generator and QA harness (Bot 4).

## Regenerate

From the workspace root:

```
cargo run --locked -p reprodiff-fixtures --bin generate-fixtures
```

This rewrites `fixtures/pairs/` and `fixtures/manifest.toml` from the
committed compiled binaries in `fixtures/compiled/bin`. It does not invoke a
compiler. To write somewhere else, pass `--out DIR`.

To recompile the real test binaries first (requires `cc`):

```
cargo run --locked -p reprodiff-fixtures --bin generate-fixtures -- --rebuild-binaries
```

Archive and package bytes are produced by pure-Rust writers in
`src/archive.rs`. The only external program the generator may invoke is the
local C compiler, and only with `--rebuild-binaries`.

## Compiled binaries

Sources are in `fixtures/compiled/src`. Each source is compiled in its own
temporary directory. `-ffile-prefix-map` rewrites that directory to a fixed
name, so the output does not depend on the temporary path.

Equivalent commands, run from the temporary directory that contains the source:

```
cc -g1 -ffile-prefix-map="$PWD=/build/left"  path_build.c      -o path_build_left
cc -g1 -ffile-prefix-map="$PWD=/build/right" path_build.c      -o path_build_right
cc -g1 -ffile-prefix-map="$PWD=/build/src"   structure_base.c  -o structure_base
cc -g1 -ffile-prefix-map="$PWD=/build/src"   structure_extra.c -o structure_extra
```

The committed binaries were produced by GCC 14.2.0 (Debian 14.2.0-19) on Linux
x86_64. They are ELF. Mach-O and Wasm binaries are not included: the
wasm32-unknown-unknown target is not installed, and this host cannot link
Mach-O. Rebuilding with a different compiler version can change the bytes, so
tests use the committed binaries.

## Layout

Each pair lives in `fixtures/pairs/<id>/` with `left/`, optional `right/`,
and `expected.toml`. `fixtures/manifest.toml` lists every fixture, its
expected root causes or adversarial category, and its files.

| id | expected |
|---|---|
| timestamp-drift-nested-tar-gz | TIMESTAMP_DRIFT |
| ordering-drift-whl | ORDERING_DRIFT |
| ordering-drift-jar | ORDERING_DRIFT |
| metadata-drift-tar | METADATA_DRIFT |
| compression-header-diff-gzip-level | COMPRESSION_HEADER_DIFF |
| compression-header-diff-gzip-mtime | COMPRESSION_HEADER_DIFF |
| path-leak-build-id-elf | PATH_LEAK, BUILD_ID_OR_UUID_DIFF |
| binary-structure-diff-elf | BINARY_STRUCTURE_DIFF |
| content-diff-deb | CONTENT_DIFF |
| malformed-archives | malformed |
| path-traversal-names | path-traversal |
| symlink-loops | symlink-loop |
| zip-bomb | zip-bomb |

The zip bomb is one deflated member that expands to 1,000,000,000 zero bytes
and is about 969 KB on disk (ratio about 1032, above the default
`max_compression_ratio` of 1000). Generation never materializes the expanded
bytes.

Directory symlink loops are stored as placeholder files named
`*.symlink` whose content is the link target. No filesystem symlink is
created, so the tree is portable and the generator cannot hang on a loop.
The tar in the same fixture contains real symlink entries.

## Engine status

`compare_paths` returns `CompareError::NoComparator` ("not implemented in
Phase 0"). Tests check fixture determinism, manifest coverage, and structural
properties. `engine_classification_when_compare_paths_is_implemented` checks
root causes only if `compare_paths` returns a diff; while the engine is
unimplemented it does not claim classification was exercised.

## Budget note

`Budget::charge_uncompressed(bytes, compressed_len)` compares
`bytes / compressed_len` with `max_compression_ratio`, where `bytes` is the
amount charged by that one call. A handler that charges decompressed output in
small chunks will not trip the ratio limit, because each chunk is small.
Charging the cumulative decompressed size of the stream as `bytes` would add
that cumulative size to the total on every call. Handlers need a defined
convention; this is recorded for Bot 1 and Bot 2.

## License check

```
cargo run --locked -p reprodiff-fixtures --bin license-check
```

`deny.toml` at the workspace root is the cargo-deny configuration for the
same allow-list. cargo-deny is not installed here.

## Benchmarks

```
cargo bench -p reprodiff-fixtures --bench harness
```

The harness prints timings only for the current run and records no results.
Engine benchmarks are pending.

## Fuzzing

cargo-fuzz needs nightly. Property tests in `tests/properties.rs` use
proptest on stable Rust instead.
