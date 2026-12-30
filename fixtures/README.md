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

## Engine coverage

`tests/fixtures.rs` checks expected root causes with the full
`reprodiff_classify::compare_paths` pipeline. The cases in
`tests/audit_regressions.rs` cover nested findings, duplicate names, padding,
unexplained byte changes, link targets, ZIP-LZMA and Zstandard frames.

## Budget note

The production bounded writer charges output chunks to the shared byte
budget and checks the cumulative compression ratio for each stream. ZIP
entries with declared sizes above the configured ratio or remaining byte
budget are skipped before inflation. The reference inflater also exercises
the byte limit independently of the production reader.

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
It measures fixture generation, a nested archive pair from disk, and TAR
pairs with 1,000 to 16,000 entries in memory. Each comparison runs the full
classifier and checks for timestamp drift before reporting a median.

## Fuzzing

cargo-fuzz needs nightly. Property tests in `tests/properties.rs` use
proptest on stable Rust. Mutations can draw from every catalog pair and
exercise the bounded production comparison path as well as reference readers.
