# Architecture

## Crate map

| Crate | Role |
|---|---|
| `reprodiff-core` | `DiffNode`, `RootCause`, `ResourceLimits`/`Budget`, `Comparator`/`Dispatcher`, `Engine`, filesystem compare |
| `reprodiff-formats` | Archive, compression, executable, and text handlers; `default_engine()` registers all of them |
| `reprodiff-classify` | Walks a diff tree and attaches findings; `inspect`; `compare_paths` / `compare_and_classify` |
| `reprodiff-report` | Deterministic tree, JSON, Markdown, SARIF renderers |
| `reprodiff-cli` | `reprodiff` binary: `diff` and `inspect` |
| `fixtures` | Deterministic mutation pairs + license-check binary |

## Data flow

1. CLI resolves paths. Directories go through `Engine::compare_paths`. Regular files may use in-memory `compare_and_classify`.
2. `Engine` selects the strongest `Comparator` probe (ties keep registration order). Byte-identical inputs short-circuit via BLAKE3.
3. Archive handlers decompress under `Budget`, recurse with `dispatcher.compare_nested`, and record metadata diffs (mtime, uid, entry order, gzip XFL, …).
4. `classify` maps metadata and structural findings to `RootCause` values and remediations.
5. Reporters render the tree; CLI applies `--ignore-noise` / `--fail-on` and sets the exit code.

## Threading

v0.1.0 comparison is single-threaded. `rayon` remains a candidate for later parallel directory walks; it is not required for correctness.

## Limits

Defaults (ADR 0001): `max_depth=32`, `max_entries=1_000_000`, `max_uncompressed_bytes=4 GiB`, `max_compression_ratio=1000`.

Zip members whose *declared* uncompressed size already exceeds the ratio or remaining byte budget are not expanded. That keeps zip-bomb peak RSS on the order of megabytes instead of ~ratio×compressed_len.

## Synchronization

No shared mutable state across comparisons. One `Budget` is shared for a single top-level compare.
