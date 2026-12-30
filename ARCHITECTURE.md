# Architecture

## Workspace

```text
reprodiff-cli ──> reprodiff-report
      │
      └──> reprodiff-classify ──> reprodiff-formats ──> reprodiff-core
                                        │                   │
                                   rawzip, flate2, lzma-rs,   blake3, rayon
                                   ruzstd, object,
                                   wasmparser, similar, toml

fixtures: deterministic mutation pairs, license-check binary, bench harness
spikes/deps-bench: Phase 0 dependency measurements
```

| Crate | Role |
|---|---|
| `reprodiff-core` | `DiffNode` tree, `RootCause`, `ResourceLimits` and `Budget`, `Comparator` and `Dispatcher` traits, `Engine`, filesystem comparison |
| `reprodiff-formats` | tar, zip, ar/deb, gzip/zstd/xz/bzip2, ELF, Mach-O, PE, Wasm, JSON, TOML, text, and binary fallback handlers. `default_engine()` registers all of them |
| `reprodiff-classify` | Attaches root-cause findings and remediation hints, `inspect` for one artifact, `compare_paths` and `compare_and_classify` |
| `reprodiff-report` | Deterministic tree, JSON, Markdown, and SARIF renderers |
| `reprodiff-cli` | `reprodiff diff` and `reprodiff inspect` |
| `fixtures` | Mutation pairs, property tests, license check |

## DiffNode IR

A `DiffNode` has a logical path (`outer!/inner/member` for nested entries), a `NodeKind`, a `DiffStatus` (identical, modified, added, removed, type changed), optional BLAKE3 digests for each side, `MetadataDiff` entries (mtime, uid, gid, mode, entry order, symlink target, and similar), `Finding` values with a `RootCause`, child nodes in deterministic order, and `TruncationWarning` values when a limit stopped the comparison. `DiffNode::causes()` collects distinct causes in a fixed order.

## Data flow

1. The CLI sends both paths to `reprodiff_classify::compare_paths`. The filesystem walk compares types, link targets and Unix mode bits for direct inputs and directory entries.
2. For files, `Engine` computes BLAKE3 digests. If the bytes match, it records any mode difference and skips format dispatch.
3. Otherwise each registered `Comparator` probes the pair. The strongest probe wins, and ties keep registration order. Compression wrappers are registered before archive handlers so a `.tar.gz` is unwrapped first. Text and binary handlers are fallbacks.
4. Archive handlers decompress under the shared `Budget`. The ZIP reader walks central directory records in order. Each archive indexes the positions of right-hand members by name and consumes those positions in order as it walks the left side. The index is used only for lookup. Each changed member retains the nested result from `Dispatcher::compare_nested`, including findings, status and digests. Member metadata is added to this result.
5. `classify` walks the tree and attaches findings. The reporter renders it. The CLI applies `--ignore-noise` and `--fail-on` and chooses the exit code.

## BLAKE3 fast path

Every file payload is hashed with BLAKE3. Directories are hashed as a Merkle tree over entry kind, permission bits, names, symlink targets, and child digests. If both directory digests match, the directory is reported identical without comparing children one by one. Archive members with equal payload bytes skip recursion but still compare metadata. If a handler finds no explanation for a raw byte difference, the engine records a content finding.

Compression handlers decompress both sides and record the BLAKE3 digests of the decompressed payloads on the payload child node. The classifier uses those digests and any decompression warnings to decide whether the wrapper difference is compression noise.

`reprodiff inspect` parses a single ELF, Mach-O, PE, or Wasm file, or an archive or compression wrapper. It recursively inspects archive members and decompressed content with one shared default resource budget, lists up to 100 entries per archive, and never extracts files or follows stored symbolic links.

## Directory traversal and threads

Directory children and directory subtree hashing run in parallel with `rayon`. The result is the same as a sequential walk:

- Names are sorted, and children are always reported in sorted order.
- Each child is first compared in parallel against a private copy of the budget as it stood when the directory started.
- Children are then replayed in sorted order against the real shared budget. A speculative result is reused when the budget it saw equals the sequential budget, or when its entry and decompressed-byte usage fits in the remaining sequential budget and it hit no entry or byte limit. Otherwise that child is compared again sequentially.
- The first error in sorted order is returned.

`fscompare::tests::parallel_directory_walk_matches_sequential_reference` compares the parallel walk with a sequential copy kept in the test module, on 1, 3, and 8 threads, including cases that hit `max_entries` and `max_depth`, and checks that the budget counters match.

One-sided directories (added or removed) are listed sequentially. `RAYON_NUM_THREADS` controls the thread count.

There is no shared mutable state between separate comparisons. Engine statistics use atomics.

## Resource limits and zip bombs

Defaults: `max_depth = 32`, `max_entries = 1_000_000`, `max_uncompressed_bytes = 4 GiB`, `max_compression_ratio = 1000`.

Handlers charge decompressed output to the budget. A zip member whose declared uncompressed size already exceeds the ratio or the remaining byte budget is not inflated. Hitting a limit adds a `TruncationWarning` and marks the node modified. It does not panic. On this host the zip-bomb fixture finishes in about 3 ms with peak RSS at the process baseline, about 12 MiB.

Malformed archives produce diagnostic nodes instead of panics. Property tests mutate inputs drawn from both sides of the fixture catalog and exercise the production comparator and classifier with bounded resource limits.

## Safety rules

- Symbolic links are compared by target text and never followed.
- Archive member names are never extracted to disk, so `../../` names cannot write outside a directory.
- Library crates use `#![forbid(unsafe_code)]`.
- No handler starts an external process.

## Writing a new comparator

Implement `Comparator`:

- `name()` returns a stable handler name.
- `probe(left, right)` returns `Probe::Strong` when the format is recognized, `Probe::Fallback` for generic text or binary handling, or `Probe::No`.
- `compare(ctx, left, right)` returns a `DiffNode`. Use `ctx.dispatcher.compare_nested` to recurse into inner payloads, charge `ctx.budget` before expanding data, and turn limit errors into warnings.

Register it in `reprodiff_formats::comparators()`. Step-by-step instructions are in [`CONTRIBUTING.md`](CONTRIBUTING.md).
