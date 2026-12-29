# Maintainer handover

Plain-English guide for the human owner of this local repository.

## What you have

A local Git repo at `/workspace/reprodiff` (working title **reprodiff**). Dual license MIT OR Apache-2.0. Nothing has been pushed or published.

Phase 0 audited the name and dependency licenses. Phase 1 built the engine, format handlers, classifier, CLI, and fixtures. Bot 3’s executable/text handlers were merged into the same `reprodiff-formats` crate as the archive handlers.

## How to verify today

```bash
export PATH="/home/box/.local/rust-1.85.1/bin:$PATH"
cd /workspace/reprodiff
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p reprodiff-cli --release
./target/release/reprodiff diff fixtures/pairs/timestamp-drift-nested-tar-gz/left fixtures/pairs/timestamp-drift-nested-tar-gz/right
```

Sample outputs already generated: `samples/`.

## Design choices worth knowing

1. **Strongest-probe dispatcher** — handlers vote Strong/Fallback/No; Engine picks the strongest, ties keep registration order; byte fallback is always last.
2. **Classification is a separate pass** — handlers attach structure; `reprodiff-classify` maps metadata and gaps to `RootCause`.
3. **Zip bomb defense** — declared uncompressed size is checked *before* inflate. Under ADR defaults the old path could still allocate ~ratio×compressed (~954 MiB); the precheck stops in ~1 ms with ~8 MiB process RSS on this host.
4. **Symlinks are never followed** — compared by target text. Fixture directory loops use `*.symlink` placeholders for git-friendliness; `fscompare` unit tests create real loops in `/tmp`.
5. **AI-assisted engineering** — this tree was built by coordinated local bots. Treat commit messages and ADRs as the source of truth for decisions; re-read code before publishing.

## Known edge cases

- Nested gzip of timestamp-changed tar also reports `COMPRESSION_HEADER_DIFF` on outer compressed size — expected side effect of inner tar header growth.
- ELF path-leak pairs also surface `BINARY_STRUCTURE_DIFF` / `CONTENT_DIFF` because DWARF and build-id bytes change; fixture checks require expected causes ⊆ actual causes.
- `cargo-deny` is not installed here; `fixtures` provides an in-tree `license-check` binary aligned with `deny.toml`.

## Pre-publication checklist

- [ ] Re-check crates.io / Homebrew / GitHub name availability.
- [ ] Run CI on macOS and Windows (workflow drafted in `.github/workflows/ci.yml`).
- [ ] Decide whether to rename via `scripts/rename.sh` (`artidiff` was the cleanest Phase 0 fallback).
- [ ] Remove or trim internal notes you do not want public.
- [ ] Tag only after you are satisfied with the audit.
