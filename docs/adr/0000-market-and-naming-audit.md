# ADR 0000: Market and naming audit

- Status: Accepted for Phase 0
- Date: 2026-12-29
- Scope: Pre-flight audit gate for the working title "reprodiff"

## Summary

Live web access was available from this environment on 2026-12-29 (MMT). The checks below were made with read-only HTTP GET requests. Nothing was published, registered, or contacted.

- The name "reprodiff" is unused on crates.io and in Homebrew core. GitHub has no repository named exactly "reprodiff" and no user or organization named "reprodiff", but a repository named "reprodiff-action" exists.
- Of the fallbacks, "artidiff" was clear on every check performed. "bitwhy" and "builddiff" are both taken as GitHub organization names, and "builddiff" is also used as a repository name by several projects, one of which is a build-comparison CLI.
- A recent MIT-licensed Rust CLI, ChidcGithub/DiffEverything, describes itself as "Semantic diff for everything" and already covers archives and executables. It is the closest overlapping project found. Its README does not describe reproducibility root-cause classification.
- Recommendation: keep "reprodiff" as the working title through local development. Before any publication, the human maintainer should re-check the names, because registry state changes and these checks are point-in-time. The name is parameterized so a rename is one command (see "Name parameterization").

## Sources and results

### GitHub topic page

"https://github.com/topics/diff-tool?l=rust" returned HTTP 200. Across its pages (page 3 was empty) it listed: emilien-jegou/oyui, kyle-ssg/kyde, lookbusy1344/triad-merge, aantoniadis/lenz, visorcraft/LinSync, stevenselcuk/json-diff, nathanlrivera/TextCrag, marlontaro/Schemir, PinedaMB/VarLens, reddy-sh/diffyman. Most are GUI or TUI merge and diff viewers. DiffEverything did not appear in the topic listing, so it was located through GitHub search instead.

### "Semantic diff for everything"

GitHub repository search for the exact phrase "Semantic diff for everything" returned one result: ChidcGithub/DiffEverything.

| Field | Value (from the GitHub API and raw README/Cargo.toml) |
|---|---|
| URL | https://github.com/ChidcGithub/DiffEverything |
| Description | "Semantic diff for everything: fast local Rust CLI for text, code, structured data, documents, AI models, archives, disk images and executables." |
| License | MIT |
| Created | 2026-11-27 |
| Last push | 2026-12-29 |
| Stars | 1 |
| Version in README | 2.0.2 |
| MSRV | Rust 1.88 (host here is 1.85.1) |
| crates.io | search for "diff-everything" returned 0 crates |

From its README: it is a single-binary CLI, compares by structure, recursively unpacks ZIP/TAR/CAB/XAR/AR, compares ELF/PE/Mach-O including build-id, and emits ANSI, JSON, Markdown, HTML, or unified diff. It cites diffoscope as a design reference and states that no GPL/LGPL code was copied. Its workspace manifest uses "liblzma", "lzma-rs", and "zstd". The README does not mention reproducibility root causes, SOURCE_DATE_EPOCH, or root-cause classification (zero matches for "root cause", "root-cause", and "SOURCE_DATE_EPOCH"). Whether it is offered as an embeddable library was not verified. The project was not cloned or run, so no performance comparison is claimed.

Implication: a general-purpose semantic diff in Rust already exists and is broad. The distinguishing scope for reprodiff is narrower and specific: reproducibility root-cause tags with remediation hints, "--ignore-noise", single-artifact "inspect" hazard detection, an embeddable MIT OR Apache-2.0 library, and a Rust 1.85-compatible dependency set.

Other Rust projects matching "semantic diff" in GitHub search are mostly domain-specific (JSON/YAML/TOML config diff, code AST diff, Godot scenes). None of the descriptions reviewed advertised reproducibility root-cause classification.

### Name availability

| Name | crates.io API | GitHub repository named exactly this | GitHub user/org at github.com/<name> | Homebrew core |
|---|---|---|---|---|
| reprodiff | 404, "crate reprodiff does not exist" | none; "dnncha/reprodiff-action" exists (JavaScript, MIT, bioinformatics differential-expression comparison, created 2026-12-27, site reprodiff.pages.dev) | 404 | formulae.brew.sh API 404 and raw Formula/r/reprodiff.rb 404 |
| artidiff | 404, does not exist | none (only names containing "ArtiDiffus..."/"ArtiDiffusion") | 404 | 404 on both checks |
| bitwhy | 404, does not exist | "jsonpassion/bitwhy" (HTML) | 200, an organization "bitwhy" with 2 repositories | 404 on both checks |
| builddiff | 404, does not exist | "andriykohut/builddiff" (Python, Jenkins build output), "MvrkyDev/BuildDiff" (JavaScript), "bruhyan/builddiff" (TypeScript), "sebastianerz28/BuildDiff" (C#, cross-platform CLI comparing build environments) | 200, an organization "Builddiff" with 1 repository | 404 on both checks |

Method notes:
- crates.io: "https://crates.io/api/v1/crates/<name>".
- GitHub repositories: "https://api.github.com/search/repositories?q=<name>+in:name", filtered to exact, case-insensitive name matches.
- GitHub accounts: HTTP status of "https://github.com/<name>".
- Homebrew: "https://formulae.brew.sh/api/formula/<name>.json" and "https://raw.githubusercontent.com/Homebrew/homebrew-core/master/Formula/<first letter>/<name>.rb". The known formula "ripgrep" returned 200 on both, which confirms the 404s mean absence.
- The GitHub REST API hit its unauthenticated rate limit for some endpoints (HTTP 403), but every name check above completed through at least one successful source.

Not checked: trademark databases, package registries other than crates.io and Homebrew core (for example PyPI, npm), and domain names.

## Name parameterization

- The product name is stored once, in "crates/reprodiff-core/product-name.txt" so the core package builds independently.
- "crates/reprodiff-core/build.rs" reads that file and exposes it as the compile-time constant "reprodiff_core::PRODUCT_NAME".
- "scripts/rename.sh <new-name>" rewrites "product-name.txt", renames crate directories that start with the old name, and replaces the old name in tracked text files including Cargo manifests. Review the result with "git diff" and "cargo test --workspace".

## Human pre-publication verification items

1. Re-check crates.io, GitHub, and Homebrew for the final name immediately before publishing.
2. Decide whether "dnncha/reprodiff-action" and its "reprodiff.pages.dev" site create confusion worth avoiding; if so, "artidiff" was the only fallback clear on all checks.
3. Check trademarks and other registries not covered here.
