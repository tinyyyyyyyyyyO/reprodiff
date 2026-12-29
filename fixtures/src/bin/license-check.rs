//! License gate: checks every package in the workspace dependency graph
//! against the ADR 0001 allow-list.
//!
//! Usage: license-check [--metadata FILE]
//!
//! Without `--metadata`, runs
//! `cargo metadata --format-version 1 --locked --all-features`
//! (cargo is the build tool, not an artifact parser). With `--metadata`,
//! reads previously saved `cargo metadata` JSON, so the check also works
//! offline from a file. Exit status 1 if any package fails.

use reprodiff_fixtures::license::audit_metadata;
use std::process::Command;

fn main() {
    let mut metadata_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--metadata" => metadata_file = args.next(),
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    let json = match metadata_file {
        Some(f) => std::fs::read_to_string(&f).unwrap_or_else(|e| {
            eprintln!("cannot read {f}: {e}");
            std::process::exit(2);
        }),
        None => {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let root = reprodiff_fixtures::fixtures_dir()
                .parent()
                .expect("workspace root")
                .to_path_buf();
            let out = Command::new(cargo)
                .current_dir(root)
                .args([
                    "metadata",
                    "--format-version",
                    "1",
                    "--locked",
                    "--all-features",
                ])
                .output()
                .unwrap_or_else(|e| {
                    eprintln!("cannot run cargo metadata: {e}");
                    std::process::exit(2);
                });
            if !out.status.success() {
                eprintln!(
                    "cargo metadata failed:\n{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                std::process::exit(2);
            }
            String::from_utf8(out.stdout).expect("cargo metadata is UTF-8")
        }
    };
    let Some(packages) = audit_metadata(&json) else {
        eprintln!("cannot parse cargo metadata JSON");
        std::process::exit(2);
    };
    let mut failed = 0;
    for p in &packages {
        let verdict = if p.allowed { "ok  " } else { "FAIL" };
        if !p.allowed {
            failed += 1;
        }
        println!(
            "{verdict} {:<28} {:<14} {}{}",
            p.name,
            p.version,
            p.license.as_deref().unwrap_or("<no license field>"),
            if p.workspace_member {
                " (workspace)"
            } else {
                ""
            }
        );
    }
    println!(
        "license-check: {} packages, {} failed (allow-list from ADR 0001)",
        packages.len(),
        failed
    );
    if failed > 0 {
        std::process::exit(1);
    }
}
