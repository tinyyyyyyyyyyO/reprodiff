//! `reprodiff` command-line interface.
//!
//! ```text
//! reprodiff diff <LEFT> <RIGHT> [--format tree|json|markdown|sarif]
//!                [--ignore-noise[=CAUSES]] [--fail-on CAUSE]...
//!                [--max-depth N] [--max-bytes N]
//! reprodiff inspect <PATH> [--format tree|json]
//! ```
//!
//! Exit codes: 0 no reportable difference, 1 differences found, 2 operational error.

#![forbid(unsafe_code)]

use reprodiff_classify::{
    compare_paths, has_reportable_difference, ignore_causes, inspect, mark_ignored, noise_causes,
};
use reprodiff_core::{Artifact, CompareOptions, ResourceLimits, RootCause, PRODUCT_NAME};
use reprodiff_report::{render, Format};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn help() -> String {
    format!(
        "{PRODUCT_NAME} - compare build artifacts and classify reproducibility differences

USAGE:
    {PRODUCT_NAME} diff <LEFT> <RIGHT> [OPTIONS]
    {PRODUCT_NAME} <LEFT> <RIGHT> [OPTIONS]
    {PRODUCT_NAME} inspect <PATH> [--format tree|json]

COMMANDS:
    diff       Compare two files or directories and report differences with root causes
    inspect    Summarize one artifact and list reproducibility hazards

OPTIONS FOR diff:
    --format <tree|json|markdown|sarif>   Output format (default: tree)
    --ignore-noise[=CAUSES]              Ignore noise causes. Without a value, ignores
                                         timestamp, ordering, metadata, and compression.
                                         With a value, ignores the comma-separated causes.
    --fail-on <CAUSE>                    Exit 1 only if this cause remains (repeatable or
                                         comma-separated). Without it, any remaining
                                         difference exits 1.
    --max-depth <N>                      Maximum nesting depth (default: 32)
    --max-bytes <N>                      Maximum decompressed bytes budget (default: 4 GiB)
    -h, --help                           Print help
    -V, --version                        Print version

CAUSE TOKENS:
    timestamp, ordering, metadata, compression (alias compression-header), path-leak, build-id,
    binary-structure, content

EXIT CODES:
    0   no reportable difference (inputs identical, or only ignored noise remains)
    1   differences found
    2   operational error (missing input, unreadable input, bad arguments)

FORMATS:
    Archives and packages (tar, zip, whl, jar, crate, ar, deb), gzip, zstd, xz,
    and bzip2 wrappers, ELF, Mach-O (including universal binaries), PE,
    WebAssembly, JSON, TOML, text, directories, and a binary fallback.
"
    )
}

struct DiffArgs {
    left: String,
    right: String,
    format: Format,
    ignore: Vec<RootCause>,
    fail_on: Vec<RootCause>,
    limits: ResourceLimits,
}

enum Parsed {
    Help,
    Version,
    Diff(DiffArgs),
    Inspect { path: String, json: bool },
}

fn parse_causes(value: &str) -> Result<Vec<RootCause>, String> {
    let mut out = Vec::new();
    for tok in value.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        match RootCause::parse(tok) {
            Some(c) => {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            None => return Err(format!("unknown cause '{tok}'")),
        }
    }
    if out.is_empty() {
        return Err("no cause given".to_string());
    }
    Ok(out)
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    if args.is_empty() {
        return Err("missing command".to_string());
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Parsed::Help);
    }
    if args.len() == 1 && (args[0] == "-V" || args[0] == "--version") {
        return Ok(Parsed::Version);
    }
    let (cmd, rest) = match args[0].as_str() {
        "diff" => ("diff", &args[1..]),
        "inspect" => ("inspect", &args[1..]),
        _ => ("diff", args),
    };
    if cmd == "inspect" {
        let mut path = None;
        let mut json = false;
        let mut i = 0;
        while i < rest.len() {
            let a = &rest[i];
            if a == "--format" {
                i += 1;
                let v = rest.get(i).ok_or("--format needs a value")?;
                json = match v.as_str() {
                    "json" => true,
                    "tree" => false,
                    other => {
                        return Err(format!(
                            "inspect supports --format tree|json, not '{other}'"
                        ))
                    }
                };
            } else if let Some(v) = a.strip_prefix("--format=") {
                json = match v {
                    "json" => true,
                    "tree" => false,
                    other => {
                        return Err(format!(
                            "inspect supports --format tree|json, not '{other}'"
                        ))
                    }
                };
            } else if a.starts_with('-') && a != "-" {
                return Err(format!("unknown option '{a}'"));
            } else if path.is_none() {
                path = Some(a.clone());
            } else {
                return Err("inspect takes one path".to_string());
            }
            i += 1;
        }
        let path = path.ok_or("inspect needs a path")?;
        return Ok(Parsed::Inspect { path, json });
    }

    let mut positional = Vec::new();
    let mut format = Format::Tree;
    let mut ignore = Vec::new();
    let mut fail_on = Vec::new();
    let mut limits = ResourceLimits::default();
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        match flag {
            "--format" => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        rest.get(i).cloned().ok_or("--format needs a value")?
                    }
                };
                format = Format::parse(&v).ok_or_else(|| format!("unknown format '{v}'"))?;
            }
            "--ignore-noise" => {
                let v = match inline {
                    Some(v) => Some(v),
                    None => {
                        let next = rest.get(i + 1);
                        if let Some(n) = next {
                            if !n.starts_with('-')
                                && RootCause::parse(n.split(',').next().unwrap_or("")).is_some()
                            {
                                i += 1;
                                Some(n.clone())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                };
                let causes = match v {
                    Some(v) => parse_causes(&v)?,
                    None => noise_causes(),
                };
                for c in causes {
                    if !ignore.contains(&c) {
                        ignore.push(c);
                    }
                }
            }
            "--fail-on" => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        rest.get(i).cloned().ok_or("--fail-on needs a cause")?
                    }
                };
                for c in parse_causes(&v)? {
                    if !fail_on.contains(&c) {
                        fail_on.push(c);
                    }
                }
            }
            "--max-depth" => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        rest.get(i).cloned().ok_or("--max-depth needs a value")?
                    }
                };
                limits.max_depth = v
                    .parse()
                    .map_err(|_| format!("invalid --max-depth '{v}'"))?;
            }
            "--max-bytes" => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        rest.get(i).cloned().ok_or("--max-bytes needs a value")?
                    }
                };
                limits.max_uncompressed_bytes = v
                    .parse()
                    .map_err(|_| format!("invalid --max-bytes '{v}'"))?;
            }
            f if f.starts_with('-') && f != "-" => return Err(format!("unknown option '{f}'")),
            _ => positional.push(a.clone()),
        }
        i += 1;
    }
    if positional.len() != 2 {
        return Err(format!("diff needs two paths, got {}", positional.len()));
    }
    Ok(Parsed::Diff(DiffArgs {
        left: positional.remove(0),
        right: positional.remove(0),
        format,
        ignore,
        fail_on,
        limits,
    }))
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    let p = Path::new(path);
    let meta = std::fs::symlink_metadata(p).map_err(|e| format!("{path}: {e}"))?;
    if meta.is_dir() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.file_type().is_symlink() {
        // For inspect, read the link target as text; for file compare the engine
        // handles symlinks via compare_paths.
        return std::fs::read_link(p)
            .map(|t| t.to_string_lossy().into_owned().into_bytes())
            .map_err(|e| format!("{path}: {e}"));
    }
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    std::fs::read(p).map_err(|e| format!("{path}: {e}"))
}

fn run_diff(args: DiffArgs) -> Result<i32, String> {
    let options = CompareOptions {
        limits: args.limits,
    };
    let left_path = Path::new(&args.left);
    let right_path = Path::new(&args.right);
    let left_meta =
        std::fs::symlink_metadata(left_path).map_err(|e| format!("{}: {e}", args.left))?;
    let right_meta =
        std::fs::symlink_metadata(right_path).map_err(|e| format!("{}: {e}", args.right))?;
    let mut node = if left_meta.is_dir() || right_meta.is_dir() {
        compare_paths(left_path, right_path, &options).map_err(|e| e.to_string())?
    } else {
        let left = read_file(&args.left)?;
        let right = read_file(&args.right)?;
        let la = Artifact {
            path: &args.left,
            bytes: &left,
            mode: None,
        };
        let ra = Artifact {
            path: &args.right,
            bytes: &right,
            mode: None,
        };
        reprodiff_classify::compare_and_classify(la, ra, &options).map_err(|e| e.to_string())?
    };
    if !args.ignore.is_empty() {
        let before = node.clone();
        ignore_causes(&mut node, &args.ignore);
        mark_ignored(&before, &mut node);
    }
    let output = render(&node, args.format);
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(output.as_bytes())
        .map_err(|e| format!("stdout: {e}"))?;

    let truncated = {
        let mut t = false;
        node.walk(&mut |n| {
            if !n.warnings.is_empty() {
                t = true;
            }
        });
        t
    };
    let code = if !args.fail_on.is_empty() {
        let causes = node.causes();
        if args.fail_on.iter().any(|c| causes.contains(c)) || truncated {
            1
        } else {
            0
        }
    } else if has_reportable_difference(&node) {
        1
    } else {
        0
    };
    Ok(code)
}

fn json_escape(s: &str) -> String {
    reprodiff_report::json_string(s)
}

fn run_inspect(path: &str, json: bool) -> Result<i32, String> {
    let bytes = read_file(path)?;
    let info = inspect(path, &bytes);
    let mut out = String::new();
    if json {
        out.push_str("{\n");
        out.push_str(&format!("  \"path\": {},\n", json_escape(&info.path)));
        out.push_str(&format!(
            "  \"kind\": {},\n",
            json_escape(info.kind.as_str())
        ));
        out.push_str(&format!("  \"size\": {},\n", info.size));
        out.push_str(&format!("  \"blake3\": {},\n", json_escape(&info.digest)));
        out.push_str("  \"summary\": [");
        let s: Vec<String> = info.summary.iter().map(|x| json_escape(x)).collect();
        out.push_str(&s.join(", "));
        out.push_str("],\n  \"hazards\": [");
        if !info.hazards.is_empty() {
            out.push('\n');
            for (i, h) in info.hazards.iter().enumerate() {
                let comma = if i + 1 == info.hazards.len() { "" } else { "," };
                out.push_str(&format!(
                    "    {{\"id\": {}, \"cause\": {}, \"detail\": {}}}{comma}\n",
                    json_escape(&h.id),
                    h.cause
                        .map(|c| json_escape(c.as_str()))
                        .unwrap_or_else(|| "null".to_string()),
                    json_escape(&h.detail)
                ));
            }
            out.push_str("  ");
        }
        out.push_str("]\n}\n");
    } else {
        out.push_str(&format!("inspect: {}\n", info.path));
        out.push_str(&format!("kind: {}\n", info.kind.as_str()));
        out.push_str(&format!("size: {} bytes\n", info.size));
        out.push_str(&format!("blake3: {}\n", info.digest));
        out.push_str("summary:\n");
        for s in &info.summary {
            out.push_str(&format!("  {s}\n"));
        }
        if info.hazards.is_empty() {
            out.push_str("hazards: none\n");
        } else {
            out.push_str(&format!("hazards: {}\n", info.hazards.len()));
            for h in &info.hazards {
                let cause = h
                    .cause
                    .map(|c| format!(" [{}]", c.as_str()))
                    .unwrap_or_default();
                out.push_str(&format!("  - {}{cause}: {}\n", h.id, h.detail));
                if let Some(c) = h.cause {
                    out.push_str(&format!("    fix: {}\n", c.remediation()));
                }
            }
        }
    }
    print!("{out}");
    Ok(0)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Parsed::Help) => {
            print!("{}", help());
            ExitCode::from(0)
        }
        Ok(Parsed::Version) => {
            println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(0)
        }
        Ok(Parsed::Diff(d)) => match run_diff(d) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("{PRODUCT_NAME}: {e}");
                ExitCode::from(2)
            }
        },
        Ok(Parsed::Inspect { path, json }) => match run_inspect(&path, json) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("{PRODUCT_NAME}: {e}");
                ExitCode::from(2)
            }
        },
        Err(e) => {
            eprintln!("{PRODUCT_NAME}: {e}\n");
            eprint!("{}", help());
            ExitCode::from(2)
        }
    }
}
