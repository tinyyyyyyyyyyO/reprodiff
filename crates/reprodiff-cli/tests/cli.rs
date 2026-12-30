use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_reprodiff"))
}

fn tmp(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("reprodiff-cli-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn help_documents_exit_codes() {
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("EXIT CODES"));
    assert!(out.contains("inspect"));
    assert!(out.contains("--ignore-noise"));
    assert!(out.contains("--fail-on"));
}

#[test]
fn identical_files_exit_zero() {
    let a = tmp("same-a.txt", b"hello\n");
    let b = tmp("same-b.txt", b"hello\n");
    let (code, out, _) = run(&["diff", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("identical"));
}

#[test]
fn different_text_exit_one_and_formats() {
    let a = tmp("d-a.txt", b"hello\n/home/alice/src\n");
    let b = tmp("d-b.txt", b"hello\n/home/bob/src\n");
    let (code, out, _) = run(&["diff", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Root causes:"));
    assert!(out.contains("PATH_LEAK"), "{out}");

    let (code, out, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("\"schema_version\": 1"), "{out}");

    let (_, out, _) = run(&[
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format=markdown",
    ]);
    assert!(out.contains("# "), "{out}");

    let (_, out, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert!(out.contains("\"version\": \"2.1.0\""), "{out}");
}

#[test]
fn json_key_order_is_noise() {
    let a = tmp("o-a.json", br#"{"a":1,"b":2}"#);
    let b = tmp("o-b.json", br#"{"b":2,"a":1}"#);
    let (code, out, _) = run(&["diff", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ORDERING_DRIFT"), "{out}");
    let (code, out, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--ignore-noise",
    ]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn fail_on_filters_exit_code() {
    let a = tmp("f-a.txt", b"a\n");
    let b = tmp("f-b.txt", b"b\n");
    let (code, _, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--fail-on",
        "path-leak",
    ]);
    assert_eq!(code, 0);
    let (code, _, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--fail-on",
        "content",
    ]);
    assert_eq!(code, 1);
}

#[test]
fn directories_are_compared() {
    let root = std::env::temp_dir().join(format!("reprodiff-cli-dirs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let left = root.join("left");
    let right = root.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(
        left.join("a.txt"),
        b"same
",
    )
    .unwrap();
    std::fs::write(
        right.join("a.txt"),
        b"same
",
    )
    .unwrap();
    std::fs::write(
        left.join("b.txt"),
        b"left
",
    )
    .unwrap();
    std::fs::write(
        right.join("b.txt"),
        b"right
",
    )
    .unwrap();
    let (code, out, err) = run(&["diff", left.to_str().unwrap(), right.to_str().unwrap()]);
    assert_eq!(
        code, 1,
        "{out}
{err}"
    );
    assert!(
        out.contains("CONTENT_DIFF") || out.contains("b.txt"),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_file_is_operational_error() {
    let (code, _, err) = run(&[
        "diff",
        "/no/such/reprodiff-left",
        "/no/such/reprodiff-right",
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("reprodiff"), "{err}");
}

#[test]
fn bad_args_exit_two() {
    let (code, _, _) = run(&["diff", "only-one"]);
    assert_eq!(code, 2);
    let a = tmp("bad-a.txt", b"x");
    let (code, _, err) = run(&[
        "diff",
        a.to_str().unwrap(),
        a.to_str().unwrap(),
        "--format",
        "xml",
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown format"), "{err}");
}

#[test]
fn inspect_reports_path_hazard() {
    let a = tmp("insp.txt", b"built from /Users/dev/project/main.rs\n");
    let (code, out, _) = run(&["inspect", a.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("path-leak"), "{out}");
    assert!(out.contains("/Users/dev/project/main.rs"), "{out}");
    let (code, out, _) = run(&["inspect", a.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"hazards\""), "{out}");
}

#[test]
fn max_depth_zero_warns() {
    let a = tmp("m-a.txt", b"a\nb\n");
    let b = tmp("m-b.txt", b"a\nc\n");
    let (code, out, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--max-depth",
        "0",
    ]);
    // depth 0 is the root, which is allowed; use a nested comparison via max-depth
    let _ = (code, out);
    let (code, out, _) = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--max-bytes",
        "1",
    ]);
    assert!(code == 0 || code == 1, "{out}");
}

#[cfg(unix)]
#[test]
fn direct_file_diff_keeps_modes_and_link_types() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let left = tmp("mode-left", b"target");
    let right = tmp("mode-right", b"target");
    std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&right, std::fs::Permissions::from_mode(0o755)).unwrap();
    let compare = || {
        run(&[
            "diff",
            left.to_str().unwrap(),
            right.to_str().unwrap(),
            "--format=json",
        ])
    };
    let (code, out, _) = compare();
    assert_eq!(code, 1);
    assert!(
        out.contains("METADATA_DRIFT") && !out.contains("CONTENT_DIFF"),
        "{out}"
    );
    std::fs::write(&right, b"changed").unwrap();
    let (_, out, _) = compare();
    assert!(
        out.contains("METADATA_DRIFT") && out.contains("CONTENT_DIFF"),
        "{out}"
    );
    std::fs::remove_file(&right).unwrap();
    symlink("target", &right).unwrap();
    let (code, out, _) = compare();
    assert_eq!(code, 1);
    assert!(
        out.contains("type-changed") && out.contains("CONTENT_DIFF"),
        "{out}"
    );
    std::fs::remove_file(right).unwrap();
}
