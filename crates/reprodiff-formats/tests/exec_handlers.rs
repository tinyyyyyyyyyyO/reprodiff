#[path = "exec_fixtures.rs"]
mod fixtures;

use fixtures::*;
use reprodiff_core::{Artifact, CompareOptions, DiffStatus, NodeKind, ResourceLimits, RootCause};
use reprodiff_formats::{detect_kind, LocalDispatcher};

fn cmp(path: &str, a: &[u8], b: &[u8]) -> reprodiff_core::DiffNode {
    LocalDispatcher::new()
        .compare_bytes(
            Artifact {
                path,
                bytes: a,
                mode: None,
            },
            Artifact {
                path,
                bytes: b,
                mode: None,
            },
            &CompareOptions::default(),
        )
        .unwrap()
}

fn causes(n: &reprodiff_core::DiffNode) -> Vec<RootCause> {
    n.causes()
}

#[test]
fn detects_formats() {
    assert_eq!(
        detect_kind(&elf_with(b"\x90", &[], None), "a"),
        NodeKind::Elf
    );
    assert_eq!(
        detect_kind(&macho64(None, b"\x90", &[]), "a"),
        NodeKind::MachO
    );
    assert_eq!(detect_kind(&pe64(b"\x90", 0), "a"), NodeKind::Pe);
    assert_eq!(detect_kind(&wasm("f", &[], None), "a"), NodeKind::Wasm);
    assert_eq!(detect_kind(b"{\"a\": 1}", "a"), NodeKind::Json);
    assert_eq!(detect_kind(b"a = 1\n", "a.toml"), NodeKind::Toml);
    assert_eq!(detect_kind(b"hello\n", "a"), NodeKind::Text);
    assert_eq!(detect_kind(b"\x00\xff", "a"), NodeKind::Binary);
    // Java class files share CAFEBABE but are not Mach-O.
    assert_ne!(
        detect_kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x34", "a"),
        NodeKind::MachO
    );
}

#[test]
fn elf_identical_and_build_id() {
    let a = elf_with(b"\x90\x90", &[("main", 4)], Some(&[1, 2, 3, 4]));
    let n = cmp("a.elf", &a, &a);
    assert_eq!(n.status, DiffStatus::Identical);
    // Identical-byte fast path may report File; structural kind is set when bytes differ.
    assert!(
        matches!(n.kind, NodeKind::Elf | NodeKind::File),
        "{:?}",
        n.kind
    );

    let b = elf_with(b"\x90\x90", &[("main", 4)], Some(&[9, 9, 9, 9]));
    let n = cmp("a.elf", &a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
    assert!(causes(&n).contains(&RootCause::BuildIdOrUuidDiff), "{n:#?}");
    assert!(!causes(&n).contains(&RootCause::ContentDiff), "{n:#?}");
}

#[test]
fn elf_symbol_and_section_changes() {
    let a = elf_with(b"\x90", &[("main", 4)], None);
    let b = elf_with(b"\x90", &[("main", 4), ("extra", 8)], None);
    let n = cmp("a.elf", &a, &b);
    assert!(
        causes(&n).contains(&RootCause::BinaryStructureDiff),
        "{n:#?}"
    );
    let mut paths = Vec::new();
    n.walk(&mut |x| paths.push(x.path.clone()));
    assert!(
        paths.iter().any(|p| p.contains("symbols/extra")),
        "{paths:?}"
    );

    let c = elf_with(b"\x90\xcc", &[("main", 4)], None);
    let n = cmp("a.elf", &a, &c);
    assert!(
        causes(&n).contains(&RootCause::BinaryStructureDiff),
        "{n:#?}"
    );
    assert!(causes(&n).contains(&RootCause::ContentDiff), "{n:#?}");
}

#[test]
fn elf_path_leak() {
    let a = elf_with(b"/home/alice/build/src/main.rs\0", &[], None);
    let b = elf_with(b"/home/bob/build/src/main.rs\0", &[], None);
    let n = cmp("a.elf", &a, &b);
    assert!(causes(&n).contains(&RootCause::PathLeak), "{n:#?}");
    let mut detail = String::new();
    n.walk(&mut |x| {
        for f in &x.findings {
            if f.cause == RootCause::PathLeak {
                detail = f.detail.clone().unwrap_or_default();
            }
        }
    });
    assert!(detail.contains("/home/alice/build/src/main.rs"), "{detail}");
}

#[test]
fn elf_malformed_does_not_panic() {
    let bad = b"\x7fELF\x02\x01\x01truncated";
    let n = cmp("bad", bad, b"\x7fELFother");
    assert_eq!(n.kind, NodeKind::Elf);
    assert_eq!(n.status, DiffStatus::Modified);
    for len in 0..bad.len() {
        let _ = cmp("p", &bad[..len], bad);
    }
}

#[test]
fn macho_uuid_and_symbols() {
    let a = macho64(Some([1; 16]), b"\x90\x90", &["_main"]);
    let same = cmp("a.macho", &a, &a);
    assert_eq!(same.status, DiffStatus::Identical, "{same:#?}");
    assert!(
        matches!(same.kind, NodeKind::MachO | NodeKind::File),
        "{:?}",
        same.kind
    );

    let b = macho64(Some([2; 16]), b"\x90\x90", &["_main"]);
    let n = cmp("a.macho", &a, &b);
    assert!(causes(&n).contains(&RootCause::BuildIdOrUuidDiff), "{n:#?}");

    let c = macho64(Some([1; 16]), b"\x90\x90", &["_main", "_extra"]);
    let n = cmp("a.macho", &a, &c);
    assert!(
        causes(&n).contains(&RootCause::BinaryStructureDiff),
        "{n:#?}"
    );
}

#[test]
fn macho_universal() {
    let x = macho64(Some([1; 16]), b"\x90", &["_main"]);
    let y = macho64(Some([2; 16]), b"\x90", &["_main"]);
    let fa = fat(&[(0x0100_0007, x.clone())]);
    let fb = fat(&[(0x0100_0007, y)]);
    assert_eq!(detect_kind(&fa, "u"), NodeKind::MachO);
    let n = cmp("u", &fa, &fa);
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    let n = cmp("u", &fa, &fb);
    assert!(causes(&n).contains(&RootCause::BuildIdOrUuidDiff), "{n:#?}");
    assert!(
        n.children.iter().any(|c| c.path.contains("!/arch/")),
        "{n:#?}"
    );

    let broken = b"\xca\xfe\xba\xbe\x00\x00\x00\x02\x00";
    let n = cmp("u", broken, &fa);
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn pe_sections_and_timestamp() {
    let a = pe64(b"\x90\x90\x90", 0);
    let n = cmp("a.exe", &a, &a);
    assert_eq!(n.status, DiffStatus::Identical, "{n:#?}");
    assert!(
        matches!(n.kind, NodeKind::Pe | NodeKind::File),
        "{:?}",
        n.kind
    );
    let b = pe64(b"\x90\x90\xcc", 0);
    let n = cmp("a.exe", &a, &b);
    assert_eq!(n.status, DiffStatus::Modified);
    assert!(
        causes(&n).contains(&RootCause::BinaryStructureDiff),
        "{n:#?}"
    );
    let t = pe64(b"\x90\x90\x90", 12345);
    let n = cmp("a.exe", &a, &t);
    assert_eq!(n.status, DiffStatus::Modified, "{n:#?}");
}

#[test]
fn pe_malformed() {
    let mut bad = pe64(b"\x90", 0);
    bad.truncate(0x50);
    let n = cmp("a.exe", &bad, &pe64(b"\x90", 0));
    assert_eq!(n.kind, NodeKind::Pe);
}

#[test]
fn wasm_exports_and_custom() {
    let a = wasm("run", &[], Some(("note", b"/workspace/a/src")));
    let n = cmp("m.wasm", &a, &a);
    assert_eq!(n.status, DiffStatus::Identical);
    assert!(
        matches!(n.kind, NodeKind::Wasm | NodeKind::File),
        "{:?}",
        n.kind
    );
    let b = wasm("start", &[], Some(("note", b"/workspace/a/src")));
    let n = cmp("m.wasm", &a, &b);
    assert!(
        causes(&n).contains(&RootCause::BinaryStructureDiff),
        "{n:#?}"
    );
    let c = wasm("run", &[], Some(("note", b"/workspace/b/src")));
    let n = cmp("m.wasm", &a, &c);
    assert!(causes(&n).contains(&RootCause::PathLeak), "{n:#?}");
}

#[test]
fn wasm_malformed() {
    let bad = b"\0asm\x01\0\0\0\x01\xff";
    let n = cmp("m.wasm", bad, &wasm("run", &[], None));
    assert_eq!(n.kind, NodeKind::Wasm);
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn json_structural() {
    let n = cmp(
        "a.json",
        br#"{"a": 1, "b": [1, 2]}"#,
        br#"{ "b": [1, 2], "a": 1 }"#,
    );
    assert_eq!(n.kind, NodeKind::Json);
    assert_eq!(n.status, DiffStatus::Modified);
    assert_eq!(causes(&n), vec![RootCause::OrderingDrift], "{n:#?}");

    let n = cmp("a.json", br#"{"a": 1}"#, br#"{"a": 2}"#);
    assert!(causes(&n).contains(&RootCause::ContentDiff), "{n:#?}");
    assert!(n.children.iter().any(|c| c.path == "a.json!/$.a"), "{n:#?}");

    let n = cmp("a.json", br#"{"a": 1}"#, br#"{"a": 1}"#);
    assert_eq!(n.status, DiffStatus::Identical);
}

#[test]
fn invalid_json_falls_back_to_text() {
    let n = cmp("a.json", b"{\"a\": }", b"{\"a\": 1}");
    assert_eq!(n.kind, NodeKind::Text, "{n:#?}");
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn toml_structural() {
    let n = cmp("a.toml", b"b = 2\na = 1\n", b"a = 1\nb = 2\n");
    assert_eq!(n.kind, NodeKind::Toml, "{n:#?}");
    assert_eq!(causes(&n), vec![RootCause::OrderingDrift], "{n:#?}");
    let n = cmp("a.toml", b"a = 1\n", b"a = 2\n");
    assert!(causes(&n).contains(&RootCause::ContentDiff), "{n:#?}");
    let n = cmp("a.toml", b"a = [\n", b"a = 1\n");
    assert_eq!(n.status, DiffStatus::Modified);
}

#[test]
fn text_and_binary() {
    let n = cmp("a.txt", b"one\ntwo\n", b"one\nthree\n");
    assert_eq!(n.kind, NodeKind::Text);
    assert_eq!(n.children.len(), 1);
    let n = cmp("a.bin", b"\x00abc", b"\x00abd");
    assert_eq!(n.kind, NodeKind::Binary);
    assert!(n.children[0].path.contains("offset/3"), "{n:#?}");
}

#[test]
fn type_change() {
    let n = cmp("x", &elf_with(b"\x90", &[], None), b"hello\n");
    assert_eq!(n.status, DiffStatus::TypeChanged, "{n:#?}");
}

#[test]
fn budget_entries() {
    let a = elf_with(b"\x90", &[("main", 4)], None);
    let b = elf_with(b"\x90", &[("main", 4), ("extra", 8)], None);
    let n = LocalDispatcher::new()
        .compare_with_limits(
            Artifact {
                path: "a",
                bytes: &a,
                mode: None,
            },
            Artifact {
                path: "a",
                bytes: &b,
                mode: None,
            },
            ResourceLimits {
                max_entries: 0,
                ..ResourceLimits::default()
            },
        )
        .unwrap();
    assert!(!n.warnings.is_empty(), "{n:#?}");
}

#[test]
fn dispatcher_selection() {
    let d = LocalDispatcher::new();
    let e = elf_with(b"\x90", &[], None);
    let a = Artifact {
        path: "a",
        bytes: &e,
        mode: None,
    };
    assert_eq!(d.select(&a, &a), Some("elf"));
    let t = Artifact {
        path: "t",
        bytes: b"hi\n",
        mode: None,
    };
    assert_eq!(d.select(&t, &t), Some("text"));
    let b = Artifact {
        path: "b",
        bytes: b"\x00\x01",
        mode: None,
    };
    assert_eq!(d.select(&b, &b), Some("binary"));
}

#[test]
fn truncated_inputs_do_not_panic() {
    let samples = [
        elf_with(b"abc", &[("s", 1)], Some(&[1; 8])),
        macho64(Some([3; 16]), b"abc", &["_s"]),
        fat(&[(7, macho64(None, b"x", &[]))]),
        pe64(b"abc", 7),
        wasm("e", &[], Some(("producers", b"x"))),
        b"{\"a\": [1, 2, {\"b\": null}]}".to_vec(),
        b"a = [1, 2]\n[t]\nb = 'c'\n".to_vec(),
    ];
    for s in &samples {
        for len in 0..=s.len() {
            let _ = cmp("p", &s[..len], s);
            let mut m = s.clone();
            if len < m.len() {
                m[len] ^= 0xff;
            }
            let _ = cmp("p", &m, s);
        }
    }
}
