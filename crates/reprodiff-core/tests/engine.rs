//! Engine tests: identical-file short circuit, probe selection, directory
//! differences, symlinks, permissions, and resource limits.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use reprodiff_core::{
    compare_bytes, compare_paths, Artifact, Comparator, CompareContext, CompareError,
    CompareOptions, DiffNode, DiffStatus, Engine, LimitKind, MetadataKey, NodeKind, Probe,
    ResourceLimits,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "reprodiff-engine-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct Counting {
    name: &'static str,
    probe: Probe,
    calls: Arc<AtomicU64>,
}

impl Comparator for Counting {
    fn name(&self) -> &'static str {
        self.name
    }
    fn probe(&self, _left: &Artifact<'_>, _right: &Artifact<'_>) -> Probe {
        self.probe
    }
    fn compare(
        &self,
        _ctx: &mut CompareContext<'_>,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let status = if left.bytes == right.bytes {
            DiffStatus::Identical
        } else {
            DiffStatus::Modified
        };
        let mut node = DiffNode::leaf(left.path, NodeKind::Text, status);
        node.findings.push(reprodiff_core::Finding {
            cause: reprodiff_core::RootCause::ContentDiff,
            detail: Some(self.name.to_string()),
        });
        Ok(node)
    }
}

fn artifact<'a>(path: &'a str, bytes: &'a [u8]) -> Artifact<'a> {
    Artifact {
        path,
        bytes,
        mode: None,
    }
}

fn child<'a>(node: &'a DiffNode, suffix: &str) -> &'a DiffNode {
    node.children
        .iter()
        .find(|c| c.path.ends_with(suffix))
        .unwrap_or_else(|| panic!("no child ending in {suffix}: {:#?}", node.children))
}

#[test]
fn identical_bytes_short_circuit_before_comparators() {
    let calls = Arc::new(AtomicU64::new(0));
    let mut engine = Engine::new();
    engine.register(Box::new(Counting {
        name: "strong",
        probe: Probe::Strong,
        calls: calls.clone(),
    }));
    let opts = CompareOptions::default();
    let node = engine
        .compare_bytes(
            artifact("a", b"same payload"),
            artifact("b", b"same payload"),
            &opts,
        )
        .unwrap();
    assert_eq!(node.status, DiffStatus::Identical);
    assert_eq!(node.kind, NodeKind::File);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(node.left_digest, node.right_digest);
    assert!(node.left_digest.is_some());

    let node = engine
        .compare_bytes(artifact("a", b"left"), artifact("b", b"right"), &opts)
        .unwrap();
    assert_eq!(node.status, DiffStatus::Modified);
    assert_eq!(node.kind, NodeKind::Text);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn identical_files_on_disk_short_circuit() {
    let t = TempDir::new("same-files");
    write(t.path(), "l/a.bin", b"\x00\x01payload");
    write(t.path(), "r/a.bin", b"\x00\x01payload");
    let node = compare_paths(
        &t.path().join("l/a.bin"),
        &t.path().join("r/a.bin"),
        &CompareOptions::default(),
    )
    .unwrap();
    assert_eq!(node.status, DiffStatus::Identical);
    assert!(node.is_identical());
    assert!(node.children.is_empty());
}

#[test]
fn strongest_probe_wins_and_ties_keep_registration_order() {
    let first = Arc::new(AtomicU64::new(0));
    let second = Arc::new(AtomicU64::new(0));
    let fallback = Arc::new(AtomicU64::new(0));
    let mut engine = Engine::new();
    engine.register(Box::new(Counting {
        name: "weak-first",
        probe: Probe::Fallback,
        calls: fallback.clone(),
    }));
    engine.register(Box::new(Counting {
        name: "strong-a",
        probe: Probe::Strong,
        calls: first.clone(),
    }));
    engine.register(Box::new(Counting {
        name: "strong-b",
        probe: Probe::Strong,
        calls: second.clone(),
    }));
    assert_eq!(
        engine.comparator_names(),
        vec!["weak-first", "strong-a", "strong-b", "bytes"]
    );
    let node = engine
        .compare_bytes(
            artifact("a", b"1"),
            artifact("b", b"2"),
            &CompareOptions::default(),
        )
        .unwrap();
    assert_eq!(node.findings[0].detail.as_deref(), Some("strong-a"));
    assert_eq!(first.load(Ordering::SeqCst), 1);
    assert_eq!(second.load(Ordering::SeqCst), 0);
    assert_eq!(fallback.load(Ordering::SeqCst), 0);

    let l = artifact("a", b"1");
    let r = artifact("b", b"2");
    assert_eq!(engine.select(&l, &r), Some(1));
}

#[test]
fn byte_fallback_reports_content_and_size() {
    let node = compare_bytes(
        artifact("x", b"abc"),
        artifact("x", b"abcd"),
        &CompareOptions::default(),
    )
    .unwrap();
    assert_eq!(node.status, DiffStatus::Modified);
    assert_eq!(node.kind, NodeKind::Binary);
    assert!(node.metadata.iter().any(|m| m.key == MetadataKey::Size));
    assert_ne!(node.left_digest, node.right_digest);
}

#[test]
fn identical_mode_difference_is_modified() {
    let a = Artifact {
        path: "x",
        bytes: b"same",
        mode: Some(0o100644),
    };
    let b = Artifact {
        path: "x",
        bytes: b"same",
        mode: Some(0o100755),
    };
    let node = compare_bytes(a, b, &CompareOptions::default()).unwrap();
    assert_eq!(node.status, DiffStatus::Modified);
    let mode = node
        .metadata
        .iter()
        .find(|m| m.key == MetadataKey::Mode)
        .unwrap();
    assert_eq!(mode.left.as_deref(), Some("0644"));
    assert_eq!(mode.right.as_deref(), Some("0755"));
}

fn sample_tree(root: &Path) {
    write(root, "same.txt", b"same\n");
    write(root, "changed.txt", b"one\n");
    write(root, "only-left.txt", b"left\n");
    write(root, "sub/nested.txt", b"nested\n");
}

#[test]
fn identical_directories_are_identical() {
    let t = TempDir::new("same-dirs");
    sample_tree(&t.path().join("l"));
    sample_tree(&t.path().join("r"));
    let node = compare_paths(
        &t.path().join("l"),
        &t.path().join("r"),
        &CompareOptions::default(),
    )
    .unwrap();
    assert_eq!(node.kind, NodeKind::Directory);
    assert_eq!(node.status, DiffStatus::Identical);
    assert!(node.is_identical());
    assert!(
        node.children.is_empty(),
        "fast path should not expand children"
    );
    assert_eq!(node.left_digest, node.right_digest);
    assert!(node.left_digest.is_some());
}

#[test]
fn directory_differences_are_reported() {
    let t = TempDir::new("diff-dirs");
    let l = t.path().join("l");
    let r = t.path().join("r");
    sample_tree(&l);
    sample_tree(&r);
    write(&r, "changed.txt", b"two\n");
    fs::remove_file(r.join("only-left.txt")).unwrap();
    write(&r, "only-right.txt", b"right\n");
    write(&r, "sub/nested.txt", b"nested changed\n");

    let node = compare_paths(&l, &r, &CompareOptions::default()).unwrap();
    assert_eq!(node.status, DiffStatus::Modified);
    assert!(!node.is_identical());
    assert_eq!(child(&node, "changed.txt").status, DiffStatus::Modified);
    assert_eq!(child(&node, "only-left.txt").status, DiffStatus::Removed);
    assert_eq!(child(&node, "only-right.txt").status, DiffStatus::Added);
    assert_eq!(child(&node, "same.txt").status, DiffStatus::Identical);
    let sub = child(&node, "/sub");
    assert_eq!(sub.status, DiffStatus::Modified);
    assert_eq!(child(sub, "nested.txt").status, DiffStatus::Modified);

    let paths: Vec<&str> = node.children.iter().map(|c| c.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "children are in deterministic name order");
}

#[test]
fn removed_directory_lists_descendants() {
    let t = TempDir::new("removed-dir");
    write(&t.path().join("l"), "gone/inner.txt", b"x");
    write(&t.path().join("l"), "keep", b"k");
    write(&t.path().join("r"), "keep", b"k");
    let node = compare_paths(
        &t.path().join("l"),
        &t.path().join("r"),
        &CompareOptions::default(),
    )
    .unwrap();
    let gone = child(&node, "gone");
    assert_eq!(gone.status, DiffStatus::Removed);
    assert_eq!(gone.kind, NodeKind::Directory);
    assert_eq!(child(gone, "inner.txt").status, DiffStatus::Removed);
}

#[cfg(unix)]
#[test]
fn permission_difference_is_reported() {
    let t = TempDir::new("modes");
    write(&t.path().join("l"), "run.sh", b"echo hi\n");
    write(&t.path().join("r"), "run.sh", b"echo hi\n");
    set_mode(&t.path().join("l/run.sh"), 0o644);
    set_mode(&t.path().join("r/run.sh"), 0o755);
    let node = compare_paths(
        &t.path().join("l"),
        &t.path().join("r"),
        &CompareOptions::default(),
    )
    .unwrap();
    assert_eq!(node.status, DiffStatus::Modified);
    let f = child(&node, "run.sh");
    assert_eq!(f.status, DiffStatus::Modified);
    let mode = f
        .metadata
        .iter()
        .find(|m| m.key == MetadataKey::Mode)
        .unwrap();
    assert_eq!(mode.left.as_deref(), Some("0644"));
    assert_eq!(mode.right.as_deref(), Some("0755"));
}

#[cfg(unix)]
#[test]
fn symlink_targets_are_compared_without_following() {
    let t = TempDir::new("links");
    let l = t.path().join("l");
    let r = t.path().join("r");
    fs::create_dir_all(&l).unwrap();
    fs::create_dir_all(&r).unwrap();
    std::os::unix::fs::symlink("target-a", l.join("link")).unwrap();
    std::os::unix::fs::symlink("target-b", r.join("link")).unwrap();
    std::os::unix::fs::symlink(".", l.join("loop")).unwrap();
    std::os::unix::fs::symlink(".", r.join("loop")).unwrap();
    std::os::unix::fs::symlink("missing", l.join("dangling")).unwrap();
    std::os::unix::fs::symlink("missing", r.join("dangling")).unwrap();

    let node = compare_paths(&l, &r, &CompareOptions::default()).unwrap();
    assert_eq!(node.status, DiffStatus::Modified);
    let link = child(&node, "link");
    assert_eq!(link.kind, NodeKind::Symlink);
    assert_eq!(link.status, DiffStatus::Modified);
    let target = link
        .metadata
        .iter()
        .find(|m| m.key == MetadataKey::SymlinkTarget)
        .unwrap();
    assert_eq!(target.left.as_deref(), Some("target-a"));
    assert_eq!(target.right.as_deref(), Some("target-b"));
    assert_eq!(child(&node, "loop").status, DiffStatus::Identical);
    assert_eq!(child(&node, "dangling").status, DiffStatus::Identical);
}

#[cfg(unix)]
#[test]
fn file_versus_symlink_is_type_change() {
    let t = TempDir::new("type");
    let l = t.path().join("l");
    let r = t.path().join("r");
    write(&l, "item", b"target-a");
    fs::create_dir_all(&r).unwrap();
    std::os::unix::fs::symlink("target-a", r.join("item")).unwrap();
    let node = compare_paths(&l, &r, &CompareOptions::default()).unwrap();
    assert_eq!(child(&node, "item").status, DiffStatus::TypeChanged);
}

#[test]
fn file_versus_directory_is_type_change() {
    let t = TempDir::new("filedir");
    write(&t.path().join("l"), "item", b"file");
    write(&t.path().join("r"), "item/inside.txt", b"inside");
    let node = compare_paths(
        &t.path().join("l"),
        &t.path().join("r"),
        &CompareOptions::default(),
    )
    .unwrap();
    let item = child(&node, "item");
    assert_eq!(item.status, DiffStatus::TypeChanged);
    assert_eq!(child(item, "inside.txt").status, DiffStatus::Added);
}

#[test]
fn missing_root_is_io_error() {
    let t = TempDir::new("missing");
    write(t.path(), "exists", b"x");
    let err = compare_paths(
        &t.path().join("exists"),
        &t.path().join("nope"),
        &CompareOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err, CompareError::Io { .. }));
}

fn limits(max_depth: u32, max_entries: u64) -> CompareOptions {
    CompareOptions {
        limits: ResourceLimits {
            max_depth,
            max_entries,
            ..ResourceLimits::default()
        },
    }
}

fn warnings(node: &DiffNode) -> Vec<LimitKind> {
    let mut out = Vec::new();
    node.walk(&mut |n| out.extend(n.warnings.iter().map(|w| w.limit)));
    out
}

#[test]
fn depth_limit_truncates_with_warning() {
    let t = TempDir::new("depth");
    write(&t.path().join("l"), "a/b/c.txt", b"left");
    write(&t.path().join("r"), "a/b/c.txt", b"right");
    let node = compare_paths(&t.path().join("l"), &t.path().join("r"), &limits(1, 1_000)).unwrap();
    assert!(warnings(&node).contains(&LimitKind::Depth), "{node:#?}");
    assert!(!node.is_identical());

    let full = compare_paths(&t.path().join("l"), &t.path().join("r"), &limits(8, 1_000)).unwrap();
    assert!(warnings(&full).is_empty());
    assert_eq!(
        child(child(child(&full, "/a"), "/b"), "c.txt").status,
        DiffStatus::Modified
    );
}

#[test]
fn entry_limit_truncates_with_warning() {
    let t = TempDir::new("entries");
    for i in 0..6 {
        write(&t.path().join("l"), &format!("f{i}.txt"), b"left");
        write(&t.path().join("r"), &format!("f{i}.txt"), b"right");
    }
    let node = compare_paths(&t.path().join("l"), &t.path().join("r"), &limits(8, 3)).unwrap();
    assert!(warnings(&node).contains(&LimitKind::Entries), "{node:#?}");
    assert!(!node.is_identical());
}

#[test]
fn entry_limit_applies_to_identical_trees() {
    let t = TempDir::new("entries-same");
    for i in 0..6 {
        write(&t.path().join("l"), &format!("f{i}.txt"), b"same");
        write(&t.path().join("r"), &format!("f{i}.txt"), b"same");
    }
    let node = compare_paths(&t.path().join("l"), &t.path().join("r"), &limits(8, 3)).unwrap();
    assert!(warnings(&node).contains(&LimitKind::Entries), "{node:#?}");
    assert!(!node.is_identical());

    let ok = compare_paths(&t.path().join("l"), &t.path().join("r"), &limits(8, 100)).unwrap();
    assert!(ok.is_identical());
}

#[test]
fn zero_entry_limit_does_not_claim_identical() {
    let node = compare_bytes(artifact("a", b"x"), artifact("b", b"x"), &limits(8, 0)).unwrap();
    assert!(warnings(&node).contains(&LimitKind::Entries));
    assert!(!node.is_identical());
}

#[test]
fn comparison_is_deterministic() {
    let t = TempDir::new("det");
    sample_tree(&t.path().join("l"));
    sample_tree(&t.path().join("r"));
    write(&t.path().join("r"), "changed.txt", b"two\n");
    let a = compare_paths(
        &t.path().join("l"),
        &t.path().join("r"),
        &CompareOptions::default(),
    )
    .unwrap();
    let b = compare_paths(
        &t.path().join("l"),
        &t.path().join("r"),
        &CompareOptions::default(),
    )
    .unwrap();
    assert_eq!(a, b);
}
