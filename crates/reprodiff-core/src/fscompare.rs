//! Filesystem comparison: directories, regular files, symbolic links,
//! permissions, presence and absence, and the BLAKE3 subtree fast path.
//!
//! Symbolic links are never followed. A link is compared by its target text,
//! so symlink loops cannot cause unbounded traversal.
//!
//! Directory children are traversed in parallel with rayon. Output stays
//! deterministic and identical to a sequential walk: children are always
//! reported in sorted name order, and resource limits are applied by
//! replaying the children in that order (see `compare_dirs`).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;

use crate::engine::{depth_message, digest_bytes, format_mode, truncated, Engine};
use crate::{
    Artifact, Budget, CompareError, DiffNode, DiffStatus, Digest, LimitExceeded, LimitKind,
    MetadataDiff, MetadataKey, NodeKind, TruncationWarning,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FsKind {
    Dir,
    File,
    Symlink,
    Other,
}

impl FsKind {
    fn node_kind(self) -> NodeKind {
        match self {
            FsKind::Dir => NodeKind::Directory,
            FsKind::File => NodeKind::File,
            FsKind::Symlink => NodeKind::Symlink,
            FsKind::Other => NodeKind::File,
        }
    }

    fn tag(self) -> &'static [u8] {
        match self {
            FsKind::Dir => b"dir",
            FsKind::File => b"file",
            FsKind::Symlink => b"symlink",
            FsKind::Other => b"other",
        }
    }
}

struct Entry {
    path: PathBuf,
    kind: FsKind,
    mode: u32,
}

fn io_err(path: &Path, source: std::io::Error) -> CompareError {
    CompareError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn stat(path: &Path) -> Result<Entry, CompareError> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, e))?;
    let ft = meta.file_type();
    let kind = if ft.is_symlink() {
        FsKind::Symlink
    } else if ft.is_dir() {
        FsKind::Dir
    } else if ft.is_file() {
        FsKind::File
    } else {
        FsKind::Other
    };
    Ok(Entry {
        path: path.to_path_buf(),
        kind,
        mode: mode_of(&meta),
    })
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.mode()
}

#[cfg(not(unix))]
fn mode_of(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}

fn read_link_bytes(path: &Path) -> Result<Vec<u8>, CompareError> {
    let target = fs::read_link(path).map_err(|e| io_err(path, e))?;
    Ok(os_bytes(target.as_os_str()))
}

#[cfg(unix)]
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    s.to_string_lossy().as_bytes().to_vec()
}

fn list_names(path: &Path) -> Result<Vec<OsString>, CompareError> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path).map_err(|e| io_err(path, e))? {
        let entry = entry.map_err(|e| io_err(path, e))?;
        names.push(entry.file_name());
    }
    names.sort();
    Ok(names)
}

/// Stats a path, returning None only when it does not exist. Other errors,
/// such as permission denied, are reported instead of treated as absence.
fn stat_if_present(path: &Path) -> Result<Option<Entry>, CompareError> {
    match fs::symlink_metadata(path) {
        Ok(_) => stat(path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(path, e)),
    }
}

fn child_logical(parent: &str, name: &OsString) -> String {
    if parent.ends_with('/') {
        format!("{parent}{}", name.to_string_lossy())
    } else {
        format!("{parent}/{}", name.to_string_lossy())
    }
}

/// Result of hashing a subtree for the identical-subtree fast path.
enum SubtreeHash {
    Digest {
        digest: Digest,
        entries: u64,
    },
    /// A depth limit prevented hashing the whole subtree.
    Incomplete,
}

fn hash_subtree(entry: &Entry, depth: u32, budget: &Budget) -> Result<SubtreeHash, CompareError> {
    if budget.check_depth(depth).is_err() {
        return Ok(SubtreeHash::Incomplete);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(entry.kind.tag());
    hasher.update(&(entry.mode & 0o7777).to_le_bytes());
    let mut entries = 1u64;
    match entry.kind {
        FsKind::File => {
            let bytes = fs::read(&entry.path).map_err(|e| io_err(&entry.path, e))?;
            hasher.update(&digest_bytes(&bytes).0);
        }
        FsKind::Symlink => {
            let target = read_link_bytes(&entry.path)?;
            hasher.update(&(target.len() as u64).to_le_bytes());
            hasher.update(&target);
        }
        FsKind::Other => {}
        FsKind::Dir => {
            let names = list_names(&entry.path)?;
            hasher.update(&(names.len() as u64).to_le_bytes());
            // Children are hashed in parallel; results are combined in the
            // sorted name order, so the digest equals the sequential one.
            let hashed: Vec<Result<SubtreeHash, CompareError>> = names
                .par_iter()
                .map(|name| {
                    let child_path = entry.path.join(name);
                    let child = stat(&child_path)?;
                    hash_subtree(&child, depth + 1, budget)
                })
                .collect();
            for (name, result) in names.iter().zip(hashed) {
                match result? {
                    SubtreeHash::Digest { digest, entries: n } => {
                        let name_bytes = os_bytes(name);
                        hasher.update(&(name_bytes.len() as u64).to_le_bytes());
                        hasher.update(&name_bytes);
                        hasher.update(&digest.0);
                        entries = entries.saturating_add(n);
                    }
                    SubtreeHash::Incomplete => return Ok(SubtreeHash::Incomplete),
                }
            }
        }
    }
    Ok(SubtreeHash::Digest {
        digest: Digest(*hasher.finalize().as_bytes()),
        entries,
    })
}

/// True if no sibling consumed cumulative budget between `b` (directory
/// start) and `a` (just before this child).
fn same_counters(a: &Budget, b: &Budget) -> bool {
    a.entries() == b.entries() && a.uncompressed_bytes() == b.uncompressed_bytes()
}

/// True if this subtree was cut short by a limit that depends on how much
/// earlier siblings consumed (entry count or total decompressed bytes).
fn has_cumulative_warning(node: &DiffNode) -> bool {
    let mut found = false;
    node.walk(&mut |n| {
        if n.warnings
            .iter()
            .any(|w| matches!(w.limit, LimitKind::Entries | LimitKind::UncompressedBytes))
        {
            found = true;
        }
    });
    found
}

/// Compares two filesystem roots.
pub(crate) fn compare_roots(
    engine: &Engine,
    budget: &mut Budget,
    left: &Path,
    right: &Path,
) -> Result<DiffNode, CompareError> {
    let l = stat(left)?;
    let r = stat(right)?;
    let logical = left.display().to_string();
    compare_entries(engine, budget, 0, &logical, Some(&l), Some(&r))
}

fn warn(node: &mut DiffNode, e: LimitExceeded, message: String) {
    node.warnings.push(TruncationWarning {
        limit: e.limit,
        path: node.path.clone(),
        message,
    });
    if node.status == DiffStatus::Identical {
        node.status = DiffStatus::Modified;
    }
}

fn compare_entries(
    engine: &Engine,
    budget: &mut Budget,
    depth: u32,
    logical: &str,
    left: Option<&Entry>,
    right: Option<&Entry>,
) -> Result<DiffNode, CompareError> {
    let kind = left
        .or(right)
        .map(|e| e.kind.node_kind())
        .unwrap_or(NodeKind::File);
    if let Err(e) = budget.check_depth(depth) {
        return Ok(truncated(logical, kind, e, depth_message(depth)));
    }
    if let Err(e) = budget.charge_entry() {
        return Ok(truncated(
            logical,
            kind,
            e,
            "entry limit reached before this path was compared".to_string(),
        ));
    }

    match (left, right) {
        (Some(l), None) => one_sided(budget, depth, logical, l, DiffStatus::Removed),
        (None, Some(r)) => one_sided(budget, depth, logical, r, DiffStatus::Added),
        (Some(l), Some(r)) => compare_present(engine, budget, depth, logical, l, r),
        (None, None) => Ok(DiffNode::leaf(
            logical,
            NodeKind::File,
            DiffStatus::Identical,
        )),
    }
}

fn compare_present(
    engine: &Engine,
    budget: &mut Budget,
    depth: u32,
    logical: &str,
    left: &Entry,
    right: &Entry,
) -> Result<DiffNode, CompareError> {
    if left.kind != right.kind {
        let mut node = DiffNode::leaf(logical, left.kind.node_kind(), DiffStatus::TypeChanged);
        node.metadata.push(MetadataDiff {
            key: MetadataKey::Other("file_type".to_string()),
            left: Some(String::from_utf8_lossy(left.kind.tag()).into_owned()),
            right: Some(String::from_utf8_lossy(right.kind.tag()).into_owned()),
        });
        if (left.mode & 0o7777) != (right.mode & 0o7777) {
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Mode,
                left: Some(format_mode(left.mode)),
                right: Some(format_mode(right.mode)),
            });
        }
        if left.kind == FsKind::Dir {
            attach_children_one_sided(
                budget,
                depth,
                logical,
                left,
                DiffStatus::Removed,
                &mut node,
            )?;
        }
        if right.kind == FsKind::Dir {
            attach_children_one_sided(budget, depth, logical, right, DiffStatus::Added, &mut node)?;
        }
        return Ok(node);
    }

    match left.kind {
        FsKind::Dir => compare_dirs(engine, budget, depth, logical, left, right),
        FsKind::Symlink => compare_symlinks(logical, left, right),
        FsKind::File => compare_files(engine, budget, depth, logical, left, right),
        FsKind::Other => {
            let mut node = DiffNode::leaf(logical, NodeKind::File, DiffStatus::Identical);
            if (left.mode & 0o7777) != (right.mode & 0o7777) {
                node.status = DiffStatus::Modified;
                node.metadata.push(MetadataDiff {
                    key: MetadataKey::Mode,
                    left: Some(format_mode(left.mode)),
                    right: Some(format_mode(right.mode)),
                });
            }
            Ok(node)
        }
    }
}

fn compare_files(
    engine: &Engine,
    budget: &mut Budget,
    depth: u32,
    logical: &str,
    left: &Entry,
    right: &Entry,
) -> Result<DiffNode, CompareError> {
    let lb = fs::read(&left.path).map_err(|e| io_err(&left.path, e))?;
    let rb = fs::read(&right.path).map_err(|e| io_err(&right.path, e))?;
    let node = engine.dispatch(
        budget,
        depth,
        Artifact {
            path: logical,
            bytes: &lb,
            mode: Some(left.mode),
        },
        Artifact {
            path: logical,
            bytes: &rb,
            mode: Some(right.mode),
        },
        false,
    )?;
    Ok(node)
}

fn compare_symlinks(logical: &str, left: &Entry, right: &Entry) -> Result<DiffNode, CompareError> {
    let lt = read_link_bytes(&left.path)?;
    let rt = read_link_bytes(&right.path)?;
    let mut node = DiffNode::leaf(logical, NodeKind::Symlink, DiffStatus::Identical);
    node.left_digest = Some(digest_bytes(&lt));
    node.right_digest = Some(digest_bytes(&rt));
    if lt != rt {
        node.status = DiffStatus::Modified;
        node.metadata.push(MetadataDiff {
            key: MetadataKey::SymlinkTarget,
            left: Some(String::from_utf8_lossy(&lt).into_owned()),
            right: Some(String::from_utf8_lossy(&rt).into_owned()),
        });
    }
    if (left.mode & 0o7777) != (right.mode & 0o7777) {
        node.status = DiffStatus::Modified;
        node.metadata.push(MetadataDiff {
            key: MetadataKey::Mode,
            left: Some(format_mode(left.mode)),
            right: Some(format_mode(right.mode)),
        });
    }
    Ok(node)
}

fn compare_dirs(
    engine: &Engine,
    budget: &mut Budget,
    depth: u32,
    logical: &str,
    left: &Entry,
    right: &Entry,
) -> Result<DiffNode, CompareError> {
    let lh = hash_subtree(left, depth, budget)?;
    let rh = hash_subtree(right, depth, budget)?;
    if let (
        SubtreeHash::Digest {
            digest: ld,
            entries,
        },
        SubtreeHash::Digest { digest: rd, .. },
    ) = (&lh, &rh)
    {
        if ld == rd {
            let mut node = DiffNode::leaf(logical, NodeKind::Directory, DiffStatus::Identical);
            node.left_digest = Some(*ld);
            node.right_digest = Some(*rd);
            // The root entry was already charged. Charge the descendants that
            // the hash verified, so limits still apply to identical trees.
            for _ in 1..*entries {
                if let Err(e) = budget.charge_entry() {
                    warn(
                        &mut node,
                        e,
                        "entry limit reached while verifying an identical directory".to_string(),
                    );
                    break;
                }
            }
            return Ok(node);
        }
    }

    let mut node = DiffNode::leaf(logical, NodeKind::Directory, DiffStatus::Identical);
    if let SubtreeHash::Digest { digest, .. } = lh {
        node.left_digest = Some(digest);
    }
    if let SubtreeHash::Digest { digest, .. } = rh {
        node.right_digest = Some(digest);
    }
    if (left.mode & 0o7777) != (right.mode & 0o7777) {
        node.metadata.push(MetadataDiff {
            key: MetadataKey::Mode,
            left: Some(format_mode(left.mode)),
            right: Some(format_mode(right.mode)),
        });
    }

    let mut names = BTreeSet::new();
    for n in list_names(&left.path)? {
        names.insert(n);
    }
    for n in list_names(&right.path)? {
        names.insert(n);
    }
    let names: Vec<OsString> = names.into_iter().collect();
    let start = budget.clone();
    // Compare children in parallel, each against a private copy of the
    // budget as it stood when this directory started.
    let speculative: Vec<Result<(DiffNode, Budget), CompareError>> = names
        .par_iter()
        .map(|name| {
            let lp = left.path.join(name);
            let rp = right.path.join(name);
            let l = stat_if_present(&lp)?;
            let r = stat_if_present(&rp)?;
            let child_path = child_logical(logical, name);
            let mut local = start.clone();
            let child = compare_entries(
                engine,
                &mut local,
                depth + 1,
                &child_path,
                l.as_ref(),
                r.as_ref(),
            )?;
            Ok((child, local))
        })
        .collect();
    // Replay the children in sorted order against the real shared budget.
    // A speculative result is reused only when the budget it saw matches the
    // sequential budget exactly, or when it consumed no cumulative budget and
    // hit no cumulative limit, in which case the remaining budget cannot
    // change its result. Otherwise the child is compared again sequentially.
    for (name, result) in names.iter().zip(speculative) {
        let (child, local) = result?;
        let used_entries = local.entries() - start.entries();
        let used_bytes = local.uncompressed_bytes() - start.uncompressed_bytes();
        let limits = budget.limits();
        let fits = budget.entries() + used_entries <= limits.max_entries
            && budget.uncompressed_bytes() + used_bytes <= limits.max_uncompressed_bytes;
        let reusable = same_counters(&local, &start) || (fits && !has_cumulative_warning(&child));
        let child = if reusable {
            budget.entries += used_entries;
            budget.uncompressed_bytes += used_bytes;
            child
        } else {
            let lp = left.path.join(name);
            let rp = right.path.join(name);
            let l = stat_if_present(&lp)?;
            let r = stat_if_present(&rp)?;
            let child_path = child_logical(logical, name);
            compare_entries(
                engine,
                budget,
                depth + 1,
                &child_path,
                l.as_ref(),
                r.as_ref(),
            )?
        };
        node.children.push(child);
    }
    if !node.metadata.is_empty()
        || node
            .children
            .iter()
            .any(|c| c.status != DiffStatus::Identical || !c.is_identical())
    {
        node.status = DiffStatus::Modified;
    }
    Ok(node)
}

fn one_sided(
    budget: &mut Budget,
    depth: u32,
    logical: &str,
    entry: &Entry,
    status: DiffStatus,
) -> Result<DiffNode, CompareError> {
    let mut node = DiffNode::leaf(logical, entry.kind.node_kind(), status);
    if entry.kind == FsKind::Symlink {
        let target = read_link_bytes(&entry.path)?;
        let text = Some(String::from_utf8_lossy(&target).into_owned());
        let (l, r) = if status == DiffStatus::Removed {
            (text, None)
        } else {
            (None, text)
        };
        node.metadata.push(MetadataDiff {
            key: MetadataKey::SymlinkTarget,
            left: l,
            right: r,
        });
    }
    if entry.kind == FsKind::Dir {
        attach_children_one_sided(budget, depth, logical, entry, status, &mut node)?;
    }
    Ok(node)
}

fn attach_children_one_sided(
    budget: &mut Budget,
    depth: u32,
    logical: &str,
    dir: &Entry,
    status: DiffStatus,
    node: &mut DiffNode,
) -> Result<(), CompareError> {
    for name in list_names(&dir.path)? {
        let child_path = dir.path.join(&name);
        let child = stat(&child_path)?;
        let child_logical_path = child_logical(logical, &name);
        let child_depth = depth + 1;
        if let Err(e) = budget.check_depth(child_depth) {
            let mut t = truncated(
                &child_logical_path,
                child.kind.node_kind(),
                e,
                depth_message(child_depth),
            );
            t.status = status;
            node.children.push(t);
            continue;
        }
        if let Err(e) = budget.charge_entry() {
            let mut t = truncated(
                &child_logical_path,
                child.kind.node_kind(),
                e,
                "entry limit reached while listing a one-sided directory".to_string(),
            );
            t.status = status;
            node.children.push(t);
            break;
        }
        node.children.push(one_sided(
            budget,
            child_depth,
            &child_logical_path,
            &child,
            status,
        )?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::Engine;
    #[cfg(unix)]
    use crate::{CompareOptions, DiffStatus};
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn parallel_directory_walk_matches_sequential_reference() {
        use crate::{Budget, ResourceLimits};
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "reprodiff-parallel-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&root);
        let left = root.join("left");
        let right = root.join("right");
        // Deterministic pseudo-random generator (xorshift) so the tree is reproducible.
        let mut state = 0x9e37_79b9_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for side in [&left, &right] {
            for d in 0..6 {
                for sub in 0..3 {
                    fs::create_dir_all(side.join(format!("d{d}/s{sub}/deep"))).unwrap();
                }
            }
        }
        let dirs = [
            "".to_string(),
            "d0".into(),
            "d1/s0".into(),
            "d2/s1/deep".into(),
            "d3/s2".into(),
            "d4".into(),
            "d5/s1".into(),
        ];
        for i in 0..240 {
            let dir = &dirs[(next() % dirs.len() as u64) as usize];
            let name = if dir.is_empty() {
                format!("f{i:03}.txt")
            } else {
                format!("{dir}/f{i:03}.txt")
            };
            let body = format!("content {}\n", next() % 7);
            fs::write(left.join(&name), &body).unwrap();
            let roll = next() % 10;
            if roll < 6 {
                fs::write(right.join(&name), &body).unwrap();
            } else if roll < 8 {
                fs::write(right.join(&name), format!("{body}changed\n")).unwrap();
            } else if roll == 8 {
                fs::write(right.join(&name), &body).unwrap();
                #[cfg(unix)]
                fs::set_permissions(right.join(&name), fs::Permissions::from_mode(0o600)).unwrap();
            }
            // roll == 9: removed on the right
        }
        for i in 0..20 {
            fs::write(right.join(format!("d{}/added{i}.txt", i % 6)), b"new").unwrap();
        }
        #[cfg(unix)]
        {
            symlink("f000.txt", left.join("link_a")).unwrap();
            symlink("f001.txt", right.join("link_a")).unwrap();
        }
        fs::create_dir_all(left.join("only_left/inner")).unwrap();
        fs::write(left.join("only_left/inner/x"), b"x").unwrap();
        fs::write(right.join("file_instead_of_dir"), b"f").unwrap();
        fs::create_dir_all(left.join("file_instead_of_dir")).unwrap();
        fs::write(left.join("file_instead_of_dir/y"), b"y").unwrap();

        let engine = Engine::new();
        let limits_cases = [
            ResourceLimits::default(),
            ResourceLimits {
                max_entries: 40,
                ..ResourceLimits::default()
            },
            ResourceLimits {
                max_entries: 150,
                ..ResourceLimits::default()
            },
            ResourceLimits {
                max_depth: 2,
                ..ResourceLimits::default()
            },
        ];
        let pairs = [
            (left.clone(), right.clone()),
            (left.clone(), left.clone()),
            (right.clone(), left.clone()),
            (left.join("only_left"), right.clone()),
        ];
        let mut truncated_cases = 0;
        for limits in limits_cases {
            for (l, r) in &pairs {
                for threads in [1usize, 3, 8] {
                    let pool = rayon::ThreadPoolBuilder::new()
                        .num_threads(threads)
                        .build()
                        .unwrap();
                    let mut par_budget = Budget::new(limits.clone());
                    let par = pool
                        .install(|| super::compare_roots(&engine, &mut par_budget, l, r))
                        .expect("parallel compare");
                    let mut seq_budget = Budget::new(limits.clone());
                    let seq =
                        super::sequential_reference::compare_roots(&engine, &mut seq_budget, l, r)
                            .expect("sequential compare");
                    assert_eq!(par, seq, "threads={threads} limits={limits:?}");
                    let mut cut = false;
                    seq.walk(&mut |n| cut |= !n.warnings.is_empty());
                    if cut {
                        truncated_cases += 1;
                    }
                    assert_eq!(par_budget.entries(), seq_budget.entries());
                    assert_eq!(
                        par_budget.uncompressed_bytes(),
                        seq_budget.uncompressed_bytes()
                    );
                }
            }
        }
        // The tight limits must actually truncate, so the budget replay path
        // is exercised rather than only the unlimited fast case.
        assert!(truncated_cases > 0, "no case hit a resource limit");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn real_filesystem_symlink_loops_do_not_recurse() {
        let root = std::env::temp_dir().join(format!(
            "reprodiff-symlink-loop-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&root);
        let left = root.join("left");
        let right = root.join("right");
        fs::create_dir_all(left.join("dir")).unwrap();
        fs::create_dir_all(right.join("dir")).unwrap();
        fs::write(left.join("dir/real.txt"), b"ok").unwrap();
        fs::write(right.join("dir/real.txt"), b"ok").unwrap();
        symlink("loop_b", left.join("dir/loop_a")).unwrap();
        symlink("loop_a", left.join("dir/loop_b")).unwrap();
        symlink("loop_b", right.join("dir/loop_a")).unwrap();
        symlink("loop_a", right.join("dir/loop_b")).unwrap();
        symlink(".", left.join("dir/self_loop")).unwrap();
        symlink(".", right.join("dir/self_loop")).unwrap();

        let engine = Engine::new();
        let node = engine
            .compare_paths(&left, &right, &CompareOptions::default())
            .expect("compare");
        assert_eq!(node.status, DiffStatus::Identical);
        // Targets differ only if we followed; we compare link text, so loops are fine.
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod sequential_reference {
    //! Sequential copies of the directory walk, kept only in tests, used to
    //! prove that the parallel walk produces identical trees and charges.
    use super::*;

    pub(super) fn hash_subtree(
        entry: &Entry,
        depth: u32,
        budget: &Budget,
    ) -> Result<SubtreeHash, CompareError> {
        if budget.check_depth(depth).is_err() {
            return Ok(SubtreeHash::Incomplete);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(entry.kind.tag());
        hasher.update(&(entry.mode & 0o7777).to_le_bytes());
        let mut entries = 1u64;
        match entry.kind {
            FsKind::File => {
                let bytes = fs::read(&entry.path).map_err(|e| io_err(&entry.path, e))?;
                hasher.update(&digest_bytes(&bytes).0);
            }
            FsKind::Symlink => {
                let target = read_link_bytes(&entry.path)?;
                hasher.update(&(target.len() as u64).to_le_bytes());
                hasher.update(&target);
            }
            FsKind::Other => {}
            FsKind::Dir => {
                let names = list_names(&entry.path)?;
                hasher.update(&(names.len() as u64).to_le_bytes());
                for name in names {
                    let child_path = entry.path.join(&name);
                    let child = stat(&child_path)?;
                    match hash_subtree(&child, depth + 1, budget)? {
                        SubtreeHash::Digest { digest, entries: n } => {
                            let name_bytes = os_bytes(&name);
                            hasher.update(&(name_bytes.len() as u64).to_le_bytes());
                            hasher.update(&name_bytes);
                            hasher.update(&digest.0);
                            entries = entries.saturating_add(n);
                        }
                        SubtreeHash::Incomplete => return Ok(SubtreeHash::Incomplete),
                    }
                }
            }
        }
        Ok(SubtreeHash::Digest {
            digest: Digest(*hasher.finalize().as_bytes()),
            entries,
        })
    }

    fn compare_entries(
        engine: &Engine,
        budget: &mut Budget,
        depth: u32,
        logical: &str,
        left: Option<&Entry>,
        right: Option<&Entry>,
    ) -> Result<DiffNode, CompareError> {
        let kind = left
            .or(right)
            .map(|e| e.kind.node_kind())
            .unwrap_or(NodeKind::File);
        if let Err(e) = budget.check_depth(depth) {
            return Ok(truncated(logical, kind, e, depth_message(depth)));
        }
        if let Err(e) = budget.charge_entry() {
            return Ok(truncated(
                logical,
                kind,
                e,
                "entry limit reached before this path was compared".to_string(),
            ));
        }
        match (left, right) {
            (Some(l), None) => one_sided(budget, depth, logical, l, DiffStatus::Removed),
            (None, Some(r)) => one_sided(budget, depth, logical, r, DiffStatus::Added),
            (Some(l), Some(r)) => compare_present(engine, budget, depth, logical, l, r),
            (None, None) => Ok(DiffNode::leaf(
                logical,
                NodeKind::File,
                DiffStatus::Identical,
            )),
        }
    }

    fn compare_present(
        engine: &Engine,
        budget: &mut Budget,
        depth: u32,
        logical: &str,
        left: &Entry,
        right: &Entry,
    ) -> Result<DiffNode, CompareError> {
        if left.kind != right.kind {
            let mut node = DiffNode::leaf(logical, left.kind.node_kind(), DiffStatus::TypeChanged);
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Other("file_type".to_string()),
                left: Some(String::from_utf8_lossy(left.kind.tag()).into_owned()),
                right: Some(String::from_utf8_lossy(right.kind.tag()).into_owned()),
            });
            if (left.mode & 0o7777) != (right.mode & 0o7777) {
                node.metadata.push(MetadataDiff {
                    key: MetadataKey::Mode,
                    left: Some(format_mode(left.mode)),
                    right: Some(format_mode(right.mode)),
                });
            }
            if left.kind == FsKind::Dir {
                attach_children_one_sided(
                    budget,
                    depth,
                    logical,
                    left,
                    DiffStatus::Removed,
                    &mut node,
                )?;
            }
            if right.kind == FsKind::Dir {
                attach_children_one_sided(
                    budget,
                    depth,
                    logical,
                    right,
                    DiffStatus::Added,
                    &mut node,
                )?;
            }
            return Ok(node);
        }
        match left.kind {
            FsKind::Dir => compare_dirs(engine, budget, depth, logical, left, right),
            FsKind::Symlink => compare_symlinks(logical, left, right),
            FsKind::File => compare_files(engine, budget, depth, logical, left, right),
            FsKind::Other => {
                let mut node = DiffNode::leaf(logical, NodeKind::File, DiffStatus::Identical);
                if (left.mode & 0o7777) != (right.mode & 0o7777) {
                    node.status = DiffStatus::Modified;
                    node.metadata.push(MetadataDiff {
                        key: MetadataKey::Mode,
                        left: Some(format_mode(left.mode)),
                        right: Some(format_mode(right.mode)),
                    });
                }
                Ok(node)
            }
        }
    }

    fn compare_dirs(
        engine: &Engine,
        budget: &mut Budget,
        depth: u32,
        logical: &str,
        left: &Entry,
        right: &Entry,
    ) -> Result<DiffNode, CompareError> {
        let lh = hash_subtree(left, depth, budget)?;
        let rh = hash_subtree(right, depth, budget)?;
        if let (
            SubtreeHash::Digest {
                digest: ld,
                entries,
            },
            SubtreeHash::Digest { digest: rd, .. },
        ) = (&lh, &rh)
        {
            if ld == rd {
                let mut node = DiffNode::leaf(logical, NodeKind::Directory, DiffStatus::Identical);
                node.left_digest = Some(*ld);
                node.right_digest = Some(*rd);
                for _ in 1..*entries {
                    if let Err(e) = budget.charge_entry() {
                        warn(
                            &mut node,
                            e,
                            "entry limit reached while verifying an identical directory"
                                .to_string(),
                        );
                        break;
                    }
                }
                return Ok(node);
            }
        }
        let mut node = DiffNode::leaf(logical, NodeKind::Directory, DiffStatus::Identical);
        if let SubtreeHash::Digest { digest, .. } = lh {
            node.left_digest = Some(digest);
        }
        if let SubtreeHash::Digest { digest, .. } = rh {
            node.right_digest = Some(digest);
        }
        if (left.mode & 0o7777) != (right.mode & 0o7777) {
            node.metadata.push(MetadataDiff {
                key: MetadataKey::Mode,
                left: Some(format_mode(left.mode)),
                right: Some(format_mode(right.mode)),
            });
        }
        let mut names = BTreeSet::new();
        for n in list_names(&left.path)? {
            names.insert(n);
        }
        for n in list_names(&right.path)? {
            names.insert(n);
        }
        for name in names {
            let lp = left.path.join(&name);
            let rp = right.path.join(&name);
            let l = stat_if_present(&lp)?;
            let r = stat_if_present(&rp)?;
            let child_path = child_logical(logical, &name);
            let child = compare_entries(
                engine,
                budget,
                depth + 1,
                &child_path,
                l.as_ref(),
                r.as_ref(),
            )?;
            node.children.push(child);
        }
        if !node.metadata.is_empty()
            || node
                .children
                .iter()
                .any(|c| c.status != DiffStatus::Identical || !c.is_identical())
        {
            node.status = DiffStatus::Modified;
        }
        Ok(node)
    }

    pub(super) fn compare_roots(
        engine: &Engine,
        budget: &mut Budget,
        left: &Path,
        right: &Path,
    ) -> Result<DiffNode, CompareError> {
        let l = stat(left)?;
        let r = stat(right)?;
        let logical = left.display().to_string();
        compare_entries(engine, budget, 0, &logical, Some(&l), Some(&r))
    }
}
