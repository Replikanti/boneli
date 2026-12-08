//! The sealed dependency layers (ADR-042, D6): where they lie, which paths
//! they mount and which live pods mount them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use boneli_app::{LayerRef, RelativePath, TreePath, overlapping_paths};
use boneli_private_dir::remove_tree;

use crate::tree::Workspace;

/// A directory of a sealed layer, as a pod mounts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dependency {
    /// The directory on the host.
    pub source: PathBuf,
    /// Where it is mounted, relative to the workspace.
    pub path: RelativePath,
}

#[derive(Debug)]
struct Layer {
    dir: PathBuf,
    paths: Vec<RelativePath>,
    /// Its disk charge as its seal counted it (ADR-064).
    charge: u64,
    /// The live pods that mount it.
    mounts: usize,
}

#[derive(Debug)]
struct State {
    /// The number of the next layer, starting at 1; never reused.
    next: u64,
    layers: BTreeMap<LayerRef, Layer>,
}

/// Every sealed layer of one adapter.
#[derive(Debug)]
pub(crate) struct Layers {
    root: PathBuf,
    state: Mutex<State>,
}

impl Layers {
    /// The layers below `root`, a directory of the adapter's own.
    pub(crate) fn new(root: PathBuf) -> Layers {
        Layers {
            root,
            state: Mutex::new(State {
                next: 1,
                layers: BTreeMap::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A handle never issued before, and the directory its layer will lie
    /// in, which does not exist yet.
    pub(crate) fn reserve(&self) -> (LayerRef, PathBuf) {
        let mut state = self.state();
        let n = state.next;
        state.next = n.saturating_add(1);
        (
            LayerRef::new(format!("layer-{n}")),
            self.root.join(n.to_string()),
        )
    }

    /// Records the layer sealed into `dir`, with the disk charge its seal
    /// counted.
    pub(crate) fn add(&self, layer: LayerRef, dir: PathBuf, paths: Vec<RelativePath>, charge: u64) {
        self.state().layers.insert(
            layer,
            Layer {
                dir,
                paths,
                charge,
                mounts: 0,
            },
        );
    }

    /// The disk charge of a live layer; `None` once it is released, and
    /// for one never sealed.
    pub(crate) fn charge(&self, layer: &LayerRef) -> Option<u64> {
        self.state().layers.get(layer).map(|known| known.charge)
    }

    /// The directories of `layers`, in that order, each layer counted as
    /// mounted by one more pod until [`Layers::unmount`]. An unknown or
    /// released one refuses all, and then none is counted.
    pub(crate) fn mount(&self, layers: &[LayerRef]) -> Result<Vec<Dependency>, String> {
        let mut state = self.state();
        if let Some(unknown) = layers.iter().find(|l| !state.layers.contains_key(l)) {
            return Err(format!(
                "the layer {:?} is unknown or released",
                unknown.as_str()
            ));
        }
        let mut dependencies = Vec::new();
        for layer in layers {
            if let Some(known) = state.layers.get_mut(layer) {
                known.mounts += 1;
                dependencies.extend(known.paths.iter().map(|path| Dependency {
                    source: known.dir.join(path.as_str()),
                    path: path.clone(),
                }));
            }
        }
        Ok(dependencies)
    }

    /// Ends a [`Layers::mount`] of the same layers.
    pub(crate) fn unmount(&self, layers: &[LayerRef]) {
        let mut state = self.state();
        for layer in layers {
            if let Some(known) = state.layers.get_mut(layer) {
                known.mounts = known.mounts.saturating_sub(1);
            }
        }
    }

    /// Removes a layer no live pod mounts. Its handle is unknown from here
    /// on, also where its files could not be removed.
    pub(crate) fn release(&self, layer: &LayerRef) -> Result<(), String> {
        let dir = {
            let mut state = self.state();
            match state.layers.get(layer) {
                None => {
                    return Err(format!(
                        "the layer {:?} is unknown or released",
                        layer.as_str()
                    ));
                }
                Some(known) if known.mounts > 0 => {
                    return Err(format!(
                        "the layer {:?} is mounted by {} live sandboxes",
                        layer.as_str(),
                        known.mounts
                    ));
                }
                Some(_) => state.layers.remove(layer).map(|known| known.dir),
            }
        };
        match dir {
            Some(dir) => remove(&dir),
            None => Ok(()),
        }
    }
}

/// Removes a layer's directory or a partial one, whatever its depth: the
/// copier admits trees deeper than the soft descriptor limit (D6).
pub(crate) fn remove(dir: &Path) -> Result<(), String> {
    remove_tree(dir)
        .map(|_| ())
        .map_err(|e| format!("remove {}: {e}", dir.display()))
}

/// Why `dependencies` cannot be mounted over `workspace`: two that overlap
/// (m15), or one at, above or beneath an entry (m14). A mount above an
/// entry would hide a tracked file, the export would skip it, and the diff
/// would delete it; at or beneath one there is no directory to mount on.
pub(crate) fn conflict(dependencies: &[Dependency], workspace: &Workspace) -> Option<String> {
    let paths: Vec<RelativePath> = dependencies.iter().map(|d| d.path.clone()).collect();
    if let Some((a, b)) = overlapping_paths(&paths) {
        return Some(format!(
            "the dependency paths {:?} and {:?} overlap",
            a.as_str(),
            b.as_str()
        ));
    }
    let mounts: Vec<&[u8]> = paths.iter().map(|p| p.as_str().as_bytes()).collect();
    for (entry, _, _) in workspace.iter() {
        let entry = entry.as_bytes();
        if let Some(mount) = mounts
            .iter()
            .find(|m| entry == **m || beneath(entry, m) || beneath(m, entry))
        {
            return Some(format!(
                "the dependency path \"{}\" overlaps the workspace entry \"{}\": the mount would \
                 hide it",
                mount.escape_ascii(),
                entry.escape_ascii()
            ));
        }
    }
    None
}

/// Whether `inner` lies strictly beneath `outer`.
fn beneath(inner: &[u8], outer: &[u8]) -> bool {
    inner
        .strip_prefix(outer)
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

/// The inodes a workspace takes with these mount points: its nodes, the
/// directories the mount points add, and the root (ADR-042, D2).
pub(crate) fn inodes(dependencies: &[Dependency], workspace: &Workspace) -> u64 {
    let mut added: Vec<Vec<u8>> = Vec::new();
    for dependency in dependencies {
        let path = dependency.path.as_str().as_bytes();
        let ends = path
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'/')
            .map(|(k, _)| k)
            .chain([path.len()]);
        for end in ends {
            let dir = path[..end].to_vec();
            let implied = workspace
                .iter()
                .any(|(entry, _, _)| beneath(entry.as_bytes(), &dir));
            if !implied && !added.contains(&dir) {
                added.push(dir);
            }
        }
    }
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    count(workspace.nodes())
        .saturating_add(count(added.len()))
        .saturating_add(1)
}

/// The mount points `materialize` makes next to the workspace's entries.
pub(crate) fn mount_points(dependencies: &[Dependency]) -> Vec<TreePath> {
    dependencies
        .iter()
        .map(|d| TreePath::from(&d.path))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_workspace::Kind;

    fn path(text: &str) -> RelativePath {
        RelativePath::parse(text).expect("a valid path")
    }

    fn dependency(text: &str) -> Dependency {
        Dependency {
            source: PathBuf::from("/layers/1").join(text),
            path: path(text),
        }
    }

    fn workspace(files: &[&str]) -> Workspace {
        let mut files = files.to_vec();
        files.sort_unstable();
        let entries = files
            .iter()
            .map(|f| (TreePath::from(&path(f)), Kind::File, b"x".to_vec()));
        Workspace::from_sorted(entries, 1_000).expect("a workspace")
    }

    #[test]
    fn dependency_over_tracked_files_refused() {
        let over = |mount: &str, files: &[&str]| conflict(&[dependency(mount)], &workspace(files));
        for (mount, file) in [
            ("node_modules", "node_modules/a/b"),
            ("node_modules", "node_modules"),
            ("node_modules/x", "node_modules"),
            ("a/b", "a/b/c"),
        ] {
            let why = over(mount, &["README", file]).expect("refused");
            assert!(why.contains(mount) && why.contains(file), "{why}");
        }
        for (mount, file) in [
            ("node_modules", "node_modules-x"),
            ("node_modules", "node_module"),
            ("a/b", "a/bc"),
            ("a/b", "a/c"),
        ] {
            assert_eq!(over(mount, &["README", file]), None, "{mount} {file}");
        }
        // The second dependency counts too.
        let two = [dependency("free"), dependency("node_modules")];
        assert!(conflict(&two, &workspace(&["node_modules/a"])).is_some());
    }

    #[test]
    fn dependency_paths_overlap_refused() {
        let empty = workspace(&[]);
        for (a, b) in [("a", "a"), ("a", "a/b"), ("a/b", "a"), ("x/a", "x/a/b/c")] {
            let why = conflict(&[dependency(a), dependency(b)], &empty).expect("refused");
            assert!(why.contains("overlap"), "{why}");
        }
        let three = [dependency("z"), dependency("a"), dependency("a/b")];
        assert!(conflict(&three, &empty).is_some());
        for (a, b) in [("a", "ab"), ("a/b", "a/c")] {
            assert_eq!(conflict(&[dependency(a), dependency(b)], &empty), None);
        }
    }

    #[test]
    fn inodes_count_nodes_mount_points_and_the_root() {
        // 10 files, the root, and one mount point.
        let files: Vec<String> = (0..10).map(|k| format!("f{k}")).collect();
        let files: Vec<&str> = files.iter().map(String::as_str).collect();
        assert_eq!(inodes(&[], &workspace(&files)), 11);
        assert_eq!(
            inodes(&[dependency("node_modules")], &workspace(&files)),
            12
        );
        // A mount point's parents count once, and not where an entry makes
        // them: `a` is there, `a/b`, `a/b/c` and `a/b/d` are new.
        let deps = [dependency("a/b/c"), dependency("a/b/d")];
        assert_eq!(inodes(&deps, &workspace(&["a/file"])), 1 + 2 + 3);
        assert_eq!(inodes(&[], &workspace(&[])), 1);
    }

    #[test]
    fn mounts_are_counted_and_released() {
        let layers = Layers::new(PathBuf::from("/nowhere"));
        let (a, dir) = layers.reserve();
        let (b, _) = layers.reserve();
        assert_ne!(a, b);
        layers.add(a.clone(), dir.clone(), vec![path("x"), path("y/z")], 12_321);
        assert_eq!(layers.charge(&a), Some(12_321));
        assert_eq!(layers.charge(&b), None, "reserved, never sealed");
        let refs = [a.clone()];
        assert_eq!(
            layers.mount(&refs),
            Ok(vec![
                Dependency {
                    source: dir.join("x"),
                    path: path("x")
                },
                Dependency {
                    source: dir.join("y/z"),
                    path: path("y/z")
                }
            ])
        );
        // A refused mount counts nothing.
        assert!(layers.mount(&[a.clone(), b.clone()]).is_err());
        assert!(layers.release(&a).is_err(), "mounted");
        layers.mount(&refs).expect("a second pod");
        layers.unmount(&refs);
        assert!(layers.release(&a).is_err(), "still mounted by one");
        layers.unmount(&refs);
        // The directory was never there, which is removed already.
        assert_eq!(layers.release(&a), Ok(()));
        assert_eq!(layers.charge(&a), None, "released");
        assert!(layers.release(&a).is_err(), "released");
        assert!(layers.mount(&refs).is_err(), "released");
        assert!(layers.release(&b).is_err(), "never sealed");
    }
}
