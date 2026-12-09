//! The sealed dependency layers (ADR-042, D6): where they lie, which paths
//! they mount and which live pods mount them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use boneli_app::{LayerRef, RelativePath, TreePath, overlapping_paths};
use boneli_private_dir::remove_tree;

use crate::tree::{NODE_METADATA_CHARGE, SealBudget, Workspace};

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
    /// The number its handle and directory are named after.
    n: u64,
    dir: PathBuf,
    paths: Vec<RelativePath>,
    /// Its disk charge as its seal counted it (ADR-064).
    charge: u64,
    /// The live pods that mount it.
    mounts: usize,
}

/// A directory still charged against the total although no layer and no
/// seal holds it any more: a released layer or a failed seal's partial
/// copy, until its removal succeeds (ADR-073, D3 and D4).
#[derive(Debug)]
struct Removing {
    /// The layer number the directory is named after; numbers are never
    /// reused, so it tells the entry apart.
    n: u64,
    dir: PathBuf,
    charge: u64,
    /// A removal of it runs outside the lock right now.
    busy: bool,
}

#[derive(Debug)]
struct State {
    /// The number of the next layer, starting at 1; never reused.
    next: u64,
    layers: BTreeMap<LayerRef, Layer>,
    /// The sum of the charges of `layers`.
    kept: u64,
    /// The sum of the grants of the seals in progress.
    sealing: u64,
    removing: Vec<Removing>,
}

impl State {
    /// What the total holds: kept, granted and still to be removed; `None`
    /// past 2^64, which is never in the total.
    fn held(&self) -> Option<u64> {
        self.removing
            .iter()
            .try_fold(self.kept.checked_add(self.sealing)?, |sum, r| {
                sum.checked_add(r.charge)
            })
    }

    fn disk(&self, budget: u64) -> LayerDisk {
        LayerDisk {
            budget,
            kept: self.kept,
            sealing: self.sealing,
            removing: self
                .removing
                .iter()
                .fold(0, |sum: u64, r| sum.saturating_add(r.charge)),
        }
    }
}

/// The total layer disk budget of an adapter and what holds it (ADR-073,
/// D5), read at one moment: `kept + sealing + removing` is never more than
/// `budget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayerDisk {
    /// The total layer disk budget,
    /// [`LinuxSandboxConfig::total_layer_disk_budget`](crate::LinuxSandboxConfig::total_layer_disk_budget).
    pub budget: u64,
    /// The charges of the live layers, as their seals counted them.
    pub kept: u64,
    /// The grants of the seals in progress, and of a seal that unwound.
    pub sealing: u64,
    /// The charges of released layers and failed seals whose directories
    /// could not be removed yet; every later `create`, `release`,
    /// `destroy` and `seal` tries again.
    pub removing: u64,
}

/// Every sealed layer of one adapter, and the ledger of its total layer
/// disk budget (ADR-073).
#[derive(Debug)]
pub(crate) struct Layers {
    root: PathBuf,
    /// The total layer disk budget.
    total: u64,
    state: Mutex<State>,
}

impl Layers {
    /// The layers below `root`, a directory of the adapter's own, under
    /// the total layer disk budget `total`.
    pub(crate) fn new(root: PathBuf, total: u64) -> Layers {
        Layers {
            root,
            total,
            state: Mutex::new(State {
                next: 1,
                layers: BTreeMap::new(),
                kept: 0,
                sealing: 0,
                removing: Vec::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Begins a seal under the per-layer budget `layer_budget` (ADR-073,
    /// D2): grants it `min(layer_budget, room)` of the total, where the
    /// room is what kept layers, other seals and directories still to be
    /// removed leave. Refused before anything exists, without a layer
    /// number, when the total binds and leaves less than one node's fixed
    /// charge; then the seal could create nothing. Otherwise the handle is
    /// one never issued before, and its directory does not exist yet.
    pub(crate) fn begin(&self, layer_budget: u64) -> Result<Sealing<'_>, String> {
        let mut state = self.state();
        let Some(held) = state.held() else {
            return Err(String::from(
                "the sealed layers' charges add up past 2^64 bytes: release a layer first \
                 (ADR-073)",
            ));
        };
        let room = self.total.saturating_sub(held);
        let grant = layer_budget.min(room);
        if room < layer_budget && grant < NODE_METADATA_CHARGE {
            return Err(format!(
                "the sealed layers hold {held} bytes of the {}-byte total layer disk budget, \
                 which leaves {room} bytes, less than one node's {NODE_METADATA_CHARGE}: \
                 release a layer first (ADR-073)",
                self.total
            ));
        }
        // `grant` is at most `room`, so the sum stays within the total.
        state.sealing += grant;
        let n = state.next;
        state.next = n.saturating_add(1);
        Ok(Sealing {
            layers: self,
            n,
            layer: LayerRef::new(format!("layer-{n}")),
            dir: self.root.join(n.to_string()),
            budget: SealBudget {
                layer: layer_budget,
                total: self.total,
                granted: grant,
            },
        })
    }

    /// The disk charge of a live layer; `None` once it is released, and
    /// for one never sealed.
    pub(crate) fn charge(&self, layer: &LayerRef) -> Option<u64> {
        self.state().layers.get(layer).map(|known| known.charge)
    }

    /// The total and what holds it, at one moment (ADR-073, D5).
    pub(crate) fn disk(&self) -> LayerDisk {
        self.state().disk(self.total)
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

    /// Ends a [`Layers::mount`] of the same layers. The layers keep their
    /// charge (ADR-073, D4).
    pub(crate) fn unmount(&self, layers: &[LayerRef]) {
        let mut state = self.state();
        for layer in layers {
            if let Some(known) = state.layers.get_mut(layer) {
                known.mounts = known.mounts.saturating_sub(1);
            }
        }
    }

    /// Removes a layer no live pod mounts. Its handle is unknown from here
    /// on, also where its files could not be removed; its charge leaves the
    /// total only once its directory is gone (ADR-073, D4), and until then
    /// every [`Layers::retry_removals`] tries again.
    pub(crate) fn release(&self, layer: &LayerRef) -> Result<(), String> {
        let (n, dir) = {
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
                Some(_) => {}
            }
            let Some(known) = state.layers.remove(layer) else {
                return Ok(());
            };
            state.kept = state.kept.saturating_sub(known.charge);
            state.removing.push(Removing {
                n: known.n,
                dir: known.dir.clone(),
                charge: known.charge,
                busy: true,
            });
            (known.n, known.dir)
        };
        self.finish_removal(n, remove(&dir))
    }

    /// Ends the removal of the entry `n`: gone from the total when it
    /// succeeded, else kept for a later try.
    fn finish_removal(&self, n: u64, removed: Result<(), String>) -> Result<(), String> {
        let mut state = self.state();
        match removed {
            Ok(()) => state.removing.retain(|r| r.n != n),
            Err(_) => {
                for entry in state.removing.iter_mut().filter(|r| r.n == n) {
                    entry.busy = false;
                }
            }
        }
        removed
    }

    /// Tries again to remove the directories whose removal failed, outside
    /// the lock; each one is tried by one caller at a time and leaves the
    /// total exactly once. Whether none is left.
    pub(crate) fn retry_removals(&self) -> bool {
        let pending: Vec<(u64, PathBuf)> = {
            let mut state = self.state();
            state
                .removing
                .iter_mut()
                .filter(|r| !r.busy)
                .map(|r| {
                    r.busy = true;
                    (r.n, r.dir.clone())
                })
                .collect()
        };
        for (n, dir) in pending {
            let _ = self.finish_removal(n, remove(&dir));
        }
        self.state().removing.is_empty()
    }
}

/// A seal in progress and its grant of the total (ADR-073, D2 and D3).
/// [`Sealing::commit`] adds the layer and returns the unused part of the
/// grant; [`Sealing::abandon`] removes the partial directory and then
/// returns the whole grant. Dropped without either, as by an unwind, the
/// grant stays held: the directory may still be there, so its room is
/// never freed early.
#[derive(Debug)]
pub(crate) struct Sealing<'a> {
    layers: &'a Layers,
    n: u64,
    layer: LayerRef,
    dir: PathBuf,
    budget: SealBudget,
}

impl Sealing<'_> {
    /// The directory the layer is sealed into, which does not exist yet.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The bounds the seal's copy is metered against.
    pub(crate) fn budget(&self) -> SealBudget {
        self.budget
    }

    /// Records the layer sealed into the directory with the disk charge its
    /// seal counted, at most the grant, and returns the rest of the grant
    /// to the total, in one step.
    pub(crate) fn commit(self, paths: Vec<RelativePath>, charge: u64) -> LayerRef {
        let granted = self.budget.granted;
        debug_assert!(
            charge <= granted,
            "a charge of {charge} past the grant {granted}"
        );
        let mut state = self.layers.state();
        state.sealing = state.sealing.saturating_sub(granted);
        // The meter never passes the grant; a charge that did would still
        // be kept whole.
        state.kept = state.kept.saturating_add(charge);
        state.layers.insert(
            self.layer.clone(),
            Layer {
                n: self.n,
                dir: self.dir,
                paths,
                charge,
                mounts: 0,
            },
        );
        self.layer
    }

    /// Removes the partial directory, then returns the grant to the total.
    /// A directory that could not be removed keeps the grant as its charge
    /// until a later [`Layers::retry_removals`] removes it.
    pub(crate) fn abandon(self) -> Result<(), String> {
        let removed = remove(&self.dir);
        let granted = self.budget.granted;
        let mut state = self.layers.state();
        state.sealing = state.sealing.saturating_sub(granted);
        if removed.is_err() {
            state.removing.push(Removing {
                n: self.n,
                dir: self.dir.clone(),
                charge: granted,
                busy: false,
            });
        }
        removed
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
        let layers = Layers::new(PathBuf::from("/nowhere"), u64::MAX);
        let first = layers.begin(1 << 20).expect("a grant");
        let dir = first.dir().to_path_buf();
        let second = layers.begin(1 << 20).expect("a grant");
        let a = first.commit(vec![path("x"), path("y/z")], 12_321);
        assert_eq!(layers.charge(&a), Some(12_321));
        let b = LayerRef::new(String::from("layer-2"));
        assert_ne!(a, b);
        assert_eq!(layers.charge(&b), None, "begun, never sealed");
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
        assert_eq!(second.abandon(), Ok(()));
    }

    /// A directory next to the test binary, removed on drop with its mode
    /// opened up again.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            use std::sync::atomic::{AtomicU32, Ordering};
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let exe = std::env::current_exe().expect("current_exe");
            let dir = exe
                .parent()
                .expect("the test binary's directory")
                .join(format!("bsll-{tag}-{}-{n}", std::process::id()));
            remove_tree(&dir).expect("remove a leftover");
            std::fs::create_dir(&dir).expect("create the directory");
            Dir(dir)
        }

        fn mode(&self, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode))
                .expect("chmod");
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            self.mode(0o700);
            let _ = remove_tree(&self.0);
        }
    }

    fn disk(budget: u64, kept: u64, sealing: u64, removing: u64) -> LayerDisk {
        LayerDisk {
            budget,
            kept,
            sealing,
            removing,
        }
    }

    /// The sum the total holds never passes it.
    fn within(layers: &Layers) {
        let d = layers.disk();
        let held = d
            .kept
            .checked_add(d.sealing)
            .and_then(|s| s.checked_add(d.removing));
        assert!(held.is_some_and(|h| h <= d.budget), "{d:?}");
    }

    /// ADR-073 D2: a grant is the smaller of the per-layer budget and the
    /// room; a total that leaves less than one node is refused before
    /// anything exists, and that refusal reserves no layer number. A total
    /// below the per-layer budget binds in its place.
    #[test]
    fn grant_is_the_smaller_of_the_layer_budget_and_the_room() {
        let layers = Layers::new(PathBuf::from("/nowhere"), 10_000_000);
        let first = layers.begin(6_000_000).expect("a grant");
        assert_eq!(
            first.budget(),
            SealBudget {
                layer: 6_000_000,
                total: 10_000_000,
                granted: 6_000_000
            }
        );
        let second = layers.begin(6_000_000).expect("a grant");
        assert_eq!(second.budget().granted, 4_000_000, "the room");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 10_000_000, 0));
        let why = layers.begin(6_000_000).expect_err("no room");
        assert!(
            why.contains("hold 10000000 bytes of the 10000000-byte total layer disk budget")
                && why.contains("leaves 0 bytes")
                && why.contains("release a layer first"),
            "{why}"
        );
        assert_eq!(layers.disk(), disk(10_000_000, 0, 10_000_000, 0));
        // The refusal took no number: the next grant has `layer-3`.
        assert_eq!(second.abandon(), Ok(()));
        let third = layers.begin(6_000_000).expect("a grant");
        assert_eq!(third.dir(), Path::new("/nowhere/3"));
        assert_eq!(third.budget().granted, 4_000_000);
        // A room of 4,095 bytes: refused where the total binds; where the
        // per-layer budget is no larger, the grant is it, and the meter
        // refuses by the per-layer budget.
        assert_eq!(third.abandon(), Ok(()));
        let held = layers.begin(4_000_000 - (NODE_METADATA_CHARGE - 1));
        let held = held.expect("a grant");
        assert_eq!(
            held.budget().granted,
            4_000_000 - (NODE_METADATA_CHARGE - 1)
        );
        assert!(layers.begin(6_000_000).is_err(), "4,095 bytes of room");
        assert!(layers.begin(NODE_METADATA_CHARGE).is_err(), "4,095 < 4,096");
        let tiny = layers
            .begin(NODE_METADATA_CHARGE - 1)
            .expect("the per-layer budget binds");
        assert_eq!(
            tiny.budget().over(),
            crate::tree::Problem::DiskBudget {
                max: NODE_METADATA_CHARGE - 1
            }
        );
        assert_eq!(layers.disk(), disk(10_000_000, 0, 10_000_000, 0));
        drop((first, held, tiny));
        // A total below the per-layer budget, 1 GiB against 12 GiB: the
        // total binds, and its refusal is named.
        let small = Layers::new(PathBuf::from("/nowhere"), 1 << 30);
        let only = small.begin(12 << 30).expect("a grant");
        let budget = only.budget();
        assert_eq!(budget.granted, 1 << 30);
        assert_eq!(
            budget.over(),
            crate::tree::Problem::TotalDiskBudget {
                max: 1 << 30,
                granted: 1 << 30
            }
        );
        // A total of 0 or 4,095 under a larger per-layer budget: refused
        // before writing.
        for total in [0, NODE_METADATA_CHARGE - 1] {
            let none = Layers::new(PathBuf::from("/nowhere"), total);
            assert!(none.begin(12 << 30).is_err(), "{total}");
            assert_eq!(none.disk(), disk(total, 0, 0, 0));
        }
        // A tie at 0: the per-layer budget is 0 too and gets its own
        // refusal from the meter, not this one.
        let tie = Layers::new(PathBuf::from("/nowhere"), 0);
        assert_eq!(tie.begin(0).expect("a grant of 0").budget().granted, 0);
    }

    /// ADR-073 D3: a committed seal keeps its charge and gives back the rest
    /// of its grant.
    #[test]
    fn grant_shrinks_to_the_charge() {
        let layers = Layers::new(PathBuf::from("/nowhere"), 10_000_000);
        let sealing = layers.begin(6_000_000).expect("a grant");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 6_000_000, 0));
        let layer = sealing.commit(vec![path("deps")], 1_234_567);
        assert_eq!(layers.disk(), disk(10_000_000, 1_234_567, 0, 0));
        assert_eq!(layers.charge(&layer), Some(1_234_567));
        let next = layers.begin(12_000_000).expect("a grant");
        assert_eq!(next.budget().granted, 10_000_000 - 1_234_567);
    }

    /// ADR-073 D3: a failed seal gives its whole grant back once its partial
    /// directory is gone.
    #[test]
    fn failed_seal_returns_its_grant() {
        let root = Dir::new("failed");
        let layers = Layers::new(root.0.clone(), 10_000_000);
        let sealing = layers.begin(6_000_000).expect("a grant");
        let dir = sealing.dir().to_path_buf();
        std::fs::create_dir(&dir).expect("the partial layer");
        std::fs::write(dir.join("f"), b"partial").expect("a partial file");
        assert_eq!(sealing.abandon(), Ok(()));
        assert!(!dir.exists(), "the partial copy is removed");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 0, 0));
        assert_eq!(
            layers.begin(12_000_000).expect("a grant").budget().granted,
            10_000_000
        );
    }

    /// ADR-073 D4: `release` frees the charge once the directory is gone,
    /// and the room is usable again.
    #[test]
    fn release_frees_the_charge_after_removal() {
        let root = Dir::new("release");
        let layers = Layers::new(root.0.clone(), 10_000_000);
        let sealing = layers.begin(10_000_000).expect("a grant");
        let dir = sealing.dir().to_path_buf();
        std::fs::create_dir(&dir).expect("the layer");
        std::fs::write(dir.join("f"), b"layer").expect("a file");
        let layer = sealing.commit(vec![path("deps")], 10_000_000);
        assert!(layers.begin(6_000_000).is_err(), "full");
        assert_eq!(layers.release(&layer), Ok(()));
        assert!(!dir.exists(), "removed");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 0, 0));
        assert_eq!(
            layers
                .begin(6_000_000)
                .expect("room again")
                .budget()
                .granted,
            6_000_000
        );
    }

    /// ADR-073 D4: a release a live pod refuses, and one of an unknown or
    /// released layer, change nothing; a destroy's unmount keeps the charge.
    #[test]
    fn release_of_a_mounted_layer_keeps_its_charge() {
        let layers = Layers::new(PathBuf::from("/nowhere"), 10_000_000);
        let layer = layers
            .begin(6_000_000)
            .expect("a grant")
            .commit(vec![path("deps")], 5_000);
        let refs = [layer.clone()];
        layers.mount(&refs).expect("mounted");
        assert!(layers.release(&layer).is_err(), "mounted");
        assert_eq!(layers.disk(), disk(10_000_000, 5_000, 0, 0));
        layers.unmount(&refs);
        assert_eq!(layers.disk(), disk(10_000_000, 5_000, 0, 0), "unmounted");
        let unknown = LayerRef::new(String::from("layer-9"));
        assert!(layers.release(&unknown).is_err());
        assert_eq!(layers.disk(), disk(10_000_000, 5_000, 0, 0));
        assert_eq!(layers.release(&layer), Ok(()));
        assert!(layers.release(&layer).is_err(), "released");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 0, 0));
    }

    /// ADR-073 D3 and D4: a directory that cannot be removed stays charged,
    /// a released layer's and a failed seal's alike, until a later try
    /// removes it.
    #[test]
    fn unremoved_directory_stays_charged_until_a_later_try() {
        let root = Dir::new("unremoved");
        let layers = Layers::new(root.0.clone(), 10_000_000);
        let kept = layers.begin(6_000_000).expect("a grant");
        std::fs::create_dir(kept.dir()).expect("the layer");
        let layer = kept.commit(vec![path("deps")], 3_000_000);
        let failing = layers.begin(6_000_000).expect("a grant");
        let partial = failing.dir().to_path_buf();
        std::fs::create_dir(&partial).expect("the partial layer");
        // Neither directory can be unlinked from a parent of mode 0500.
        root.mode(0o500);
        let why = failing.abandon().expect_err("the removal fails");
        assert!(why.contains("remove"), "{why}");
        assert!(
            partial.exists(),
            "a run as root removes it: this test needs a user"
        );
        assert_eq!(layers.disk(), disk(10_000_000, 3_000_000, 0, 6_000_000));
        within(&layers);
        assert!(layers.release(&layer).is_err(), "not removed");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 0, 9_000_000));
        assert!(layers.charge(&layer).is_none(), "unknown from here on");
        assert!(layers.begin(6_000_000).is_ok(), "1,000,000 left");
        // Still failing: still charged.
        assert!(!layers.retry_removals());
        assert_eq!(layers.disk(), disk(10_000_000, 0, 1_000_000, 9_000_000));
        root.mode(0o700);
        assert!(layers.retry_removals(), "both removed");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 1_000_000, 0));
        assert_eq!(std::fs::read_dir(&root.0).expect("list").count(), 0);
    }

    /// ADR-073 D3: a seal dropped without `commit` or `abandon`, as by an
    /// unwind, keeps its grant held: its directory may still be there.
    #[test]
    fn sealing_dropped_strands_its_grant() {
        let layers = Layers::new(PathBuf::from("/nowhere"), 10_000_000);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _sealing = layers.begin(6_000_000).expect("a grant");
            panic!("the copy unwinds");
        }));
        assert!(unwound.is_err());
        assert_eq!(layers.disk(), disk(10_000_000, 0, 6_000_000, 0));
        assert!(layers.retry_removals(), "nothing to remove");
        assert_eq!(layers.disk(), disk(10_000_000, 0, 6_000_000, 0));
        assert_eq!(
            layers.begin(6_000_000).expect("a grant").budget().granted,
            4_000_000
        );
    }

    /// The total is inclusive: charges that sum to it pass, and the room
    /// left is then 0.
    #[test]
    fn total_is_inclusive() {
        let layers = Layers::new(PathBuf::from("/nowhere"), 1_000_000);
        let first = layers.begin(1_000_000).expect("a grant");
        assert_eq!(first.budget().granted, 1_000_000);
        first.commit(vec![path("a")], 600_000);
        let second = layers.begin(1_000_000).expect("a grant");
        let budget = second.budget();
        assert_eq!(budget.granted, 400_000);
        // The meter under that grant: 400,000 passes, one byte more not.
        let mut meter = crate::tree::DiskMeter::new(budget);
        assert_eq!(meter.add_exact(400_000), Ok(()));
        assert_eq!(
            meter.add_exact(1),
            Err(crate::tree::Problem::TotalDiskBudget {
                max: 1_000_000,
                granted: 400_000
            })
        );
        second.commit(vec![path("b")], 400_000);
        assert_eq!(layers.disk(), disk(1_000_000, 1_000_000, 0, 0));
        let why = layers.begin(1_000_000).expect_err("room 0");
        assert!(why.contains("leaves 0 bytes"), "{why}");
    }

    /// Sums near 2^64 are refused, never wrapped.
    #[test]
    fn ledger_refuses_on_overflow() {
        let layers = Layers::new(PathBuf::from("/nowhere"), u64::MAX);
        let first = layers.begin(u64::MAX).expect("a grant");
        assert_eq!(first.budget().granted, u64::MAX);
        assert!(layers.begin(u64::MAX).is_err(), "room 0");
        first.commit(vec![path("a")], u64::MAX - 1);
        let one = layers.begin(u64::MAX);
        assert!(one.is_err(), "room 1, less than a node");
        assert_eq!(layers.disk(), disk(u64::MAX, u64::MAX - 1, 0, 0));
        within(&layers);
        // The meter of a grant near 2^64: a sum past it is refused.
        let mut meter = crate::tree::DiskMeter::new(SealBudget {
            layer: u64::MAX,
            total: u64::MAX,
            granted: u64::MAX - 1,
        });
        meter.add_exact(u64::MAX - 2).expect("within");
        assert!(meter.add_exact(2).is_err(), "past the grant");
        assert!(meter.add_exact(u64::MAX).is_err(), "past 2^64");
    }

    /// Scripted sequences of grants, commits, abandons, releases and failed
    /// removals: the total is never passed, and every step's figures add
    /// up.
    #[test]
    fn ledger_never_passes_the_total() {
        let root = Dir::new("never");
        const TOTAL: u64 = 1_000_000;
        let layers = Layers::new(root.0.clone(), TOTAL);
        let mut kept: Vec<(LayerRef, u64)> = Vec::new();
        // xorshift64*, seed 1: the script.
        let mut x: u64 = 1;
        let mut next = move || {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };
        let mut refusals = 0;
        for step in 0..2_000 {
            let layer_budget = 1 + next() % 600_000;
            match next() % 4 {
                0 | 1 => match layers.begin(layer_budget) {
                    Ok(sealing) => {
                        let granted = sealing.budget().granted;
                        assert!(granted <= layer_budget, "{step}");
                        std::fs::create_dir(sealing.dir()).expect("the layer");
                        if next() % 3 == 0 {
                            let failing = next() % 2 == 0;
                            if failing {
                                root.mode(0o500);
                            }
                            let abandoned = sealing.abandon();
                            root.mode(0o700);
                            assert_eq!(abandoned.is_err(), failing, "{step}");
                        } else {
                            let charge = next() % (granted + 1);
                            let layer = sealing.commit(vec![path("d")], charge);
                            kept.push((layer, charge));
                        }
                    }
                    Err(_) => refusals += 1,
                },
                2 if !kept.is_empty() => {
                    let k = usize::try_from(next() % kept.len() as u64).expect("an index");
                    let (layer, _) = kept.swap_remove(k);
                    let failing = next() % 4 == 0;
                    if failing {
                        root.mode(0o500);
                    }
                    let released = layers.release(&layer);
                    root.mode(0o700);
                    assert_eq!(released.is_err(), failing, "{step}");
                }
                _ => {
                    layers.retry_removals();
                }
            }
            within(&layers);
            let d = layers.disk();
            assert_eq!(d.kept, kept.iter().map(|(_, c)| c).sum::<u64>(), "{step}");
            assert_eq!(d.sealing, 0, "{step}");
        }
        assert!(refusals > 0, "the script reached the total");
        assert!(layers.retry_removals());
        for (layer, _) in kept {
            assert_eq!(layers.release(&layer), Ok(()));
        }
        assert_eq!(layers.disk(), disk(TOTAL, 0, 0, 0));
    }
}
