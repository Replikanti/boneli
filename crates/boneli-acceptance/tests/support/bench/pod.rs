//! The agent's pod of a benchmark row (#15, ADR-078 D6): the env builder
//! fixture's pod, grown by what the row's commit puts into its workspace.
//!
//! The environment job copies the commit's snapshot (every blob plus a
//! generated `.git` with a one-commit pack, `Git::snapshot`) into the
//! pod's workspace tmpfs before claude starts. The fixture's pod
//! ([`FIXTURE_AGENT_POD`], 64 MiB and 10,000 inodes) holds the fixture
//! repository, a few KiB, and nothing the size of a real one: Documenso at
//! its pin is about 160 MB in the workspace, so its live row failed the
//! copy-in with `ENOSPC`. So a row sizes its agent's pod from its own
//! snapshot ([`agent_pod_limits`]) under the row policy's pod maxima, and
//! a commit over them, or one whose snapshot would pass the workspace's
//! node cap ([`snapshot_nodes`]), is the class `too-large`, not a void.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use boneli_agent_claude_code::{BINARY_DIR, Environment};
use boneli_app::{
    CheckoutId, ContainerSpec, Git, Limits, Phase, PodLimits, Sandbox, SandboxSpec, TreeFiles,
    TreePath, WorkspaceBytes,
};
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, Workspace};

use crate::support::{AGENT_USER, NodeImage, TreeRule, name};

/// The env builder's live run pod (`env_builder::builder_pod`), whose
/// every job fit its workspace (ADR-072 D14's three runs): what a row's
/// pod keeps beside the repository.
pub const FIXTURE_AGENT_POD: PodLimits = PodLimits {
    memory_bytes: 4 << 30,
    processes: 256,
    cpu_millis: 2_000,
    workspace_bytes: 64 << 20,
    workspace_inodes: 10_000,
    tmp_bytes: 256 << 20,
    shm_bytes: 64 << 20,
};

/// The page size the footprint assumes where the host does not say:
/// x86_64's, and that of the arm64 runners of CI.
pub const DEFAULT_PAGE: u64 = 4096;

/// The runner's own memory so far, for [`RUNNER_MARGIN`]: this process's
/// peak resident set (`VmHWM`) and its cgroup's `memory.peak`, which also
/// counts its children (the egress proxy) and the page cache it wrote.
pub fn runner_memory() -> String {
    let hwm = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmHWM:").map(|v| v.trim().to_owned()))
        })
        .unwrap_or_else(|| "unread".to_owned());
    let peak = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        })
        .and_then(|cg| fs::read_to_string(format!("/sys/fs/cgroup{cg}/memory.peak")).ok())
        .map_or_else(|| "unread".to_owned(), |p| format!("{} bytes", p.trim()));
    format!("VmHWM {hwm}, cgroup memory.peak {peak}")
}

/// The memory of the scope a row runs in: `bench::row` runs under
/// `systemd-run --scope -p MemoryMax=16G` (docs/env-builder.md), and the
/// pods it creates are cgroups inside that scope.
pub const ROW_SCOPE_BYTES: u64 = 16 << 30;

/// What the runner may hold beside the snapshot's copies: the test
/// process itself, the egress proxy, the decoded workspace's per-entry
/// bookkeeping.
pub const RUNNER_MARGIN: u64 = 1 << 30;

/// The most copies of the snapshot the runner holds at once in a row's
/// scope: at a pod's create from `pod_run`'s counted branch or the plant
/// and guard pods, the build's cached base (`build_environment`'s
/// `Session::base`, kept for the whole build), the `workspace` the
/// function took from it (a clone that stays bound to the end of the
/// function, also where a counted run shadows it with the extended
/// snapshot), the workspace the pod opens from (the extended snapshot or
/// a clone), the spec's clone (`boneli-replica-toml`'s `prepare` and
/// `open`, alive through the create), `Sandbox::create`'s decoded copy
/// and the pages `copy_in` writes into the pod's tmpfs from the runner,
/// which the runner's cgroup is charged for. A trial's Prepare create
/// holds five of them (no shadowed clone); an agent job beside the cached
/// base holds four; sizing alone two.
pub const RUNNER_COPIES: u64 = 6;

/// The most memory a pod of a row may ask: the row policy's pod maximum
/// (`max_pod()`, equal in `acceptance_policy()` and `bench_policy()`),
/// which a configuration pod of the env builder may take.
pub const POLICY_POD_MEMORY: u64 = 12 << 30;

/// The copies of the snapshot the runner still holds while a builder pod
/// runs: the build's cached base, the `workspace` its function keeps
/// bound to the end (`pod_run`'s counted branch, `plants`, `probe`) and
/// the pages `copy_in` wrote into that pod's tmpfs, which the runner's
/// cgroup is charged for.
pub const COPIES_BESIDE_A_POD: u64 = 3;

/// The largest snapshot a row takes, in encoded bytes and in tmpfs pages,
/// the smaller of two bounds of the row's scope: a builder pod at the
/// policy's maximum beside [`COPIES_BESIDE_A_POD`] copies, (16 GiB − 1 GiB
/// − 12 GiB) / 3 = 1 GiB, and the [`RUNNER_COPIES`] copies of a create,
/// (16 GiB − 1 GiB) / 6 = 2.5 GiB. The first binds.
pub const SNAPSHOT_MAX: u64 = {
    let beside_a_pod = (ROW_SCOPE_BYTES - RUNNER_MARGIN - POLICY_POD_MEMORY) / COPIES_BESIDE_A_POD;
    let at_a_create = (ROW_SCOPE_BYTES - RUNNER_MARGIN) / RUNNER_COPIES;
    if beside_a_pod < at_a_create {
        beside_a_pod
    } else {
        at_a_create
    }
};

/// What tmpfs charges per inode against `nr_inodes`: `nr_inodes` is
/// turned into `nr_inodes` × 1,024 bytes of inode space (the kernel's
/// `BOGO_INODE_SIZE`), and each new inode takes 1,024 of it.
pub const TMPFS_INODE_UNIT: u64 = 1024;

/// What the xattrs a security module sets on a new inode may take of that
/// space beside it, per inode. tmpfs charges them against the same space
/// (`shmem_initxattrs`): 40 bytes plus the name and the value per xattr.
/// Under SELinux enforcing the label (`unconfined_u:object_r:user_tmp_t:s0`)
/// took about 92 bytes, so `nr_inodes=1000` held 916 files, and 916
/// directories (measured on Linux 7.3.6); CI's AppArmor hosts set none.
/// 1,024 bytes is eleven times the measured charge, room for a longer
/// label and the xattrs of a second module. It costs no memory: tmpfs
/// reserves none for `nr_inodes`, which only bounds what may be made.
pub const INODE_XATTR_ALLOWANCE: u64 = 1024;

/// The generated `.git` of `Git::snapshot` (boneli-git-cli): seven files
/// under five directories. The pack's name is a placeholder; it changes
/// no count.
const GENERATED_GIT: [&str; 7] = [
    ".git/HEAD",
    ".git/config",
    ".git/index",
    ".git/objects/pack/pack-0.idx",
    ".git/objects/pack/pack-0.pack",
    ".git/refs/heads/main",
    ".git/shallow",
];

/// The directories the agent's pod adds to its workspace beside the
/// snapshot: the binary layer's mount point. The copy-in (`materialize`,
/// called with the dependencies' mount points as its gitlinks) counts each
/// that no entry already implies against the same node cap.
pub const AGENT_MOUNT_POINTS: [&str; 1] = [BINARY_DIR];

/// The snapshot of a tree of `files` with empty contents: every entry of
/// the listing and the generated `.git`, in the order and under the rules
/// of `Workspace::from_sorted`, which the snapshot is built by. A gitlink,
/// which the snapshot leaves out, is an entry here, so the workspace has
/// at most a few nodes more, never fewer. `None` when the paths make no
/// workspace; the snapshot then fails too.
pub fn listing_workspace(files: &TreeFiles) -> Option<Workspace<TreeRule>> {
    let mut paths: Vec<TreePath> = files
        .files
        .iter()
        .map(|f| TreePath::parse(f.as_str().as_bytes()).ok())
        .chain(files.others.iter().cloned().map(Some))
        .chain(
            GENERATED_GIT
                .iter()
                .map(|p| TreePath::parse(p.as_bytes()).ok()),
        )
        .collect::<Option<_>>()?;
    paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Workspace::<TreeRule>::from_sorted(
        paths.into_iter().map(|p| (p, Kind::File, Vec::new())),
        usize::MAX,
    )
    .ok()
}

/// The nodes the snapshot of a tree of `files` makes (`Workspace::nodes`
/// of [`listing_workspace`]): every entry, every implied directory and
/// the generated `.git`.
pub fn snapshot_nodes(files: &TreeFiles) -> Option<u64> {
    listing_workspace(files).and_then(|w| u64::try_from(w.nodes()).ok())
}

/// The mount points' paths, as the copy-in takes them.
pub fn agent_mount_points() -> Vec<TreePath> {
    AGENT_MOUNT_POINTS
        .iter()
        .map(|p| TreePath::parse(p.as_bytes()).expect("a mount point"))
        .collect()
}

/// The nodes the agent pod's copy-in counts for `workspace`: its nodes,
/// and each mount point and each of its parents that no entry implies
/// (`materialize`'s rule for its gitlinks).
pub fn copy_in_nodes(workspace: &Workspace<TreeRule>) -> u64 {
    let mut added = std::collections::BTreeSet::new();
    for mount in AGENT_MOUNT_POINTS {
        let text = mount.as_bytes();
        let parents = (0..text.len())
            .filter(|i| text[*i] == b'/')
            .map(|i| &text[..i]);
        added.extend(parents.chain([text]));
    }
    let implied = |dir: &[u8]| {
        workspace.iter().any(|(path, _, _)| {
            let p = path.as_bytes();
            p.len() > dir.len() && p.starts_with(dir) && p[dir.len()] == b'/'
        })
    };
    let added = added.into_iter().filter(|d| !implied(d)).count();
    u64::try_from(workspace.nodes().saturating_add(added)).unwrap_or(u64::MAX)
}

/// The nodes the agent pod's copy-in would count for a tree of `files`:
/// [`copy_in_nodes`] of [`listing_workspace`].
pub fn pod_nodes(files: &TreeFiles) -> Option<u64> {
    listing_workspace(files).map(|w| copy_in_nodes(&w))
}

/// Whether the agent pod's copy-in of `files` would pass the workspace's
/// node cap ([`DEFAULT_MAX_NODES`], which `Git::snapshot` and the copy-in
/// name in no typed error), and by how much. Preflight refuses a drawn
/// row by the same count, so a drawn row meets it here only if preflight
/// was skipped.
pub fn nodes_over_cap(files: &TreeFiles) -> Option<Oversized> {
    let max = u64::try_from(DEFAULT_MAX_NODES).unwrap_or(u64::MAX);
    pod_nodes(files)
        .filter(|nodes| *nodes > max)
        .map(|needed| Oversized::Nodes { needed, max })
}

/// What a commit's snapshot takes in a workspace tmpfs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Footprint {
    /// Bytes tmpfs charges against `size=`: each non-empty file's length
    /// rounded up to whole pages, and one page per symlink (tmpfs keeps a
    /// target under 128 bytes in the inode and a longer one in a page; one
    /// page each is the bound). Directories and empty files take no page.
    pub charge: u64,
    /// The inodes: every file, symlink and directory the snapshot makes
    /// (`Workspace::nodes`), and the workspace's root.
    pub inodes: u64,
}

impl Footprint {
    /// The footprint of `entries`, each a kind and a length, that make
    /// `nodes` nodes on disk, with pages of `page` bytes. Saturates.
    pub fn of_entries(
        entries: impl IntoIterator<Item = (Kind, u64)>,
        nodes: u64,
        page: u64,
    ) -> Footprint {
        let page = page.max(1);
        let charge = entries.into_iter().fold(0u64, |sum, (kind, len)| {
            let pages = match kind {
                Kind::Symlink => 1,
                Kind::File | Kind::Executable => len.div_ceil(page),
            };
            sum.saturating_add(pages.saturating_mul(page))
        });
        Footprint {
            charge,
            inodes: nodes.saturating_add(1),
        }
    }

    /// The footprint of a snapshot in the workspace format, or `None` when
    /// the bytes are not one within the node cap.
    pub fn of_snapshot(snapshot: &[u8], page: u64) -> Option<Footprint> {
        let workspace = Workspace::<TreeRule>::decode(snapshot, DEFAULT_MAX_NODES).ok()?;
        let nodes = u64::try_from(workspace.nodes()).unwrap_or(u64::MAX);
        Some(Footprint::of_entries(
            workspace
                .iter()
                .map(|(_, kind, data)| (kind, u64::try_from(data.len()).unwrap_or(u64::MAX))),
            nodes,
            page,
        ))
    }
}

/// Which of the row policy's pod maxima a sized pod would pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Oversized {
    /// The snapshot's nodes over the workspace's node cap.
    Nodes {
        needed: u64,
        max: u64,
    },
    /// The snapshot's encoded bytes or tmpfs charge over [`SNAPSHOT_MAX`].
    Snapshot {
        needed: u64,
        max: u64,
    },
    WorkspaceBytes {
        needed: u64,
        max: u64,
    },
    WorkspaceInodes {
        needed: u64,
        max: u64,
    },
    Memory {
        needed: u64,
        max: u64,
    },
}

impl Oversized {
    /// The field, for the row's block.
    pub fn field(self) -> &'static str {
        match self {
            Oversized::Nodes { .. } => "nodes",
            Oversized::Snapshot { .. } => "snapshot_bytes",
            Oversized::WorkspaceBytes { .. } => "workspace_bytes",
            Oversized::WorkspaceInodes { .. } => "workspace_inodes",
            Oversized::Memory { .. } => "memory_bytes",
        }
    }
}

/// The inodes `nr_inodes` must name for `inodes` new inodes, each with
/// up to [`INODE_XATTR_ALLOWANCE`] bytes of xattrs. Saturates.
pub fn inodes_with_xattrs(inodes: u64) -> u64 {
    inodes
        .checked_mul(TMPFS_INODE_UNIT + INODE_XATTR_ALLOWANCE)
        .map_or(u64::MAX, |space| space.div_ceil(TMPFS_INODE_UNIT))
}

/// The agent's pod for a commit of `footprint` (ADR-078 D6): the fixture's
/// pod with the snapshot's charge added to its workspace and its memory
/// and the snapshot's inodes, with their xattrs ([`inodes_with_xattrs`]),
/// added to its inodes, so the job keeps the fixture's 64 MiB, 10,000
/// inodes (measured on an SELinux host, so with their xattrs) and 4 GiB
/// beside the repository.
/// `max` is the row policy's `max_pod()`: a pod over any of its workspace
/// bytes, inodes or memory, which a configuration's pod on the same host
/// may take, is refused, never shrunk.
pub fn agent_pod_limits(footprint: Footprint, max: &PodLimits) -> Result<PodLimits, Oversized> {
    snapshot_ceiling(footprint.charge)?;
    let base = FIXTURE_AGENT_POD;
    let workspace_bytes = base.workspace_bytes.saturating_add(footprint.charge);
    if workspace_bytes > max.workspace_bytes {
        return Err(Oversized::WorkspaceBytes {
            needed: workspace_bytes,
            max: max.workspace_bytes,
        });
    }
    let workspace_inodes = base
        .workspace_inodes
        .saturating_add(inodes_with_xattrs(footprint.inodes));
    if workspace_inodes > max.workspace_inodes {
        return Err(Oversized::WorkspaceInodes {
            needed: workspace_inodes,
            max: max.workspace_inodes,
        });
    }
    let memory_bytes = base.memory_bytes.saturating_add(footprint.charge);
    if memory_bytes > max.memory_bytes {
        return Err(Oversized::Memory {
            needed: memory_bytes,
            max: max.memory_bytes,
        });
    }
    Ok(PodLimits {
        memory_bytes,
        workspace_bytes,
        workspace_inodes,
        ..base
    })
}

/// [`SNAPSHOT_MAX`] over `needed`, the larger of a snapshot's encoded
/// bytes and its tmpfs charge.
pub fn snapshot_ceiling(needed: u64) -> Result<(), Oversized> {
    if needed > SNAPSHOT_MAX {
        return Err(Oversized::Snapshot {
            needed,
            max: SNAPSHOT_MAX,
        });
    }
    Ok(())
}

/// What a commit's snapshot will be, bounded from above before it is
/// taken, so a commit over [`SNAPSHOT_MAX`] is `too-large` without the
/// runner ever holding it (review run 2 of #414).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The encoded snapshot's bytes: `Workspace::encode`'s 17 bytes and
    /// the path per entry, every blob, the generated `.git`.
    pub encoded: u64,
    /// Its tmpfs charge by [`Footprint::of_entries`]'s rule.
    pub charge: u64,
}

impl Listed {
    /// The larger of the two, which [`snapshot_ceiling`] judges.
    pub fn needed(&self) -> u64 {
        self.encoded.max(self.charge)
    }
}

/// The store `boneli-git-cli` fetched `commit` into under its `root`
/// (`<root>/stores/<n>`, a git directory per fetch), the latest first.
/// The harness reads the blob sizes and the pack there with `git`, which
/// the port does not give; a store layout this cannot find fails the
/// row loudly rather than sizing it blind.
pub fn store_of(git: &Path, root: &Path, commit: &str) -> Option<PathBuf> {
    let mut stores: Vec<(u64, PathBuf)> = fs::read_dir(root.join("stores"))
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let n = e.file_name().to_str()?.parse::<u64>().ok()?;
            Some((n, e.path()))
        })
        .collect();
    stores.sort_by_key(|s| std::cmp::Reverse(s.0));
    stores.into_iter().map(|(_, p)| p).find(|store| {
        host_git(git, store)
            .args(["cat-file", "-e", &format!("{commit}^{{commit}}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// `git` on the git directory `store`, with no user or system
/// configuration and one pack thread, as the adapter packs.
fn host_git(git: &Path, store: &Path) -> Command {
    let mut c = Command::new(git);
    c.arg("--git-dir")
        .arg(store)
        .args(["-c", "pack.threads=1"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null());
    c
}

/// The bounds of `commit`'s snapshot from the store's listing, with pages
/// of `page` bytes: the blob sizes `git ls-tree -r -l` gives (a symlink
/// one page, a gitlink nothing, as the snapshot), the pack
/// `git pack-objects --revs` writes for the commit, counted as it streams
/// and never held, and bounds of the index and the pack index from the
/// entry count and the path bytes. The `.git`'s other four files are a
/// page each. Each bound is at least the snapshot's own value, and the
/// pack is the adapter's call; the index bounds are loose by at most
/// about 100 bytes per entry. When the listing's own sums already pass
/// [`SNAPSHOT_MAX`], no pack is written: the sums so far are returned,
/// which [`snapshot_ceiling`] refuses all the same.
pub fn listed_bounds(git: &Path, store: &Path, commit: &str, page: u64) -> Result<Listed, String> {
    listed_bounds_under(git, store, commit, page, SNAPSHOT_MAX)
}

/// [`listed_bounds`] with the listing's sums judged against `ceiling`.
pub fn listed_bounds_under(
    git: &Path,
    store: &Path,
    commit: &str,
    page: u64,
    ceiling: u64,
) -> Result<Listed, String> {
    let page = page.max(1);
    let pages = |len: u64| len.div_ceil(page).saturating_mul(page);
    let out = host_git(git, store)
        .args(["ls-tree", "-r", "-l", "-z", "--full-tree", commit])
        .output()
        .map_err(|e| format!("git ls-tree: {e}"))?;
    if !out.status.success() {
        return Err(format!("git ls-tree: {}", out.status));
    }
    let oid_bytes: u64 = if commit.len() == 64 { 32 } else { 20 };
    let (mut encoded, mut charge) = (
        u64::try_from(boneli_workspace::MAGIC.len()).unwrap_or(0),
        0u64,
    );
    let (mut entries, mut path_bytes, mut dirs) = (0u64, 0u64, 0u64);
    let mut previous: Vec<u8> = Vec::new();
    for record in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or("git ls-tree: a record without a path")?;
        let (head, path) = (&record[..tab], &record[tab + 1..]);
        let fields: Vec<&[u8]> = head
            .split(|b| *b == b' ')
            .filter(|f| !f.is_empty())
            .collect();
        let [mode, _, _, size] = fields[..] else {
            return Err("git ls-tree: a record of another shape".to_owned());
        };
        let len = || {
            std::str::from_utf8(size)
                .ok()
                .and_then(|t| t.parse::<u64>().ok())
                .ok_or("git ls-tree: a blob without a size")
        };
        let (data, cost) = match mode {
            b"100644" | b"100755" => {
                let len = len()?;
                (len, pages(len))
            }
            b"120000" => (len()?, page),
            b"160000" => continue,
            _ => return Err("git ls-tree: an entry a workspace cannot carry".to_owned()),
        };
        let path_len = u64::try_from(path.len()).unwrap_or(u64::MAX);
        encoded = encoded.saturating_add(17 + path_len).saturating_add(data);
        charge = charge.saturating_add(cost);
        entries += 1;
        path_bytes = path_bytes.saturating_add(path_len);
        let shared = previous
            .iter()
            .zip(path)
            .take_while(|(a, b)| a == b)
            .count();
        dirs += path[shared..].iter().filter(|b| **b == b'/').count() as u64;
        previous = path.to_vec();
    }
    // The blobs alone pass the ceiling: the class is decided, and a pack of
    // them would cost a delta search over every blob for nothing.
    if encoded.max(charge) > ceiling {
        return Ok(Listed { encoded, charge });
    }
    // The pack, as `generated_git` writes it, counted as it streams.
    let mut child = host_git(git, store)
        .args(["pack-objects", "--revs", "-q", "--stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("git pack-objects: {e}"))?;
    let mut input = child.stdin.take().ok_or("git pack-objects: no stdin")?;
    input
        .write_all(format!("{commit}\n").as_bytes())
        .map_err(|e| format!("git pack-objects: {e}"))?;
    drop(input);
    let mut stdout = child.stdout.take().ok_or("git pack-objects: no stdout")?;
    let pack =
        io::copy(&mut stdout, &mut io::sink()).map_err(|e| format!("git pack-objects: {e}"))?;
    let status = child.wait().map_err(|e| format!("git pack-objects: {e}"))?;
    if !status.success() {
        return Err(format!("git pack-objects: {status}"));
    }
    // The index (version 2): a 12-byte header, per entry 62 bytes plus the
    // object id's and the path's, up to 8 bytes of padding, a cache-tree
    // extension of at most every directory's path and 80 bytes, the
    // trailing id.
    let index = 12
        + entries * (62 + oid_bytes + 8)
        + path_bytes
        + 8
        + (dirs + 1) * 80
        + path_bytes
        + oid_bytes;
    // The pack index (version 2): header, fan-out, per object its id, CRC,
    // offset and a large offset, two trailing ids; the objects are the
    // blobs, a tree per directory and the root's, the commit.
    let objects = entries + dirs + 2;
    let idx = 8 + 256 * 4 + objects * (oid_bytes + 4 + 4 + 8) + 2 * oid_bytes;
    let generated = [
        (".git/index", index),
        (".git/objects/pack/pack-0.idx", idx),
        (".git/objects/pack/pack-0.pack", pack),
    ];
    for (path, len) in generated {
        // The pack's real name is 40 or 64 hex digits longer.
        encoded = encoded
            .saturating_add(17 + path.len() as u64 + 64)
            .saturating_add(len);
        charge = charge.saturating_add(pages(len));
    }
    // HEAD, config, refs/heads/main and shallow: paths under 32 bytes,
    // contents under 256, a page each.
    encoded = encoded.saturating_add(4 * (17 + 32 + 256));
    charge = charge.saturating_add(4 * page);
    Ok(Listed { encoded, charge })
}

/// The base pages a tmpfs file of one byte takes: one. A host whose
/// shmem huge pages are forced on every tmpfs (`shmem_enabled` `force`),
/// or whose tmpfs mounts default to huge pages, charges such a file a
/// whole huge folio, and the pod's workspace, mounted without `huge=`,
/// holds far less than [`Footprint`] says.
pub const PROBE_FILES: u64 = 16;

/// Whether `used` bytes of a workspace holding [`PROBE_FILES`] files of
/// one byte are base pages of `page` bytes.
pub fn charges_base_pages(used: u64, page: u64) -> bool {
    used <= PROBE_FILES * page
}

/// The probe of the agent pod's workspace on this host: a pod of the
/// fixture's limits whose workspace holds [`PROBE_FILES`] files of one
/// byte, and `df` of it. `Ok(None)` for base pages, `Ok(Some(used))` for
/// a host that charges more, `Err` when the probe could not run.
pub fn huge_page_probe(
    sandbox: &dyn Sandbox,
    image: &NodeImage,
    page: u64,
) -> Result<Option<u64>, String> {
    let entries = (0..PROBE_FILES).map(|k| {
        let path = TreePath::parse(format!("f{k:02}").as_bytes()).expect("a path");
        (path, Kind::File, b"x".to_vec())
    });
    let workspace = Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES)
        .map_err(|e| format!("the probe's workspace: {e:?}"))?;
    let spec = SandboxSpec {
        phase: Phase::Agent,
        containers: agent_pod(image, FIXTURE_AGENT_POD).containers,
        workspace: WorkspaceBytes::new(workspace.encode()),
        dependencies: vec![],
        brokers: vec![],
        limits: FIXTURE_AGENT_POD,
        user: AGENT_USER,
    };
    let id = sandbox
        .create(&spec)
        .map_err(|e| format!("the probe pod: {e}"))?;
    let out = sandbox.exec(
        &id,
        &boneli_app::Command {
            container: name("app"),
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "df -k /workspace | tail -n 1".to_owned()],
            environment: image.env.clone(),
        },
        &Limits {
            wall_ms: 30_000,
            output_bytes: 4096,
        },
    );
    let destroyed = sandbox.destroy(&id);
    let out = out.map_err(|e| format!("the probe's df: {e}"))?;
    destroyed.map_err(|e| format!("the probe pod's destroy: {e}"))?;
    let used = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .nth(2)
        .and_then(|k| k.parse::<u64>().ok())
        .map(|k| k * 1024)
        .ok_or("the probe's df printed no used size")?;
    Ok((!charges_base_pages(used, page)).then_some(used))
}

/// The agent's pod: `node:22` as one container, `limits`, the image's
/// environment.
pub fn agent_pod(image: &NodeImage, limits: PodLimits) -> Environment {
    Environment {
        containers: vec![ContainerSpec {
            name: name("app"),
            rootfs: image.rootfs.clone(),
        }],
        dependencies: Vec::new(),
        services: Vec::new(),
        limits,
        user: AGENT_USER,
        base_environment: image.env.clone(),
    }
}

/// A row's agent pod, from its commit's snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentPod {
    Sized {
        limits: PodLimits,
        footprint: Footprint,
    },
    /// Over the workspace's node cap (no footprint: no snapshot was
    /// taken) or the row policy's pod maxima: the row is `too-large`.
    TooLarge {
        why: Oversized,
        footprint: Option<Footprint>,
    },
    /// The host charges the workspace tmpfs more than base pages
    /// ([`huge_page_probe`]): no size holds there, so the row is void for
    /// the host, before any build.
    HugePages { used: u64 },
    /// The snapshot failed for another reason or is no workspace: the job
    /// would fail on it before claude, so the row is void for the port.
    Unknown,
}

impl AgentPod {
    /// The pod of `checkout`, whose tree `git` listed as `files` and whose
    /// snapshot `listed` bounds: over the node cap or [`SNAPSHOT_MAX`] by
    /// those, before any snapshot, else from its snapshot by `git`, under
    /// `max`, with pages of `page` bytes. `listed` is `None` when the
    /// bounds could not be read; no snapshot is taken then.
    pub fn of_checkout(
        git: &dyn Git,
        checkout: &CheckoutId,
        files: &TreeFiles,
        listed: Option<Listed>,
        max: &PodLimits,
        page: u64,
    ) -> AgentPod {
        if let Some(why) = nodes_over_cap(files) {
            return AgentPod::TooLarge {
                why,
                footprint: None,
            };
        }
        let Some(listed) = listed else {
            return AgentPod::Unknown;
        };
        if let Err(why) = snapshot_ceiling(listed.needed()) {
            return AgentPod::TooLarge {
                why,
                footprint: None,
            };
        }
        let Ok(snapshot) = git.snapshot(checkout) else {
            return AgentPod::Unknown;
        };
        let encoded = u64::try_from(snapshot.len()).unwrap_or(u64::MAX);
        let Some(footprint) = Footprint::of_snapshot(&snapshot, page) else {
            return AgentPod::Unknown;
        };
        drop(snapshot);
        if let Err(why) = snapshot_ceiling(encoded) {
            return AgentPod::TooLarge {
                why,
                footprint: Some(footprint),
            };
        }
        AgentPod::of_footprint(footprint, max)
    }

    pub fn of_footprint(footprint: Footprint, max: &PodLimits) -> AgentPod {
        match agent_pod_limits(footprint, max) {
            Ok(limits) => AgentPod::Sized { limits, footprint },
            Err(why) => AgentPod::TooLarge {
                why,
                footprint: Some(footprint),
            },
        }
    }

    /// The limits of a sized pod.
    pub fn limits(&self) -> Option<PodLimits> {
        match self {
            AgentPod::Sized { limits, .. } => Some(*limits),
            _ => None,
        }
    }

    /// The row block's line.
    pub fn line(&self) -> String {
        match self {
            AgentPod::Sized { limits, footprint } => format!(
                "sized: snapshot {} bytes in pages, {} inodes; workspace_bytes {}, \
                 workspace_inodes {}, memory_bytes {}",
                footprint.charge,
                footprint.inodes,
                limits.workspace_bytes,
                limits.workspace_inodes,
                limits.memory_bytes
            ),
            AgentPod::TooLarge { why, footprint } => {
                let (needed, max) = match *why {
                    Oversized::Nodes { needed, max }
                    | Oversized::Snapshot { needed, max }
                    | Oversized::WorkspaceBytes { needed, max }
                    | Oversized::WorkspaceInodes { needed, max }
                    | Oversized::Memory { needed, max } => (needed, max),
                };
                match footprint {
                    Some(footprint) => format!(
                        "too large: snapshot {} bytes in pages, {} inodes; {} {needed} over {max}",
                        footprint.charge,
                        footprint.inodes,
                        why.field()
                    ),
                    None => format!(
                        "too large: no snapshot; {} {needed} over {max}",
                        why.field()
                    ),
                }
            }
            AgentPod::HugePages { used } => format!(
                "host: {PROBE_FILES} files of one byte took {used} bytes of the workspace tmpfs, \
                 not base pages"
            ),
            AgentPod::Unknown => "unknown: the snapshot or its bounds failed".to_owned(),
        }
    }
}

/// The host's page size by `getconf PAGESIZE`, or [`DEFAULT_PAGE`] when it
/// does not answer with a power of two.
pub fn page_size() -> u64 {
    Command::new("getconf")
        .arg("PAGESIZE")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| t.trim().parse::<u64>().ok())
        .filter(|p| p.is_power_of_two() && *p >= 4096)
        .unwrap_or(DEFAULT_PAGE)
}
