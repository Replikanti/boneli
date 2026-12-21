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

use std::process::Command;

use boneli_agent_claude_code::Environment;
use boneli_app::{CheckoutId, ContainerSpec, Git, PodLimits, TreeFiles, TreePath};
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

/// The nodes the snapshot of a tree of `files` makes, counted as the
/// snapshot counts them against its cap (`Workspace::from_sorted`,
/// `Workspace::nodes`): every entry, every implied directory and the
/// generated `.git`. A gitlink, which the snapshot leaves out, counts as
/// an entry here, so the count is at most a few nodes high, never low.
/// `None` when the paths make no workspace; the snapshot then fails too.
pub fn snapshot_nodes(files: &TreeFiles) -> Option<u64> {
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
    let workspace = Workspace::<TreeRule>::from_sorted(
        paths.into_iter().map(|p| (p, Kind::File, Vec::new())),
        usize::MAX,
    )
    .ok()?;
    u64::try_from(workspace.nodes()).ok()
}

/// Whether the snapshot of `files` would pass the workspace's node cap
/// ([`DEFAULT_MAX_NODES`], which `Git::snapshot` names in no typed
/// error), and by how much. Preflight refuses a drawn row by the same
/// count, so a drawn row meets it here only if preflight was skipped.
pub fn nodes_over_cap(files: &TreeFiles) -> Option<Oversized> {
    let max = u64::try_from(DEFAULT_MAX_NODES).unwrap_or(u64::MAX);
    snapshot_nodes(files)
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
    /// The snapshot failed for another reason or is no workspace: the job
    /// would fail on it before claude, so the row is void for the port.
    Unknown,
}

impl AgentPod {
    /// The pod of `checkout`, whose tree `git` listed as `files`: over the
    /// node cap by that listing, before any snapshot, else from its
    /// snapshot by `git`, under `max`, with pages of `page` bytes.
    pub fn of_checkout(
        git: &dyn Git,
        checkout: &CheckoutId,
        files: &TreeFiles,
        max: &PodLimits,
        page: u64,
    ) -> AgentPod {
        if let Some(why) = nodes_over_cap(files) {
            return AgentPod::TooLarge {
                why,
                footprint: None,
            };
        }
        let Some(footprint) = git
            .snapshot(checkout)
            .ok()
            .and_then(|s| Footprint::of_snapshot(&s, page))
        else {
            return AgentPod::Unknown;
        };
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
            AgentPod::Unknown => "unknown: the snapshot failed".to_owned(),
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
