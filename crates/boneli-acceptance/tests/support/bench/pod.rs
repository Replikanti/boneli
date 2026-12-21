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
//! a commit over them is the class `too-large`, not a void.

use std::process::Command;

use boneli_agent_claude_code::Environment;
use boneli_app::{CheckoutId, ContainerSpec, Git, PodLimits};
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
    WorkspaceBytes { needed: u64, max: u64 },
    WorkspaceInodes { needed: u64, max: u64 },
    Memory { needed: u64, max: u64 },
}

impl Oversized {
    /// The field, for the row's block.
    pub fn field(self) -> &'static str {
        match self {
            Oversized::WorkspaceBytes { .. } => "workspace_bytes",
            Oversized::WorkspaceInodes { .. } => "workspace_inodes",
            Oversized::Memory { .. } => "memory_bytes",
        }
    }
}

/// The agent's pod for a commit of `footprint` (ADR-078 D6): the fixture's
/// pod with the snapshot's charge added to its workspace and its memory
/// and the snapshot's inodes added to its inodes, so the job keeps the
/// fixture's 64 MiB, 10,000 inodes and 4 GiB beside the repository.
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
    let workspace_inodes = base.workspace_inodes.saturating_add(footprint.inodes);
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
    /// Over the row policy's pod maxima: the row is `too-large`.
    TooLarge {
        why: Oversized,
        footprint: Footprint,
    },
    /// The snapshot failed or is no workspace: the job would fail on it
    /// before claude, so the row is void for the port.
    Unknown,
}

impl AgentPod {
    /// The pod of `checkout`'s snapshot by `git`, under `max`, with pages
    /// of `page` bytes.
    pub fn of_checkout(
        git: &dyn Git,
        checkout: &CheckoutId,
        max: &PodLimits,
        page: u64,
    ) -> AgentPod {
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
            Err(why) => AgentPod::TooLarge { why, footprint },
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
                    Oversized::WorkspaceBytes { needed, max }
                    | Oversized::WorkspaceInodes { needed, max }
                    | Oversized::Memory { needed, max } => (needed, max),
                };
                format!(
                    "too large: snapshot {} bytes in pages, {} inodes; {} {needed} over {max}",
                    footprint.charge,
                    footprint.inodes,
                    why.field()
                )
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
