//! Reading the trees a pod wrote: `copy_out`, `export`,
//! `export_with_skipped` and `seal`'s copier (ADR-042, D5 and D6;
//! ADR-089).
//!
//! The workspace is agent-written, and the runner that reads it holds the
//! git token, so nothing here follows what the tree holds:
//!
//! - Every name is resolved through [`open_beneath`], with
//!   `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
//!   RESOLVE_NO_XDEV`, one component at a time from a directory descriptor
//!   the walk holds; `copy_out` resolves its whole path in one call. A
//!   symlink is never passed, a mount point never crossed.
//! - An entry is first opened as itself (`O_PATH`, which never blocks on a
//!   FIFO and never reaches a device driver) and classified by `fstat` on
//!   that descriptor, never by name or by `d_type`. A file or directory is
//!   then opened again by name with `O_NOFOLLOW | O_NONBLOCK` and must be
//!   the same inode, a symlink is read with `readlinkat(fd, "")` and
//!   carried raw.
//! - FIFOs, sockets, devices (the 0:0 whiteout included) and empty
//!   directories are skipped, as git skips them (ADR-010 left this to #8);
//!   [`export_with_skipped`] lists them beside the export, each at its
//!   path with its kind, from the same walk, charged against the byte cap
//!   as an empty file's entry (ADR-089). A type the walk does not know
//!   fails it. A mount point (`EXDEV`, a dependency bind) is not part of
//!   the workspace and is skipped, never listed, with what lies beneath
//!   it. A hardlink is read as its content, once per name. A file is `x`
//!   when its owner may execute it, else `f`; the setuid, setgid and
//!   sticky bits do not count.
//! - Siblings are taken in the order of a git tree, where a directory sorts
//!   as `name/`, so the entries come out in the byte order of their full
//!   paths; the export encodes each into its output as it comes, under the
//!   checks `Workspace::from_sorted` makes, so it holds its bytes once.
//! - [`Caps`] bounds the nodes (files, symlinks and the directories they
//!   imply, as the format counts them), the names the walk looks at and
//!   the bytes of the export; a path longer than [`PATH_MAX`] is refused.
//! - A walk holds at most 34 directory descriptors whatever the depth
//!   (`HELD_MAX`): its top level, one every 64 levels and the level it is
//!   in; any other level is opened again beneath the checkpoint above it
//!   when the walk returns to it.
//!
//! The pod is frozen (`Cgroup::freeze`) while any of this runs, so the tree
//! does not change under the walk; the inode checks catch a tree that
//! changed anyway, and every function fails closed on what it does not
//! expect. Freezing and the per-pod lock are the pod's (part 6). A seal's
//! walk also stops, failing closed, once the pod is being destroyed
//! (ADR-057, D4); the export's runs to its end.

use std::cmp;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use boneli_app::{
    FaultOrigin, RelativePath, SandboxError, SkippedKind, SkippedNode, TreePath, TreePathProblem,
    overlapping_paths,
};
use boneli_sys::fs::{Met, Open, open_beneath, read_dir, read_link};
use boneli_workspace::{DEFAULT_MAX_NODES, Kind, MAGIC, PathRule};

/// The tree path rule (ADR-018): [`TreePath::parse`] and
/// [`TreePath::is_repository_metadata`], as the git adapter's rule
/// (ADR-042, D1). A test pins the two to each other.
#[derive(Clone, Copy, Debug)]
pub struct TreeRule;

impl PathRule for TreeRule {
    type Path = TreePath;
    type Problem = TreePathProblem;

    fn check(path: &[u8]) -> Result<TreePath, TreePathProblem> {
        TreePath::parse(path)
    }

    fn is_metadata(path: &[u8]) -> bool {
        // A path the rule refuses is no entry's path; were it asked, it
        // counts as metadata, which fails closed for every caller.
        TreePath::parse(path).map_or(true, |p| p.is_repository_metadata())
    }

    fn bytes(path: &TreePath) -> &[u8] {
        path.as_bytes()
    }
}

/// A workspace under the tree path rule.
pub type Workspace = boneli_workspace::Workspace<TreeRule>;

/// The longest path a walk accepts, in bytes: `PATH_MAX` (4,096) less its
/// NUL. The git adapter writes every exported path onto the host with
/// path-based calls (`materialize`, ADR-010 D3) and git does the same, and
/// both fail with ENAMETOOLONG past it, so a longer path could never reach
/// a diff. It also bounds a walk's depth, at 2,048 directories of a
/// one-byte name each, and with it the checkpoints a walk keeps open
/// (`CHECKPOINT`).
pub const PATH_MAX: usize = 4095;

/// The bytes of an encoded entry besides its path and data: the kind byte
/// and the two 8-byte lengths (ADR-010, D2).
pub const ENTRY_BYTES: u64 = 17;

/// The longest path of the largest measured candidate tree, in bytes
/// (ADR-010, D2).
pub const LONGEST_PATH: u64 = 242;

/// The export's byte budget beyond the file data (ADR-042, D5): the node
/// cap ([`DEFAULT_MAX_NODES`], 200,000) times [`ENTRY_BYTES`] plus
/// [`LONGEST_PATH`], 259 bytes, which is 51,800,000. File data is already
/// bounded by the workspace's tmpfs; this budget bounds what the tmpfs
/// size does not, the paths and the link targets. Without it a hostile
/// tree at the node cap reaches 200,000 × (17 + 4,096 + 4,095) =
/// 1,641,600,000 bytes of metadata.
pub const METADATA_BUDGET: u64 = DEFAULT_MAX_NODES as u64 * (ENTRY_BYTES + LONGEST_PATH);

/// The node cap of a seal (ADR-057): 1,000,000 files, symlinks and the
/// directories they imply, over all the sealed paths. A dependency tree is
/// no workspace (its layer is mounted, never decoded), and the largest
/// estimated install of the first stacks, ≈ 346,000 nodes, is past the
/// format's 200,000; 1,000,000 is 2.9 times that estimate.
pub const MAX_SEAL_NODES: usize = 1_000_000;

/// The seal's byte budget beyond the file data (ADR-057): [`MAX_SEAL_NODES`]
/// times [`ENTRY_BYTES`] plus [`LONGEST_PATH`], 259 bytes, which is
/// 259,000,000, the export's [`METADATA_BUDGET`] at the seal's node cap.
pub const SEAL_METADATA_BUDGET: u64 = MAX_SEAL_NODES as u64 * (ENTRY_BYTES + LONGEST_PATH);

/// What the seal charges every node it creates beyond the blocks the file
/// system reports for it (ADR-064, D1): one 4 KiB block. It covers what
/// `st_blocks` does not show, the inode and, on btrfs, the metadata items
/// of a node. Derived from ADR-057's samples of 255-byte names: btrfs's
/// largest such share is 3,440 bytes raw (1,720 logical, twice in DUP
/// metadata), xfs's the 512-byte inode outside `di_nblocks`, ext4's 0 (its
/// inode table is preallocated). 4,096 is 19 % above the largest. It is
/// charged before the node is created, so a seal holds at most the budget
/// plus one node's blocks.
pub const NODE_METADATA_CHARGE: u64 = 4_096;

/// The seal charges one byte per this many bytes of a node's blocks on
/// top of them (ADR-064, D1), for btrfs's data checksums, whose items grow
/// with a file and so cannot come out of [`NODE_METADATA_CHARGE`]. The
/// widest checksum `mkfs.btrfs --csum` offers, sha256 or blake2, stores 32
/// bytes per 4,096-byte block, 64 raw with DUP metadata, 1/64; 1/32 is
/// twice that, the rest for the items of extents FIEMAP maps as one
/// (physically adjacent ones btrfs keeps apart, such as compression's
/// 128 KiB pieces). So no checksum choice under-charges while metadata is
/// kept twice (crc32c's 4 bytes would be 1/512).
pub const DATA_CHECKSUM_DIVISOR: u64 = 32;

/// What the seal charges for every extent of a file past its first
/// (ADR-064, D1): the items btrfs keeps outside `st_blocks` for an extent,
/// its `EXTENT_DATA`, its `EXTENT_ITEM` and a checksum item of its own,
/// written twice in DUP metadata: at most 448 bytes raw beyond the
/// checksum on the fixtures of ADR-064 D5. A btrfs whose unallocated space
/// is gone splits a file at its free holes, into extents as small as one
/// block, which [`DATA_CHECKSUM_DIVISOR`]'s share does not cover.
pub const EXTENT_CHARGE: u64 = 512;

/// The smallest extent on a file system of 4 KiB blocks or larger: an
/// extent maps at least one block, so a file whose blocks take `b` bytes
/// has at most `b` / this many extents, rounded up ([`most_extents`]), and
/// one of at most this many bytes has at most one, whose items the fixed
/// charge covers (ADR-064, D1).
pub const ONE_EXTENT_BYTES: u64 = 4_096;

/// A file whose blocks take more than this many bytes has its extents
/// counted with FIEMAP, which waits for the file's write-back; one whose
/// blocks take at most this many is charged [`most_extents`] of them
/// unasked, which can only over-count (ADR-064, D1).
pub const FIEMAP_ABOVE_BYTES: u64 = 262_144;

/// The most extents a file whose blocks take `bytes` bytes can have on a
/// file system of 4 KiB blocks or larger: one per [`ONE_EXTENT_BYTES`],
/// rounded up (ADR-064, D1).
pub fn most_extents(bytes: u64) -> u64 {
    bytes.div_ceil(ONE_EXTENT_BYTES)
}

/// The charge of `bytes` bytes of a node's blocks: those bytes and
/// 1/[`DATA_CHECKSUM_DIVISOR`] of them, rounded up (ADR-064, D1); `None`
/// past 2^64.
pub fn data_charge(bytes: u64) -> Option<u64> {
    bytes.checked_add(bytes.div_ceil(DATA_CHECKSUM_DIVISOR))
}

/// What a seal's disk charge is bounded by (ADR-073, D2): the per-layer
/// budget (ADR-064) and the grant the seal took of the adapter's total
/// layer disk budget, at most the per-layer budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealBudget {
    /// The per-layer budget,
    /// [`LinuxSandboxConfig::layer_disk_budget`](crate::LinuxSandboxConfig::layer_disk_budget).
    pub layer: u64,
    /// The total layer disk budget,
    /// [`LinuxSandboxConfig::total_layer_disk_budget`](crate::LinuxSandboxConfig::total_layer_disk_budget).
    pub total: u64,
    /// What the seal was granted of the total.
    pub granted: u64,
}

impl SealBudget {
    /// The per-layer budget `budget` alone: a grant of all of it.
    pub fn layer_only(budget: u64) -> SealBudget {
        SealBudget {
            layer: budget,
            total: u64::MAX,
            granted: budget,
        }
    }

    /// The bound the charge may reach: the smaller of the two.
    fn limit(&self) -> u64 {
        self.granted.min(self.layer)
    }

    /// The refusal past [`SealBudget::limit`]: the total's where the grant
    /// is below the per-layer budget, else the per-layer budget's, also
    /// on a tie.
    pub(crate) fn over(&self) -> Problem {
        if self.granted < self.layer {
            Problem::TotalDiskBudget {
                max: self.total,
                granted: self.granted,
            }
        } else {
            Problem::DiskBudget { max: self.layer }
        }
    }
}

/// A seal's disk charge against its budget (ADR-064): every node's fixed
/// [`NODE_METADATA_CHARGE`] and the [`data_charge`] of its blocks. The
/// running total never passes the bound, the smaller of the per-layer
/// budget and the seal's grant of the total (ADR-073): a charge that would
/// is refused, and so is one past 2^64.
#[derive(Debug)]
pub(crate) struct DiskMeter {
    budget: SealBudget,
    charged: u64,
}

impl DiskMeter {
    pub(crate) fn new(budget: SealBudget) -> DiskMeter {
        DiskMeter { budget, charged: 0 }
    }

    /// The refusal past the bound, naming the bound that binds.
    fn over(&self) -> Problem {
        self.budget.over()
    }

    /// Adds `charge`, which is `None` when it passed 2^64 already.
    fn add(&mut self, charge: Option<u64>) -> Result<(), Problem> {
        let total = charge
            .and_then(|c| self.charged.checked_add(c))
            .ok_or_else(|| self.over())?;
        if total > self.budget.limit() {
            return Err(self.over());
        }
        self.charged = total;
        Ok(())
    }

    /// Adds `charge` bytes as they are, for the tests of the bound.
    #[cfg(test)]
    pub(crate) fn add_exact(&mut self, charge: u64) -> Result<(), Problem> {
        self.add(Some(charge))
    }

    /// The fixed charge of a node about to be created.
    pub(crate) fn node(&mut self) -> Result<(), Problem> {
        self.add(Some(NODE_METADATA_CHARGE))
    }

    /// Takes back the fixed charge of a node that was not created after
    /// all (a directory that was there already).
    fn refund_node(&mut self) {
        self.charged = self.charged.saturating_sub(NODE_METADATA_CHARGE);
    }

    /// The charge of a node's `st_blocks`, in units of 512 bytes.
    pub(crate) fn blocks(&mut self, st_blocks: u64) -> Result<(), Problem> {
        self.add(st_blocks.checked_mul(512).and_then(data_charge))
    }

    /// The charge of a file's `extents` past its first.
    pub(crate) fn extents(&mut self, extents: u64) -> Result<(), Problem> {
        self.add(extents.saturating_sub(1).checked_mul(EXTENT_CHARGE))
    }

    /// What the bound leaves.
    fn room(&self) -> u64 {
        self.budget.limit().saturating_sub(self.charged)
    }

    /// The total charged.
    pub(crate) fn charged(&self) -> u64 {
        self.charged
    }
}

/// The bounds of a walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Files, symlinks and the directories they imply, together, as
    /// `Workspace::nodes` counts them.
    pub nodes: usize,
    /// Names the walk looks at, the skipped ones included: each costs an
    /// open and an `fstat`, whether it is exported or not.
    pub names: usize,
    /// Bytes of the encoded export, [`MAGIC`] included; for a seal, the
    /// same count over the entries it copies, without the magic.
    pub bytes: u64,
}

impl Caps {
    /// The caps of a pod whose workspace tmpfs holds `workspace_bytes`
    /// (ADR-042, D5): the node cap of the format, [`DEFAULT_MAX_NODES`]
    /// (ADR-010, D2); twice as many names, so a tree at the node cap may
    /// hold as many names again that git would skip (FIFOs, sockets,
    /// devices, empty directories, mount points), which a checkout holds
    /// none of; and `workspace_bytes` + [`METADATA_BUDGET`] bytes. `None`
    /// when that sum passes 2^64.
    pub fn for_workspace(workspace_bytes: u64) -> Option<Caps> {
        Some(Caps {
            nodes: DEFAULT_MAX_NODES,
            names: 2 * DEFAULT_MAX_NODES,
            bytes: workspace_bytes.checked_add(METADATA_BUDGET)?,
        })
    }

    /// The caps of a seal of a pod whose workspace tmpfs holds
    /// `workspace_bytes` (ADR-057, amending ADR-042 D5 for the seal only):
    /// [`MAX_SEAL_NODES`] nodes, twice as many names, for the reason
    /// [`Caps::for_workspace`] gives, and `workspace_bytes` +
    /// [`SEAL_METADATA_BUDGET`] bytes. `None` when that sum passes 2^64.
    /// The export and `copy_out` keep [`Caps::for_workspace`].
    pub fn for_seal(workspace_bytes: u64) -> Option<Caps> {
        Some(Caps {
            nodes: MAX_SEAL_NODES,
            names: 2 * MAX_SEAL_NODES,
            bytes: workspace_bytes.checked_add(SEAL_METADATA_BUDGET)?,
        })
    }
}

/// Why a path of a tree was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// It is a symlink, or a parent is, and nothing here follows one.
    Symlink,
    /// It is a mount point or lies beneath one (a dependency bind), which
    /// is not part of the workspace.
    MountPoint,
    /// It is a FIFO, a socket or a device, not a regular file.
    Special,
    /// Its file type (`st_mode & S_IFMT`) is none the walk knows: no
    /// directory, regular file, symlink, FIFO, socket or device (ADR-089,
    /// D1). Linux has no other today, so this fails closed only.
    UnknownType {
        /// The type bits.
        mode: u32,
    },
    /// It is not a directory of the workspace (a seal path).
    NotADirectory,
    /// The file or directory cannot be read (its mode).
    Unreadable,
    /// It is another inode or kind than a moment before: the tree changed
    /// during the walk.
    Changed,
    /// A sealed directory holds no file and no symlink.
    NoEntries,
    /// A seal was asked for no path.
    NoPaths,
    /// A seal path is equal to or nested with this other one.
    Overlap {
        /// The other path.
        other: Vec<u8>,
    },
    /// More nodes than the cap.
    TooManyNodes {
        /// The cap.
        max: usize,
    },
    /// More names than the cap.
    TooManyNames {
        /// The cap.
        max: usize,
    },
    /// More bytes than the cap.
    TooManyBytes {
        /// The cap.
        max: u64,
    },
    /// A path longer than [`PATH_MAX`].
    PathTooLong {
        /// The cap.
        max: usize,
    },
    /// The layer would take more disk than its budget, as the seal
    /// charges it (ADR-064).
    DiskBudget {
        /// The budget.
        max: u64,
    },
    /// The layer would make the adapter's sealed layers take more disk
    /// than the total layer disk budget, as their seals charge them: the
    /// seal's grant of the total ran out before the per-layer budget
    /// (ADR-073).
    TotalDiskBudget {
        /// The total.
        max: u64,
        /// What this seal was granted of it.
        granted: u64,
    },
    /// The seal's target is not a new, empty directory of mode 0700.
    Target,
    /// A seal's walk stopped here because the pod is being destroyed
    /// (ADR-057).
    Stopped,
    /// The entries do not form a workspace (a bug of the walk).
    Format(String),
    /// A call failed.
    Io {
        /// The call.
        call: &'static str,
        /// Its error.
        detail: String,
    },
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::Symlink => f.write_str("is or passes a symlink, which is never followed"),
            Problem::MountPoint => f.write_str(
                "is or lies beneath a mount point (a dependency), which is not part of the workspace",
            ),
            Problem::Special => f.write_str("is a FIFO, a socket or a device, not a file"),
            Problem::UnknownType { mode } => {
                write!(f, "is of a file type the walk does not know ({mode:o})")
            }
            Problem::NotADirectory => f.write_str("is not a directory of the workspace"),
            Problem::Unreadable => f.write_str("cannot be read (its mode)"),
            Problem::Changed => f.write_str("changed while it was read"),
            Problem::NoEntries => f.write_str("holds no file and no symlink"),
            Problem::NoPaths => f.write_str("a seal needs at least one path"),
            Problem::Overlap { other } => {
                write!(f, "overlaps the path \"{}\"", other.escape_ascii())
            }
            Problem::TooManyNodes { max } => write!(
                f,
                "makes more than {max} files, symlinks and directories (the node cap)"
            ),
            Problem::TooManyNames { max } => write!(f, "makes the walk see more than {max} names"),
            Problem::TooManyBytes { max } => write!(f, "makes more than {max} bytes"),
            Problem::PathTooLong { max } => write!(f, "is longer than {max} bytes"),
            Problem::DiskBudget { max } => write!(
                f,
                "makes the layer take more than {max} bytes of disk as the seal charges it \
                 (the layer disk budget)"
            ),
            Problem::TotalDiskBudget { max, granted } => write!(
                f,
                "makes the sealed layers take more than {max} bytes of disk as their seals \
                 charge them (the total layer disk budget; this seal was granted {granted} \
                 bytes of it)"
            ),
            Problem::Target => {
                f.write_str("the target is not a new, empty directory of mode 0700")
            }
            Problem::Stopped => f.write_str("was not copied: the sandbox is being destroyed"),
            Problem::Format(why) => write!(f, "does not form a workspace: {why}"),
            Problem::Io { call, detail } => write!(f, "{call} failed: {detail}"),
        }
    }
}

/// An error of a tree read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
    /// `copy_out`: nothing is at the path, a parent is a file, or it is a
    /// directory: the workspace has no file there.
    NotFound,
    /// The path was refused or could not be read.
    Refused {
        /// The path, relative to the workspace; empty for its root.
        path: Vec<u8>,
        /// Why.
        problem: Problem,
    },
}

impl TreeError {
    fn at(path: &[u8], problem: Problem) -> TreeError {
        TreeError::Refused {
            path: path.to_vec(),
            problem,
        }
    }
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TreeError::NotFound => f.write_str("the workspace has no file at this path"),
            TreeError::Refused { path, problem } if path.is_empty() => {
                write!(f, "the workspace {problem}")
            }
            TreeError::Refused { path, problem } => {
                write!(f, "\"{}\" {problem}", path.escape_ascii())
            }
        }
    }
}

impl std::error::Error for TreeError {}

impl Problem {
    /// Whose the problem is (ADR-087): a tree the workload left that the
    /// read refuses (a link, a mode it cannot read, a cap it passes) is the
    /// workload's, so the export of such a tree is judged as its seal is; a
    /// failing call, a budget other layers share, a target or a walk of the
    /// runner's, a destroy and a tree that changed while it was read are
    /// the host's. Every read is of a frozen pod (ADR-042, D5; the seal
    /// too, inside `Pod::read`), and three of the `Changed` sites look at
    /// the seal's own layer directory, so only the host changes either.
    pub fn origin(&self) -> FaultOrigin {
        match self {
            Problem::Symlink
            | Problem::MountPoint
            | Problem::Special
            | Problem::NotADirectory
            | Problem::Unreadable
            | Problem::NoEntries
            | Problem::NoPaths
            | Problem::Overlap { .. }
            | Problem::TooManyNodes { .. }
            | Problem::TooManyNames { .. }
            | Problem::TooManyBytes { .. }
            | Problem::PathTooLong { .. }
            | Problem::DiskBudget { .. } => FaultOrigin::Workload,
            // A file type the walk does not know is the walk's gap, not
            // a node the workload can make (ADR-089, D1): fail closed.
            Problem::UnknownType { .. }
            | Problem::Changed
            | Problem::TotalDiskBudget { .. }
            | Problem::Target
            | Problem::Stopped
            | Problem::Format(_)
            | Problem::Io { .. } => FaultOrigin::Host,
        }
    }
}

impl TreeError {
    /// The port's error: `NotFound` stays `NotFound`; every refusal is
    /// `Failed` with the error's text, which is never blank (ADR-004, D4),
    /// and the problem's origin.
    pub fn into_sandbox(self) -> SandboxError {
        match self {
            TreeError::NotFound => SandboxError::NotFound,
            TreeError::Refused { ref problem, .. } => SandboxError::Failed {
                origin: problem.origin(),
                detail: self.to_string(),
            },
        }
    }
}

/// What a failed call of `boneli-sys` means for the path; `caps` names the
/// name cap a listing ran into.
fn problem_of(call: &'static str, e: &boneli_sys::Error, caps: &Caps) -> Problem {
    if let boneli_sys::Error::TooManyEntries { .. } = e {
        return Problem::TooManyNames { max: caps.names };
    }
    match Met::of(e) {
        Met::Symlink => Problem::Symlink,
        Met::MountPoint => Problem::MountPoint,
        Met::Denied => Problem::Unreadable,
        Met::Nothing | Met::NotADirectory | Met::Other => Problem::Io {
            call,
            detail: e.to_string(),
        },
    }
}

fn io_problem(call: &'static str, e: &io::Error) -> Problem {
    Problem::Io {
        call,
        detail: e.to_string(),
    }
}

/// `copy_out`: the content of the regular file at `path` in the workspace
/// whose root is the directory `root`, at most `max_bytes` bytes.
///
/// Nothing at the path, a file as a parent, and a directory at the path
/// are [`TreeError::NotFound`]; a symlink at the path or at a parent, a
/// mount point, a FIFO, a socket, a device, a mode that forbids the read
/// and a file longer than `max_bytes` are refused. A FIFO is refused at
/// once, without waiting for a writer.
pub fn read_file(
    root: BorrowedFd<'_>,
    path: &RelativePath,
    max_bytes: u64,
) -> Result<Vec<u8>, TreeError> {
    let bytes = path.as_str().as_bytes();
    // No cap to name: copy_out lists no directory.
    let caps = Caps {
        nodes: 0,
        names: 0,
        bytes: max_bytes,
    };
    let opened = |open: Open| {
        open_beneath(root, bytes, open).map_err(|e| match Met::of(&e) {
            Met::Nothing | Met::NotADirectory => TreeError::NotFound,
            _ => TreeError::at(bytes, problem_of("openat2", &e, &caps)),
        })
    };
    let itself = opened(Open::Path)?;
    let meta = stat(&itself, bytes)?;
    let kind = meta.file_type();
    if kind.is_dir() {
        return Err(TreeError::NotFound);
    }
    if kind.is_symlink() {
        return Err(TreeError::at(bytes, Problem::Symlink));
    }
    if !kind.is_file() {
        return Err(TreeError::at(bytes, Problem::Special));
    }
    let fd = opened(Open::Read)?;
    same(&fd, &meta, bytes)?;
    let mut out = Vec::new();
    File::from(fd)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| TreeError::at(bytes, io_problem("read", &e)))?;
    if out.len() as u64 > max_bytes {
        return Err(TreeError::at(
            bytes,
            Problem::TooManyBytes { max: max_bytes },
        ));
    }
    Ok(out)
}

/// `fstat` of a descriptor this module opened.
fn stat(fd: &OwnedFd, path: &[u8]) -> Result<fs::Metadata, TreeError> {
    let file = File::from(
        fd.try_clone()
            .map_err(|e| TreeError::at(path, io_problem("dup", &e)))?,
    );
    file.metadata()
        .map_err(|e| TreeError::at(path, io_problem("fstat", &e)))
}

/// `fd` is the inode `before` described, and of its kind.
fn same(fd: &OwnedFd, before: &fs::Metadata, path: &[u8]) -> Result<(), TreeError> {
    let now = stat(fd, path)?;
    if now.dev() != before.dev()
        || now.ino() != before.ino()
        || now.file_type() != before.file_type()
    {
        return Err(TreeError::at(path, Problem::Changed));
    }
    Ok(())
}

/// The workspace whose root is the directory `root`, encoded in the
/// workspace format (ADR-010, D2), under `caps`: the export (ADR-042, D5).
/// Repository metadata is carried: the snapshot's `.git` is part of the
/// workspace, and `Git::diff` drops it (ADR-010, D1).
pub fn export(root: BorrowedFd<'_>, caps: &Caps) -> Result<Vec<u8>, TreeError> {
    export_walk(root, caps, false).map(|(bytes, _, _)| bytes)
}

/// [`export`] and the nodes it skipped, from the same walk (ADR-089, D1):
/// every FIFO, socket and device and every directory that holds no name,
/// at its path with its kind, in the order of a git tree
/// ([`SkippedNode::tree_cmp`]), strictly ascending. A mount point and
/// what lies beneath it, a directory that holds any name and the root are
/// not listed. The export's bytes are exactly [`export`]'s.
///
/// Each listed node is charged [`ENTRY_BYTES`] and its path's length
/// against `caps.bytes`, as an empty file at its path would be, and is
/// not counted as a node (ADR-089, D2); a node past the cap is refused
/// with [`Problem::TooManyBytes`] at its path. The listing is reserved
/// once, at `caps.names` entries, so it never grows by a copy.
pub fn export_with_skipped(
    root: BorrowedFd<'_>,
    caps: &Caps,
) -> Result<(Vec<u8>, Vec<SkippedNode>), TreeError> {
    export_walk(root, caps, true).map(|(bytes, skipped, _)| (bytes, skipped))
}

/// What a walk measured, for the tests of its bounds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Measure {
    /// The walk's work counter.
    pub work: u64,
    /// The most directory descriptors the walk held at once.
    pub held: usize,
}

/// [`export`] and what the walk measured.
///
/// The output is reserved once, at `caps.bytes` and one byte more, and
/// every entry is encoded into it as the walk accepts it: a file's data is
/// read straight into the output and held nowhere else, so the export's
/// memory is the output, at most `caps.bytes`, plus the walk's names and
/// path checks. The reservation is address space; its pages become
/// resident as they are written. A reservation the allocator refuses
/// fails the export, it never aborts the runner.
#[cfg(test)]
pub(crate) fn export_measured(
    root: BorrowedFd<'_>,
    caps: &Caps,
) -> Result<(Vec<u8>, Measure), TreeError> {
    export_walk(root, caps, false).map(|(bytes, _, measure)| (bytes, measure))
}

/// The export's walk; with `lists`, the skipped nodes are listed and
/// charged too ([`export_with_skipped`]).
fn export_walk(
    root: BorrowedFd<'_>,
    caps: &Caps,
    lists: bool,
) -> Result<(Vec<u8>, Vec<SkippedNode>, Measure), TreeError> {
    let reserve_failed = |e: std::collections::TryReserveError| {
        TreeError::at(
            b"",
            Problem::Io {
                call: "reserve",
                detail: e.to_string(),
            },
        )
    };
    let reserve = usize::try_from(caps.bytes.saturating_add(1)).unwrap_or(usize::MAX);
    let mut out = Vec::new();
    out.try_reserve_exact(reserve).map_err(reserve_failed)?;
    out.extend_from_slice(MAGIC);
    let mut walk = Walk::new(caps, MAGIC.len() as u64);
    let mut sink = Encode::new(out);
    if lists {
        // Every listed node is a name the walk saw, so at most the name
        // cap: reserved once, address space until it is written.
        let mut skipped = Vec::new();
        skipped
            .try_reserve_exact(caps.names)
            .map_err(reserve_failed)?;
        sink.skipped = Some(skipped);
        walk = walk.listing();
    }
    let top = root
        .try_clone_to_owned()
        .map_err(|e| TreeError::at(b"", io_problem("dup", &e)))?;
    walk.walk(top, b"", &mut sink)?;
    let mut encoded = sink.out;
    if encoded.len() as u64 > caps.bytes {
        return Err(TreeError::at(
            b"",
            Problem::TooManyBytes { max: caps.bytes },
        ));
    }
    encoded.shrink_to_fit();
    let mut skipped = sink.skipped.unwrap_or_default();
    skipped.shrink_to_fit();
    Ok((
        encoded,
        skipped,
        Measure {
            work: walk.work,
            held: walk.max_held,
        },
    ))
}

/// `seal`'s copier (ADR-042, D6): copies each directory of `paths` in the
/// workspace whose root is `root` into `target`, at the same relative
/// path, entry by entry under the rules of [`export`] and one set of
/// `caps` for all of them. `target` must be a new, empty, real directory
/// of mode 0700; its files get mode 0644 or 0755 by their kind, its
/// directories 0755, its symlinks their raw targets.
///
/// Refused: no path, two paths that are equal or nested, a path that is
/// not a directory of the workspace (a symlink, a file, a mount point,
/// nothing), and a directory that holds no file and no symlink. On an
/// error `target` may hold part of the copy; the caller removes it.
///
/// The writes are path-based, as `materialize`'s (ADR-010, D3): within the
/// private 0700 target only a process of the runner's own uid could plant
/// a symlink while the copy runs, and such a process holds everything the
/// runner holds already.
///
/// Once `stop` is set (the pod is being destroyed) the copy fails with
/// [`Problem::Stopped`] at its next look (ADR-057): before every name the
/// walk opens or lists, before every [`COPY_CHUNK`] of a file and before
/// the extent count of a file over [`FIEMAP_ABOVE_BYTES`] (ADR-064).
///
/// Every node the copy creates, `target` included, is charged against
/// `budget` (ADR-064): [`NODE_METADATA_CHARGE`] before it is created and
/// the [`data_charge`] of its `st_blocks` once it is complete, a file or a
/// symlink when it is written and closed, a directory when no later entry
/// lies beneath it; a file of more than [`ONE_EXTENT_BYTES`] also
/// [`EXTENT_CHARGE`] for each extent past its first, the [`most_extents`]
/// of its blocks up to [`FIEMAP_ABOVE_BYTES`] and the extents FIEMAP
/// counts above. The bound is the smaller of `budget`'s per-layer budget
/// and its grant of the total (ADR-073). A node whose fixed charge does not
/// fit is not created, a file's data is copied only up to the room left,
/// and the copy fails at the first charge past the bound, with
/// [`Problem::TotalDiskBudget`] where the grant is below the per-layer
/// budget, else with [`Problem::DiskBudget`]. Returns the layer's charge.
pub fn copy_tree(
    root: BorrowedFd<'_>,
    paths: &[RelativePath],
    target: &Path,
    caps: &Caps,
    stop: &AtomicBool,
    budget: SealBudget,
) -> Result<u64, TreeError> {
    if paths.is_empty() {
        return Err(TreeError::at(b"", Problem::NoPaths));
    }
    if let Some((a, b)) = overlapping_paths(paths) {
        return Err(TreeError::at(
            a.as_str().as_bytes(),
            Problem::Overlap {
                other: b.as_str().as_bytes().to_vec(),
            },
        ));
    }
    check_target(target)?;
    // The base the copy's files are opened beneath again for their extents.
    let dir = File::open(target).map_err(|_| TreeError::at(b"", Problem::Target))?;
    let mut walk = Walk::new(caps, 0).with_stop(stop);
    let mut sink = CopyInto {
        target: target.to_path_buf(),
        dir: dir.into(),
        previous: None,
        stop,
        meter: DiskMeter::new(budget),
        prefix: Vec::new(),
        open: Vec::new(),
        above: Vec::new(),
    };
    // The target is the layer's first node; the caller created it.
    sink.meter.node().map_err(|p| TreeError::at(b"", p))?;
    for path in paths {
        let bytes = path.as_str().as_bytes();
        let not_dir = |e: boneli_sys::Error| match Met::of(&e) {
            Met::Nothing | Met::NotADirectory => TreeError::at(bytes, Problem::NotADirectory),
            _ => TreeError::at(bytes, problem_of("openat2", &e, caps)),
        };
        let itself = open_beneath(root, bytes, Open::Path).map_err(not_dir)?;
        let meta = stat(&itself, bytes)?;
        if meta.file_type().is_symlink() {
            return Err(TreeError::at(bytes, Problem::Symlink));
        }
        if !meta.file_type().is_dir() {
            return Err(TreeError::at(bytes, Problem::NotADirectory));
        }
        let dir = open_beneath(root, bytes, Open::Directory).map_err(not_dir)?;
        same(&dir, &meta, bytes)?;
        sink.previous = None;
        sink.prefix = bytes.to_vec();
        if walk.walk(dir, bytes, &mut sink)? == 0 {
            return Err(TreeError::at(bytes, Problem::NoEntries));
        }
        sink.end_path()?;
    }
    sink.end()
}

/// `target` is a real directory (not a symlink to one), mode 0700, empty.
fn check_target(target: &Path) -> Result<(), TreeError> {
    let refused = || TreeError::at(b"", Problem::Target);
    let meta = fs::symlink_metadata(target).map_err(|_| refused())?;
    if !meta.file_type().is_dir() || meta.permissions().mode() & 0o7777 != 0o700 {
        return Err(refused());
    }
    let mut listing = fs::read_dir(target).map_err(|_| refused())?;
    if listing.next().is_some() {
        return Err(refused());
    }
    Ok(())
}

/// What the walk does with an entry it accepted.
trait Sink {
    /// The regular file at `path`, read from `file`: reads at most
    /// `limit + 1` bytes and returns how many it read, so a count past
    /// `limit` shows a file over the budget without reading all of it.
    fn file(&mut self, path: &[u8], exec: bool, file: File, limit: u64) -> Result<u64, TreeError>;

    /// The symlink at `path` with its raw target.
    fn link(&mut self, path: &[u8], target: Vec<u8>) -> Result<(), TreeError>;

    /// The node at `path` the export skips, of `kind` (ADR-089, D1); the
    /// walk hands it over only when it lists.
    fn skipped(&mut self, path: &[u8], kind: SkippedKind) -> Result<(), TreeError>;
}

/// Bytes a file is read in, into the export's output.
const READ_CHUNK: usize = 64 << 10;

/// The export's sink: every entry encoded into `out` as it comes
/// (ADR-010, D2), after the checks `Workspace::from_sorted` makes, so a
/// walk that broke the format's order or nesting fails closed: each path
/// passes the tree path rule, sorts after the one before it, and lies
/// beneath no earlier entry. The nesting check keeps, as `from_sorted`
/// does, only the earlier paths that are a string prefix of the previous
/// one, at most 4,095 paths of at most [`PATH_MAX`] bytes. With
/// `skipped`, it lists the skipped nodes the walk hands it, each a tree
/// path strictly after the one before in [`SkippedNode::tree_cmp`]'s
/// order, so a walk that broke it fails closed too (ADR-089, D1).
struct Encode {
    out: Vec<u8>,
    previous: Option<Vec<u8>>,
    prefixes: Vec<Vec<u8>>,
    chunk: Vec<u8>,
    skipped: Option<Vec<SkippedNode>>,
}

impl Encode {
    fn new(out: Vec<u8>) -> Encode {
        Encode {
            out,
            previous: None,
            prefixes: Vec::new(),
            chunk: vec![0; READ_CHUNK],
            skipped: None,
        }
    }

    /// The checks, then the kind byte and the path.
    fn begin(&mut self, path: &[u8], kind: Kind) -> Result<(), TreeError> {
        let bad = |why: &str| TreeError::at(path, Problem::Format(why.to_string()));
        TreePath::parse(path).map_err(|e| bad(&format!("{e:?}")))?;
        if let Some(previous) = &self.previous
            && path <= previous.as_slice()
        {
            return Err(bad("not after the previous entry"));
        }
        while self
            .prefixes
            .last()
            .is_some_and(|top| !path.starts_with(top))
        {
            self.prefixes.pop();
        }
        if self
            .prefixes
            .iter()
            .any(|p| path.get(p.len()) == Some(&b'/'))
        {
            return Err(bad("beneath a file or symlink entry"));
        }
        self.prefixes.push(path.to_vec());
        self.previous = Some(path.to_vec());
        self.out.push(kind.byte());
        self.out
            .extend_from_slice(&(path.len() as u64).to_be_bytes());
        self.out.extend_from_slice(path);
        Ok(())
    }
}

impl Sink for Encode {
    fn file(
        &mut self,
        path: &[u8],
        exec: bool,
        mut file: File,
        limit: u64,
    ) -> Result<u64, TreeError> {
        self.begin(path, if exec { Kind::Executable } else { Kind::File })?;
        let at = self.out.len();
        self.out.extend_from_slice(&[0; 8]);
        let mut n = 0u64;
        while n <= limit {
            let want = usize::try_from((limit - n).saturating_add(1))
                .unwrap_or(usize::MAX)
                .min(READ_CHUNK);
            let got = match file.read(&mut self.chunk[..want]) {
                Ok(0) => break,
                Ok(got) => got,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(TreeError::at(path, io_problem("read", &e))),
            };
            self.out.extend_from_slice(&self.chunk[..got]);
            n += got as u64;
        }
        self.out[at..at + 8].copy_from_slice(&n.to_be_bytes());
        Ok(n)
    }

    fn link(&mut self, path: &[u8], target: Vec<u8>) -> Result<(), TreeError> {
        if target.is_empty() || target.contains(&0) {
            return Err(TreeError::at(
                path,
                Problem::Format("a symlink target that is empty or holds NUL".to_string()),
            ));
        }
        self.begin(path, Kind::Symlink)?;
        self.out
            .extend_from_slice(&(target.len() as u64).to_be_bytes());
        self.out.extend_from_slice(&target);
        Ok(())
    }

    fn skipped(&mut self, path: &[u8], kind: SkippedKind) -> Result<(), TreeError> {
        let bad = |why: &str| TreeError::at(path, Problem::Format(why.to_string()));
        let Some(listing) = self.skipped.as_mut() else {
            return Err(bad("a skipped node handed to an export that does not list"));
        };
        let node = SkippedNode {
            path: TreePath::parse(path).map_err(|e| bad(&format!("{e:?}")))?,
            kind,
        };
        if listing
            .last()
            .is_some_and(|last| last.tree_cmp(&node) != cmp::Ordering::Less)
        {
            return Err(bad("not after the previous skipped node"));
        }
        listing.push(node);
        Ok(())
    }
}

/// Bytes of a file the seal copies between two looks at its stop flag
/// (ADR-057): the export's [`READ_CHUNK`], so a `destroy` waits for at most
/// one such copy inside a file, whatever its size. A file costs one copy
/// call per chunk instead of one in all, 640 calls for a file of 40 MiB.
pub(crate) const COPY_CHUNK: u64 = READ_CHUNK as u64;

/// Copies `from` into `to` in chunks of [`COPY_CHUNK`] bytes, at most
/// `limit + 1` bytes, so a count past `limit` shows a file over the budget;
/// returns the count, or `None` when `stop` was set before a chunk.
pub(crate) fn copy_chunks(
    from: &mut impl Read,
    to: &mut impl Write,
    limit: u64,
    stop: &AtomicBool,
) -> io::Result<Option<u64>> {
    let most = limit.saturating_add(1);
    let mut n = 0u64;
    while n < most {
        if stop.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let got = io::copy(&mut Read::take(&mut *from, (most - n).min(COPY_CHUNK)), to)?;
        if got == 0 {
            break;
        }
        n += got;
    }
    Ok(Some(n))
}

/// The seal's sink: every entry written into `target` as it comes, each
/// node charged against the seal's disk budget (ADR-064, D1).
struct CopyInto<'s> {
    target: PathBuf,
    /// `target`, open.
    dir: OwnedFd,
    /// The previous entry's path, whose parents exist already.
    previous: Option<Vec<u8>>,
    /// Set when the pod is being destroyed (ADR-057).
    stop: &'s AtomicBool,
    meter: DiskMeter,
    /// The seal path being walked.
    prefix: Vec<u8>,
    /// The directories this copy created at or beneath `prefix` whose
    /// blocks are not charged yet, outermost first: each lies beneath the
    /// one before it.
    open: Vec<Vec<u8>>,
    /// The directories this copy created above a seal path, charged when
    /// the copy ends.
    above: Vec<Vec<u8>>,
}

impl CopyInto<'_> {
    /// Charges the blocks of the complete node at `rel` below `target`,
    /// which must still be of the kind `is` accepts.
    fn charge(&mut self, rel: &[u8], is: impl Fn(&fs::FileType) -> bool) -> Result<(), TreeError> {
        let at = self.target.join(OsStr::from_bytes(rel));
        let meta =
            fs::symlink_metadata(&at).map_err(|e| TreeError::at(rel, io_problem("lstat", &e)))?;
        if !is(&meta.file_type()) {
            return Err(TreeError::at(rel, Problem::Changed));
        }
        self.meter
            .blocks(meta.blocks())
            .map_err(|p| TreeError::at(rel, p))?;
        charge_counted(rel);
        Ok(())
    }

    /// Charges the complete, closed file at `rel` below `target`: its
    /// blocks and its extents past the first (ADR-064, D1). Up to
    /// [`FIEMAP_ABOVE_BYTES`] of blocks, the [`most_extents`] they can
    /// form, unasked: no write-back to wait for. Above, the extents FIEMAP
    /// counts after writing the file back, once the stop flag is still
    /// clear; a file system without FIEMAP is charged no extents there.
    fn charge_file(&mut self, rel: &[u8]) -> Result<(), TreeError> {
        let opened = open_beneath(self.dir.as_fd(), rel, Open::Read).map_err(|e| {
            TreeError::at(
                rel,
                Problem::Io {
                    call: "openat2",
                    detail: e.to_string(),
                },
            )
        })?;
        let file = File::from(opened);
        let meta = file
            .metadata()
            .map_err(|e| TreeError::at(rel, io_problem("fstat", &e)))?;
        if !meta.file_type().is_file() {
            return Err(TreeError::at(rel, Problem::Changed));
        }
        self.meter
            .blocks(meta.blocks())
            .map_err(|p| TreeError::at(rel, p))?;
        let bytes = meta.blocks().saturating_mul(512);
        if bytes <= FIEMAP_ABOVE_BYTES {
            // At most one extent per block: 0 charged up to one block.
            self.meter
                .extents(most_extents(bytes))
                .map_err(|p| TreeError::at(rel, p))?;
        } else {
            // The write-back FIEMAP waits for is the one wait of a seal
            // with no look at the flag inside it (ADR-057, D4).
            if self.stop.load(Ordering::SeqCst) {
                return Err(TreeError::at(rel, Problem::Stopped));
            }
            let extents = boneli_sys::fs::extent_count(file.as_fd()).map_err(|e| {
                TreeError::at(
                    rel,
                    Problem::Io {
                        call: "ioctl(FS_IOC_FIEMAP)",
                        detail: e.to_string(),
                    },
                )
            })?;
            if let Some(extents) = extents {
                extents_counted(rel, extents);
                self.meter
                    .extents(extents)
                    .map_err(|p| TreeError::at(rel, p))?;
            }
        }
        charge_counted(rel);
        Ok(())
    }

    /// Charges the open directories that `path` does not lie beneath: no
    /// later entry of the walk does, so they are complete.
    fn close_before(&mut self, path: &[u8]) -> Result<(), TreeError> {
        while let Some(dir) = self.open.last() {
            if path.len() > dir.len() && path.starts_with(dir) && path[dir.len()] == b'/' {
                break;
            }
            let dir = self.open.pop().unwrap_or_default();
            self.charge(&dir, fs::FileType::is_dir)?;
        }
        Ok(())
    }

    /// The walk of a seal path ended: charges its directories.
    fn end_path(&mut self) -> Result<(), TreeError> {
        while let Some(dir) = self.open.pop() {
            self.charge(&dir, fs::FileType::is_dir)?;
        }
        Ok(())
    }

    /// The copy ended: charges the directories above the seal paths and
    /// the target, and returns the layer's charge.
    fn end(mut self) -> Result<u64, TreeError> {
        self.end_path()?;
        for dir in std::mem::take(&mut self.above) {
            self.charge(&dir, fs::FileType::is_dir)?;
        }
        self.charge(b"", fs::FileType::is_dir)?;
        Ok(self.meter.charged())
    }

    /// Creates the parents of `path` below `target` that the previous
    /// entry did not need: those whose `/` lies past the common prefix.
    /// One that exists must be a real directory. Each one created is
    /// charged its fixed share first.
    fn parents(&mut self, path: &[u8]) -> Result<PathBuf, TreeError> {
        self.close_before(path)?;
        let shared = self.previous.as_deref().map_or(0, |p| {
            p.iter().zip(path).take_while(|(a, b)| a == b).count()
        });
        for (i, _) in path
            .iter()
            .enumerate()
            .filter(|(i, b)| **b == b'/' && *i >= shared)
        {
            let rel = &path[..i];
            let dir = self.target.join(OsStr::from_bytes(rel));
            self.meter.node().map_err(|p| TreeError::at(rel, p))?;
            match fs::create_dir(&dir) {
                Ok(()) => {
                    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
                        .map_err(|e| TreeError::at(rel, io_problem("chmod", &e)))?;
                    if rel.len() >= self.prefix.len() {
                        self.open.push(rel.to_vec());
                    } else {
                        self.above.push(rel.to_vec());
                    }
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    // Charged when it was created.
                    self.meter.refund_node();
                    let meta = fs::symlink_metadata(&dir)
                        .map_err(|e| TreeError::at(rel, io_problem("lstat", &e)))?;
                    if !meta.file_type().is_dir() {
                        return Err(TreeError::at(rel, Problem::Changed));
                    }
                }
                Err(e) => return Err(TreeError::at(rel, io_problem("mkdir", &e))),
            }
        }
        self.previous = Some(path.to_vec());
        Ok(self.target.join(OsStr::from_bytes(path)))
    }
}

impl Sink for CopyInto<'_> {
    fn file(
        &mut self,
        path: &[u8],
        exec: bool,
        mut file: File,
        limit: u64,
    ) -> Result<u64, TreeError> {
        let at = self.parents(path)?;
        self.meter.node().map_err(|p| TreeError::at(path, p))?;
        let io = |e: io::Error| TreeError::at(path, io_problem("write", &e));
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&at)
            .map_err(io)?;
        // No more data than the budget leaves room for: a sparse file
        // reads as zeros of its full size (ADR-064, D3).
        let room = self.meter.room();
        let most = limit.min(room);
        let n = copy_chunks(&mut file, &mut out, most, self.stop)
            .map_err(io)?
            .ok_or_else(|| TreeError::at(path, Problem::Stopped))?;
        if n > most {
            // Past the byte cap the walk refuses it; past a smaller room,
            // the budget does. On a tie the byte cap wins.
            if room < limit {
                return Err(TreeError::at(path, self.meter.over()));
            }
            return Ok(n);
        }
        let mode = if exec { 0o755 } else { 0o644 };
        out.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(io)?;
        // Closed first, so a file system frees what it allocated ahead
        // past the end of the file.
        drop(out);
        self.charge_file(path)?;
        Ok(n)
    }

    fn link(&mut self, path: &[u8], target: Vec<u8>) -> Result<(), TreeError> {
        let at = self.parents(path)?;
        self.meter.node().map_err(|p| TreeError::at(path, p))?;
        symlink(OsStr::from_bytes(&target), &at)
            .map_err(|e| TreeError::at(path, io_problem("symlink", &e)))?;
        self.charge(path, fs::FileType::is_symlink)
    }

    /// A seal lists nothing (ADR-089, D2): its walk never hands one over.
    fn skipped(&mut self, path: &[u8], _: SkippedKind) -> Result<(), TreeError> {
        Err(TreeError::at(
            path,
            Problem::Format("a seal lists no skipped node".to_string()),
        ))
    }
}

/// What a name of a directory is, by `fstat` of the name opened as itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    Directory,
    File {
        exec: bool,
    },
    Symlink,
    /// A FIFO, a socket or a device: skipped, and listed by
    /// [`export_with_skipped`].
    Special(SkippedKind),
    /// A mount point: skipped, never listed.
    MountPoint,
}

/// A name of a directory with what it is and its inode.
struct Child {
    name: Vec<u8>,
    node: Node,
    dev: u64,
    ino: u64,
}

impl Child {
    /// What a git tree appends to the name when it sorts: `/` for a
    /// directory, nothing for anything else.
    fn suffix(&self) -> &'static [u8] {
        if self.node == Node::Directory {
            b"/"
        } else {
            b""
        }
    }

    /// The order of a git tree: by the bytes of `name/` for a directory and
    /// of `name` for anything else. The two names' common length is
    /// compared as one slice, which is a `memcmp`, not a step per byte, so
    /// names that share a long prefix cost one pass over it (ADR-057, D4).
    /// What is left after an equal common part is the rest of the longer
    /// name and the suffix of the shorter one, at most one byte, and that
    /// is compared byte by byte: at most three bytes in all.
    fn tree_order(&self, other: &Child) -> cmp::Ordering {
        let (a, b) = (self.name.as_slice(), other.name.as_slice());
        let common = a.len().min(b.len());
        sort_counted(1, 0);
        a[..common].cmp(&b[..common]).then_with(|| {
            let rest_a = a[common..].iter().chain(self.suffix());
            let rest_b = b[common..].iter().chain(other.suffix());
            rest_a
                .inspect(|_| sort_counted(0, 1))
                .cmp(rest_b.inspect(|_| sort_counted(0, 1)))
        })
    }
}

/// Every this many levels of the walk's stack keep their descriptor while
/// the walk is deeper (ADR-042, D5): the top level, at index 0, and each
/// at a multiple of 64. Any other level's descriptor is closed once the
/// walk opens a directory below it, and opened again from the checkpoint
/// above it, at most 63 components down, when the walk returns to it with
/// names left. With [`PATH_MAX`] a stack has at most [`DEPTH_MAX`]
/// levels below its top, so a walk holds at most [`HELD_MAX`] directory descriptors,
/// whatever the depth. 64 keeps both costs small: 34 descriptors, about 3 %
/// of the default soft `RLIMIT_NOFILE` of 1,024, and a re-open of at most
/// 63 lookups per directory the walk returns to; 32 would hold 66, 128
/// would re-open through 127.
pub(crate) const CHECKPOINT: usize = 64;

/// The deepest directory a walk enters, as its index on the stack, where
/// the top level is 0: 2,048 one-byte names nested make a path of 4,095
/// bytes ([`PATH_MAX`]). Only an empty directory, or one whose names are
/// all refused, sits there: a name beneath it makes 4,097 bytes.
pub(crate) const DEPTH_MAX: usize = PATH_MAX / 2 + 1;

/// The most directory descriptors a walk holds at once, when it enters the
/// deepest directory: the checkpoints above its parent (index 0 to 1,984,
/// 32 of them), the parent, which is closed only after the directory was
/// listed, and the directory itself: 34. The walk's other descriptors are one at a
/// time: the name it classifies (and its `fstat` copy) or the file it
/// reads.
pub(crate) const HELD_MAX: usize = DEPTH_MAX.div_ceil(CHECKPOINT) + 2;

/// A directory on the walk's stack.
struct Level {
    /// Its descriptor, `None` while the walk is below it and it is no
    /// checkpoint.
    dir: Option<OwnedFd>,
    /// Its inode, checked when it is opened again.
    dev: u64,
    ino: u64,
    children: Vec<Child>,
    next: usize,
    /// The length of the walk's path buffer that is this directory's path.
    path_len: usize,
    /// Whether this directory was counted as a node: once the first entry
    /// beneath it was accepted.
    counted: bool,
}

/// One walk's budget and counters.
struct Walk<'c> {
    caps: &'c Caps,
    names: usize,
    nodes: usize,
    bytes: u64,
    /// Operations: every call into the kernel and every byte of a path
    /// written or copied, for `export_deep_chain_is_linear`.
    work: u64,
    /// Directory descriptors held now, and the most held at once.
    held: usize,
    max_held: usize,
    /// A seal's stop flag, set when the pod is being destroyed (ADR-057);
    /// `None` for the export, which runs to its end.
    stop: Option<&'c AtomicBool>,
    /// Whether the walk hands the nodes it skips to its sink and charges
    /// them ([`export_with_skipped`], ADR-089); never for a seal.
    lists: bool,
}

impl<'c> Walk<'c> {
    fn new(caps: &'c Caps, bytes: u64) -> Walk<'c> {
        Walk {
            caps,
            names: 0,
            nodes: 0,
            bytes,
            work: 0,
            held: 0,
            max_held: 0,
            stop: None,
            lists: false,
        }
    }

    /// The walk, listing the nodes it skips.
    fn listing(self) -> Walk<'c> {
        Walk {
            lists: true,
            ..self
        }
    }

    /// Lists the skipped node at `path` when the walk lists: charges its
    /// entry, [`ENTRY_BYTES`] and the path, against the byte cap and hands
    /// it to `sink` (ADR-089, D2).
    fn skip(
        &mut self,
        sink: &mut dyn Sink,
        path: &[u8],
        kind: SkippedKind,
    ) -> Result<(), TreeError> {
        if !self.lists {
            return Ok(());
        }
        self.work += path.len() as u64;
        let need = ENTRY_BYTES + path.len() as u64;
        match self.caps.bytes.checked_sub(self.bytes) {
            Some(left) if left >= need => self.bytes += need,
            _ => {
                return Err(TreeError::at(
                    path,
                    Problem::TooManyBytes {
                        max: self.caps.bytes,
                    },
                ));
            }
        }
        sink.skipped(path, kind)
    }

    /// The walk, stopping at the next name once `stop` is set.
    fn with_stop(self, stop: &'c AtomicBool) -> Walk<'c> {
        Walk {
            stop: Some(stop),
            ..self
        }
    }

    /// Whether the stop flag is set: the walk fails with
    /// [`Problem::Stopped`] at the name it was about to take.
    fn stopped(&self) -> bool {
        self.stop.is_some_and(|stop| stop.load(Ordering::SeqCst))
    }

    fn hold(&mut self) {
        self.held += 1;
        self.max_held = self.max_held.max(self.held);
        debug_assert!(self.held <= HELD_MAX, "{} directories held", self.held);
    }

    /// Walks the directory `top`, whose path in the workspace is `prefix`
    /// (empty for the root, which is no node), and hands every file and
    /// symlink to `sink` in path order; returns how many.
    fn walk(
        &mut self,
        top: OwnedFd,
        prefix: &[u8],
        sink: &mut dyn Sink,
    ) -> Result<usize, TreeError> {
        let mut path = prefix.to_vec();
        let children = self.list(&top, &mut path)?;
        let meta = stat(&top, &path)?;
        self.hold();
        let mut stack = vec![Level {
            dir: Some(top),
            dev: meta.dev(),
            ino: meta.ino(),
            children,
            next: 0,
            path_len: path.len(),
            counted: prefix.is_empty(),
        }];
        let mut entries = 0usize;
        while let Some(level) = stack.last_mut() {
            let Some(child) = level.children.get_mut(level.next) else {
                if stack.pop().is_some_and(|l| l.dir.is_some()) {
                    self.held -= 1;
                }
                continue;
            };
            level.next += 1;
            let (node, dev, ino) = (child.node, child.dev, child.ino);
            let name = std::mem::take(&mut child.name);
            path.truncate(level.path_len);
            push_name(&mut path, &name);
            if self.stopped() {
                return Err(TreeError::at(&path, Problem::Stopped));
            }
            self.work += name.len() as u64 + 1;
            if path.len() > PATH_MAX {
                return Err(TreeError::at(&path, Problem::PathTooLong { max: PATH_MAX }));
            }
            let open = match node {
                Node::MountPoint => continue,
                Node::Special(kind) => {
                    self.skip(sink, &path, kind)?;
                    continue;
                }
                Node::Directory => Open::Directory,
                Node::File { .. } => Open::Read,
                Node::Symlink => Open::Path,
            };
            let depth = stack.len() - 1;
            if stack[depth].dir.is_none() {
                self.restore(&mut stack, &path)?;
            }
            let parent = stack[depth].dir.as_ref().ok_or_else(|| {
                TreeError::at(&path, Problem::Format("no descriptor".to_string()))
            })?;
            let fd = self.reopen(parent, &name, &path, open, dev, ino)?;
            match node {
                Node::MountPoint | Node::Special(_) => {}
                Node::Directory => {
                    let children = self.list(&fd, &mut path)?;
                    if children.is_empty() {
                        // No name at all, a mount point included.
                        self.skip(sink, &path, SkippedKind::EmptyDirectory)?;
                    }
                    self.hold();
                    // The parent stays open only as a checkpoint.
                    if depth % CHECKPOINT != 0 && stack[depth].dir.take().is_some() {
                        self.held -= 1;
                    }
                    stack.push(Level {
                        dir: Some(fd),
                        dev,
                        ino,
                        children,
                        next: 0,
                        path_len: path.len(),
                        counted: false,
                    });
                }
                Node::File { exec } => {
                    let limit = self.admit(&mut stack, &path)?;
                    let n = sink.file(&path, exec, File::from(fd), limit)?;
                    self.work += 1;
                    if n > limit {
                        return Err(TreeError::at(
                            &path,
                            Problem::TooManyBytes {
                                max: self.caps.bytes,
                            },
                        ));
                    }
                    self.bytes += n;
                    entries += 1;
                }
                Node::Symlink => {
                    let target = read_link(fd.as_fd()).map_err(|e| {
                        TreeError::at(&path, problem_of("readlinkat", &e, self.caps))
                    })?;
                    self.work += 1;
                    let limit = self.admit(&mut stack, &path)?;
                    if target.len() as u64 > limit {
                        return Err(TreeError::at(
                            &path,
                            Problem::TooManyBytes {
                                max: self.caps.bytes,
                            },
                        ));
                    }
                    self.bytes += target.len() as u64;
                    sink.link(&path, target)?;
                    entries += 1;
                }
            }
        }
        Ok(entries)
    }

    /// Opens the deepest level of `stack` again, whose descriptor was
    /// closed while the walk was below it: from the checkpoint above it by
    /// its path relative to that checkpoint, at most `CHECKPOINT - 1`
    /// components, beneath it and without following anything, and checks
    /// it is the inode the walk entered. `path` holds the level's path.
    fn restore(&mut self, stack: &mut [Level], path: &[u8]) -> Result<(), TreeError> {
        let depth = stack.len() - 1;
        let checkpoint = depth - depth % CHECKPOINT;
        let here = &path[..stack[depth].path_len];
        let from = stack[checkpoint].path_len;
        let suffix = &here[if from == 0 { 0 } else { from + 1 }..];
        let base = stack[checkpoint]
            .dir
            .as_ref()
            .ok_or_else(|| TreeError::at(here, Problem::Format("no checkpoint".to_string())))?;
        let (dev, ino) = (stack[depth].dev, stack[depth].ino);
        self.work += 2 + suffix.len() as u64;
        let fd = open_beneath(base.as_fd(), suffix, Open::Directory)
            .map_err(|e| TreeError::at(here, problem_of("openat2", &e, self.caps)))?;
        let meta = stat(&fd, here)?;
        if meta.dev() != dev || meta.ino() != ino {
            return Err(TreeError::at(here, Problem::Changed));
        }
        self.hold();
        stack[depth].dir = Some(fd);
        Ok(())
    }

    /// Counts the entry at `path` and every directory above it on the
    /// stack not counted yet against the node cap, and its kind byte,
    /// lengths and path against the byte cap; returns the bytes left for
    /// its data.
    fn admit(&mut self, stack: &mut [Level], path: &[u8]) -> Result<u64, TreeError> {
        for level in stack.iter_mut().rev() {
            if level.counted {
                break;
            }
            level.counted = true;
            self.nodes += 1;
        }
        self.nodes += 1;
        if self.nodes > self.caps.nodes {
            return Err(TreeError::at(
                path,
                Problem::TooManyNodes {
                    max: self.caps.nodes,
                },
            ));
        }
        self.work += path.len() as u64;
        let need = ENTRY_BYTES + path.len() as u64;
        match self
            .caps
            .bytes
            .checked_sub(self.bytes)
            .and_then(|left| left.checked_sub(need))
        {
            Some(left) => {
                self.bytes += need;
                Ok(left)
            }
            None => Err(TreeError::at(
                path,
                Problem::TooManyBytes {
                    max: self.caps.bytes,
                },
            )),
        }
    }

    /// Opens `name` of `dir` again as `open` and checks it is still the
    /// inode the listing saw.
    fn reopen(
        &mut self,
        dir: &OwnedFd,
        name: &[u8],
        path: &[u8],
        open: Open,
        dev: u64,
        ino: u64,
    ) -> Result<OwnedFd, TreeError> {
        self.work += 2;
        let fd = open_beneath(dir.as_fd(), name, open)
            .map_err(|e| TreeError::at(path, problem_of("openat2", &e, self.caps)))?;
        let meta = stat(&fd, path)?;
        if meta.dev() != dev || meta.ino() != ino {
            return Err(TreeError::at(path, Problem::Changed));
        }
        Ok(fd)
    }

    /// The names of `dir`, whose path is `path`, each opened as itself and
    /// classified, in git tree order.
    fn list(&mut self, dir: &OwnedFd, path: &mut Vec<u8>) -> Result<Vec<Child>, TreeError> {
        let left = self.caps.names.saturating_sub(self.names);
        let names = read_dir(dir.as_fd(), left)
            .map_err(|e| TreeError::at(path, problem_of("getdents64", &e, self.caps)))?;
        self.work += 1 + names.len() as u64 / 128;
        self.names += names.len();
        let base = path.len();
        let mut children = Vec::with_capacity(names.len());
        for name in names {
            if self.stopped() {
                push_name(path, &name);
                return Err(TreeError::at(path, Problem::Stopped));
            }
            self.work += 2 + name.len() as u64;
            let opened = open_beneath(dir.as_fd(), &name, Open::Path);
            let (node, dev, ino) = match opened {
                // A mount point: not part of the workspace.
                Err(e) if Met::of(&e) == Met::MountPoint => (Node::MountPoint, 0, 0),
                Err(e) => {
                    push_name(path, &name);
                    let problem = problem_of("openat2", &e, self.caps);
                    return Err(TreeError::at(path, problem));
                }
                Ok(fd) => {
                    push_name(path, &name);
                    let meta = stat(&fd, path)?;
                    let kind = meta.file_type();
                    let node = if kind.is_dir() {
                        Node::Directory
                    } else if kind.is_file() {
                        Node::File {
                            exec: meta.mode() & 0o100 != 0,
                        }
                    } else if kind.is_symlink() {
                        Node::Symlink
                    } else if kind.is_fifo() {
                        Node::Special(SkippedKind::Fifo)
                    } else if kind.is_socket() {
                        Node::Special(SkippedKind::Socket)
                    } else if kind.is_char_device() || kind.is_block_device() {
                        Node::Special(SkippedKind::Device)
                    } else {
                        // No catch-all skip: a type the walk does not
                        // know fails it (ADR-089, D1).
                        return Err(TreeError::at(
                            path,
                            Problem::UnknownType {
                                mode: meta.mode() & 0o170_000,
                            },
                        ));
                    };
                    path.truncate(base);
                    (node, meta.dev(), meta.ino())
                }
            };
            children.push(Child {
                name,
                node,
                dev,
                ino,
            });
        }
        sort_tree(&mut children);
        Ok(children)
    }
}

/// Sorts the names of one directory in git tree order
/// ([`Child::tree_order`]). No look at a seal's stop flag splits the sort,
/// so its time is part of what a destroy waits for (ADR-057, D4).
fn sort_tree(children: &mut [Child]) {
    children.sort_by(Child::tree_order);
}

#[cfg(test)]
thread_local! {
    /// The sort's work on this thread, for `tree_order_cost_is_bounded`:
    /// comparisons, and bytes compared one at a time after the slice
    /// comparison.
    static SORT_WORK: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// Counts `comparisons` and `bytes` of the sort's work (tests only).
#[cfg(test)]
fn sort_counted(comparisons: u64, bytes: u64) {
    SORT_WORK.with(|work| {
        let (c, b) = work.get();
        work.set((c + comparisons, b + bytes));
    });
}

/// Takes what [`sort_counted`] counted on this thread.
#[cfg(test)]
fn take_sort_work() -> (u64, u64) {
    SORT_WORK.with(|work| work.replace((0, 0)))
}

#[cfg(not(test))]
fn sort_counted(_: u64, _: u64) {}

#[cfg(test)]
thread_local! {
    /// The nodes whose blocks a seal charged on this thread, in order, for
    /// `disk_charge_counts_every_node_once`.
    static CHARGED: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Records that the blocks of the node at `rel` were charged (tests only).
#[cfg(test)]
fn charge_counted(rel: &[u8]) {
    CHARGED.with(|c| c.borrow_mut().push(rel.to_vec()));
}

/// Takes what [`charge_counted`] recorded on this thread.
#[cfg(test)]
fn take_charged() -> Vec<Vec<u8>> {
    CHARGED.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

#[cfg(not(test))]
fn charge_counted(_: &[u8]) {}

#[cfg(test)]
thread_local! {
    /// The files whose extents a seal counted on this thread, with the
    /// count, for the extent tests.
    static EXTENTS: std::cell::RefCell<Vec<(Vec<u8>, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Records that the file at `rel` has `extents` extents (tests only).
#[cfg(test)]
fn extents_counted(rel: &[u8], extents: u64) {
    EXTENTS.with(|c| c.borrow_mut().push((rel.to_vec(), extents)));
}

/// Takes what [`extents_counted`] recorded on this thread.
#[cfg(test)]
fn take_extents() -> Vec<(Vec<u8>, u64)> {
    EXTENTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

#[cfg(not(test))]
fn extents_counted(_: &[u8], _: u64) {}

/// Appends `/name` to `path`, or `name` to an empty one.
fn push_name(path: &mut Vec<u8>, name: &[u8]) {
    if !path.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name);
}

#[cfg(test)]
mod tests;
