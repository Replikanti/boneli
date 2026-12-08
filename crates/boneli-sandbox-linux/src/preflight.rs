//! The host preflight (ADR-042, D9): what `LinuxSandbox::new` and every
//! `create` check of the host before a pod starts. Each source is a path
//! of [`Sources`], so the tests run the checks over fixture trees.
//!
//! - `boneli-sys`'s own host check (`Features::probe`, ADR-007 D3 and
//!   ADR-044), and `nsdelegate` of the cgroup2 mount once more: a remount
//!   while the runner lives would otherwise go unnoticed until the next
//!   parent is opened. Neither has an override: `boneli-sys` refuses such
//!   a host itself.
//! - Module autoload: a sandbox can make the kernel load a tc classifier by
//!   name and, before 7.0, a `binfmt-` handler by file content, which no
//!   seccomp row can stop (ADR-007, residual risks 3 and 4).
//! - Supplementary groups: they stay effective inside a sandbox, and
//!   `setgroups` cannot drop them (ADR-007, D1).
//! - binfmt_misc entries with the flag `F` whose interpreter the runner's
//!   user owns or anybody but its owner may write: a sandbox runs that host
//!   file and can change it through `/proc/self/exe` (ADR-047, known
//!   limits).
//! - Yama's `kernel.yama.ptrace_scope` of at least 1: at 0, or without
//!   Yama, a program in a pod can attach to the other processes of its
//!   exec, its ancestors included, and write their memory; no seccomp row
//!   stops that, since the census allows those calls for debuggers
//!   (ADR-060).
//!
//! - The adapter root on ext4 with fast commits: on Linux 6.1 a pod's
//!   `fsync` of a host file it read held every write to that file system
//!   for seconds (ADR-049). A root on overlayfs or ecryptfs is judged by
//!   the file system of its upper or lower directory, which a pod's `fsync`
//!   reaches (D7), once a file made in the root proved that directory, and
//!   only where the kernel stores that directory's files on a device of
//!   its own (ADR-067). Unlike the others it looks at the root, so it runs
//!   apart from [`check`], in [`root_file_system`].
//!
//! mountinfo is read and parsed as bytes: a mount point is any byte string
//! its mounter chose, and one that is not UTF-8 must not refuse a host
//! (ADR-063).
//!
//! Five of them have an override each in
//! [`HostOverrides`](crate::HostOverrides), and what an override lets
//! through is reported.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirEntryExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use boneli_sys::{Features, Missing};

use crate::config::{HostOverrides, Overridden};
use crate::outcome::SETUP_BOUND;

/// kmod's configuration directories, highest precedence first
/// (modprobe.d(5)): of two files with the same name, the one in the earlier
/// directory is read and the other ignored.
const MODPROBE_DIRS: [&str; 5] = [
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/usr/lib/modprobe.d",
    "/lib/modprobe.d",
];

/// Where module trees of a release lie: kmod builds name one or the other,
/// and a host that has both as separate trees is checked in both.
const MODULE_BASES: [&str; 2] = ["/lib/modules", "/usr/lib/modules"];

/// An `install` command that keeps a module out: the four spellings of a
/// command that does nothing. Anything else, a `/bin/false` with arguments
/// included, does not count.
const NO_LOAD: [&str; 4] = ["/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true"];

/// Where the checks read.
#[derive(Clone, Debug)]
pub(crate) struct Sources {
    /// The procfs: `self/status`, `self/mountinfo`, `sys/kernel/*`,
    /// `sys/fs/binfmt_misc`.
    pub(crate) proc: PathBuf,
    /// kmod's configuration directories, highest precedence first.
    pub(crate) modprobe: Vec<PathBuf>,
    /// The directories that hold a module tree per release.
    pub(crate) modules: Vec<PathBuf>,
    /// `boneli-sys`'s host check.
    pub(crate) features: fn() -> Result<(), Vec<Missing>>,
    /// The sysfs: `dev/block/<major>:<minor>`.
    pub(crate) sys: PathBuf,
    /// One probe of the fast commit check: a write and an `fdatasync` in
    /// the adapter root.
    pub(crate) probe: fn(&Path) -> io::Result<()>,
    /// `stat` of a path, symlinks followed: its device and inode.
    pub(crate) stat: fn(&Path) -> io::Result<(u64, u64)>,
    /// The proof of an overlay's upper directory: what a file made in the
    /// root (first) is in the directory (second).
    pub(crate) mark: fn(&Path, &Path) -> io::Result<MarkSeen>,
    /// The file system id `statfs` reports for a path (0: none); through
    /// ecryptfs, its lower file system's.
    pub(crate) fs_id: fn(&Path) -> io::Result<u64>,
    /// A path with every symlink resolved, as `realpath` gives it: where a
    /// backing directory without a mountinfo line of its own lies.
    pub(crate) canonical: fn(&Path) -> io::Result<PathBuf>,
    /// The proof of an ecryptfs root's lower directory: a file made in the
    /// root, found in the lower directory by its inode number (ADR-067).
    pub(crate) lower_proof: fn(&LowerProof) -> io::Result<LowerVerdict>,
}

impl Sources {
    /// This host's.
    pub(crate) fn host() -> Sources {
        Sources {
            proc: PathBuf::from("/proc"),
            modprobe: MODPROBE_DIRS.iter().map(PathBuf::from).collect(),
            modules: MODULE_BASES.iter().map(PathBuf::from).collect(),
            features,
            sys: PathBuf::from("/sys"),
            probe,
            stat,
            mark,
            fs_id,
            canonical,
            lower_proof,
        }
    }
}

/// `boneli-sys`'s host check with the setup bound of D8 for its probe
/// children instead of their own 10 s: on a host loaded enough to starve
/// them past 10 s (96 CPU spinners beside the runner on the dev host,
/// measured) they report `probe-failed`, which says nothing about the
/// host, and every `create` would be refused that its own setup admits.
fn features() -> Result<(), Vec<Missing>> {
    Features::probe_within(SETUP_BOUND)
}

/// A host requirement that does not hold. Its text names the fix, and the
/// override where there is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostGap {
    /// What `boneli-sys`'s host check found missing (ADR-007 D3). No
    /// override.
    Features(Vec<Missing>),
    /// The cgroup2 hierarchy is mounted without `nsdelegate` now. No
    /// override.
    Nsdelegate(Missing),
    /// These modules can be loaded at a sandbox's request: no `install`
    /// line keeps them out and `kernel.modules_disabled` is 0.
    /// [`HostOverrides::allow_module_autoload`].
    ModuleAutoload {
        /// The module names, with `_`, sorted.
        modules: Vec<String>,
    },
    /// The module check could not read what it needs.
    /// [`HostOverrides::allow_module_autoload`].
    ModuleCheck {
        /// What could not be read, and why.
        why: String,
    },
    /// The runner has supplementary groups, or its groups cannot be read.
    /// [`HostOverrides::allow_supplementary_groups`].
    SupplementaryGroups {
        /// Which groups, or why they are unknown.
        why: String,
    },
    /// binfmt_misc entries with the flag `F` whose interpreter a sandbox
    /// could change, or entries that cannot be read.
    /// [`HostOverrides::allow_binfmt_interpreters`].
    BinfmtInterpreter {
        /// Which entries and why.
        why: String,
    },
    /// The adapter root is on ext4 with fast commits, or whether it is
    /// cannot be told (ADR-049).
    /// [`HostOverrides::allow_ext4_fast_commit`].
    Ext4FastCommit {
        /// The device and its counters, or what could not be read.
        why: String,
    },
    /// `kernel.yama.ptrace_scope` is 0, or Yama is not there, or its value
    /// cannot be told (ADR-060).
    /// [`HostOverrides::allow_yama_ptrace_scope`].
    YamaPtraceScope {
        /// The value, or what could not be read.
        why: String,
    },
}

impl HostGap {
    /// The check's stable id, as `BONELI_SANDBOX_LINUX_EXPECT_REFUSED`
    /// names it.
    pub fn id(&self) -> &'static str {
        match self {
            HostGap::Features(_) => "features",
            HostGap::Nsdelegate(_) => "nsdelegate",
            HostGap::ModuleAutoload { .. } | HostGap::ModuleCheck { .. } => "module-autoload",
            HostGap::SupplementaryGroups { .. } => "supplementary-groups",
            HostGap::BinfmtInterpreter { .. } => "binfmt-interpreter",
            HostGap::Ext4FastCommit { .. } => "ext4-fast-commit",
            HostGap::YamaPtraceScope { .. } => "yama-ptrace-scope",
        }
    }

    /// The override that lets the adapter run with this gap, if any.
    pub fn override_name(&self) -> Option<&'static str> {
        match self {
            HostGap::Features(_) | HostGap::Nsdelegate(_) => None,
            HostGap::ModuleAutoload { .. } | HostGap::ModuleCheck { .. } => {
                Some("HostOverrides::allow_module_autoload")
            }
            HostGap::SupplementaryGroups { .. } => {
                Some("HostOverrides::allow_supplementary_groups")
            }
            HostGap::BinfmtInterpreter { .. } => Some("HostOverrides::allow_binfmt_interpreters"),
            HostGap::Ext4FastCommit { .. } => Some("HostOverrides::allow_ext4_fast_commit"),
            HostGap::YamaPtraceScope { .. } => Some("HostOverrides::allow_yama_ptrace_scope"),
        }
    }

    /// Whether `host` overrides it.
    fn overridden_by(&self, host: HostOverrides) -> bool {
        match self {
            HostGap::Features(_) | HostGap::Nsdelegate(_) => false,
            HostGap::ModuleAutoload { .. } | HostGap::ModuleCheck { .. } => {
                host.allow_module_autoload
            }
            HostGap::SupplementaryGroups { .. } => host.allow_supplementary_groups,
            HostGap::BinfmtInterpreter { .. } => host.allow_binfmt_interpreters,
            HostGap::Ext4FastCommit { .. } => host.allow_ext4_fast_commit,
            HostGap::YamaPtraceScope { .. } => host.allow_yama_ptrace_scope,
        }
    }
}

impl fmt::Display for HostGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostGap::Features(missing) => {
                write!(f, "the host lacks what the sandbox runtime needs:")?;
                for m in missing {
                    write!(f, " {m};")?;
                }
                write!(f, " no override (ADR-007, D3)")
            }
            HostGap::Nsdelegate(missing) => write!(
                f,
                "{missing}: run `mount -o remount,nsdelegate /sys/fs/cgroup` as root; \
                 no override (ADR-042, D9)"
            ),
            HostGap::ModuleAutoload { modules } => {
                write!(
                    f,
                    "a sandbox can make the kernel load {} module(s) (the tc classifiers and \
                     binfmt handlers of ADR-007 D2, residual risks 3 and 4): {}. Fix, as root: \
                     set kernel.modules_disabled=1 after boot, or put these lines into a file \
                     under /etc/modprobe.d:",
                    modules.len(),
                    modules.join(", ")
                )?;
                for m in modules {
                    write!(f, "\ninstall {m} /bin/false")?;
                }
                write!(
                    f,
                    "\nOr accept the risk with the override HostOverrides::allow_module_autoload"
                )
            }
            HostGap::ModuleCheck { why } => write!(
                f,
                "the module autoload check cannot run: {why}. Fix that, or set \
                 kernel.modules_disabled=1 after boot, or accept the risk with the override \
                 HostOverrides::allow_module_autoload"
            ),
            HostGap::SupplementaryGroups { why } => write!(
                f,
                "{why}; a sandbox keeps them, and setgroups cannot drop them (ADR-007, D1). \
                 Fix: run the runner as a dedicated user that is in no group but its own, or \
                 accept it with the override HostOverrides::allow_supplementary_groups"
            ),
            HostGap::BinfmtInterpreter { why } => write!(
                f,
                "{why}; a sandbox runs such an interpreter from the host and can change it \
                 through /proc/self/exe (ADR-047, known limits). Fix, as root: remove the entry \
                 (`echo -1 > /proc/sys/fs/binfmt_misc/<name>`), or register it without the flag \
                 F, or give it an interpreter that root owns and that neither its group nor \
                 others may write; or accept it with the override \
                 HostOverrides::allow_binfmt_interpreters"
            ),
            HostGap::Ext4FastCommit { why } => write!(
                f,
                "{why}. On Linux 6.1 a pod held every write to such a file system for up to \
                 11.6 s through `fsync` of host files it read, and on 7.2 nothing measurable \
                 (ADR-049). Fix: put the root on a file system without ext4 fast commits, and \
                 a root on overlayfs or ecryptfs also its upper or lower directory (mke2fs \
                 does not enable them by default; `dumpe2fs -h <device>` lists \
                 `fast_commit` among the features where they are on), or accept it with the \
                 override HostOverrides::allow_ext4_fast_commit"
            ),
            HostGap::YamaPtraceScope { why } => write!(
                f,
                "{why}. At a scope of 0, or without Yama, a program in a pod can attach to the \
                 other processes of its exec, its ancestors included (for the agent, the claude \
                 process), write their memory through ptrace, process_vm_writev or \
                 /proc/<pid>/mem and take their descriptors with pidfd_getfd (ADR-060). Fix, as \
                 root: `sysctl -w kernel.yama.ptrace_scope=1`, and the line \
                 `kernel.yama.ptrace_scope = 1` in a file under /etc/sysctl.d whose name sorts \
                 after every other file that sets the key; without Yama, boot with yama in \
                 lsm=. Or accept it with the override HostOverrides::allow_yama_ptrace_scope"
            ),
        }
    }
}

/// Every check, in order: the refused gaps, or what the overrides let
/// through.
pub(crate) fn check(
    sources: &Sources,
    host: HostOverrides,
) -> Result<Vec<Overridden>, Vec<HostGap>> {
    let mut gaps = Vec::new();
    if let Err(missing) = (sources.features)() {
        gaps.push(HostGap::Features(missing));
    }
    let gaps_of = [
        nsdelegate(&sources.proc),
        modules(sources),
        groups(&sources.proc),
        binfmt(&sources.proc),
        ptrace_scope(&sources.proc),
    ];
    gaps.extend(gaps_of.into_iter().filter_map(Result::err));
    let (overridden, refused): (Vec<HostGap>, Vec<HostGap>) =
        gaps.into_iter().partition(|g| g.overridden_by(host));
    if refused.is_empty() {
        Ok(overridden.into_iter().map(Overridden::Host).collect())
    } else {
        Err(refused)
    }
}

/// The text of every refused gap, for an error.
pub(crate) fn render(gaps: &[HostGap]) -> String {
    let texts: Vec<String> = gaps.iter().map(HostGap::to_string).collect();
    format!(
        "the host preflight refused (ADR-042, D9): {}",
        texts.join("; ")
    )
}

/// How many probes `new` runs while the counters of `fc_info` read 0
/// (ADR-049, D4). A probe is missed only when a full commit lands between
/// its write and its `fdatasync`: the fast commit is then skipped, and
/// `fc_info` does not print skipped ones. The highest commit rate measured
/// in ADR-049's runs was 24.2 per second; with an assumed gap of 1 ms
/// between the two calls one probe misses with at most 0.024, three in a
/// row with at most 1.4 × 10⁻⁵. A miss lets through at most the first pod:
/// its own name files move the counters, and the next `create` refuses.
pub(crate) const FAST_COMMIT_PROBES: u32 = 3;

/// The file a probe writes in the adapter root, and removes.
const PROBE_FILE: &str = "fast-commit-probe";

/// The file system types the ext4 driver mounts.
const EXT_TYPES: [&str; 3] = ["ext2", "ext3", "ext4"];

/// The stacking file systems whose backing directory the check resolves
/// (ADR-049, D7): both pass a pod's `fsync` down in the caller, overlay to
/// the upper file (`ovl_fsync`), ecryptfs to the lower one
/// (`ecryptfs_fsync`).
const STACKED: [&str; 2] = ["overlay", "ecryptfs"];

/// Out-of-tree stacking file systems known to pass `fsync` down, whose
/// backing directory the check does not resolve: a root on one cannot be
/// told (ADR-049, D7).
const UNRESOLVED: [&str; 2] = ["aufs", "shiftfs"];

/// The file systems whose files live in memory and nowhere else, so a
/// directory on one is its own and a write there reaches no device: tmpfs
/// (`shmem_fs_type`, `mm/shmem.c`), ramfs (`fs/ramfs/inode.c`) and rootfs,
/// the initramfs root (`init/do_mounts.c`), which mountinfo names `rootfs`.
/// A backing directory on one passes without a read of
/// `/proc/filesystems` (ADR-067, D1). Not on it: hugetlbfs and devtmpfs,
/// which hold no such directory, and every type that stores files
/// elsewhere.
const MEMORY: [&str; 3] = ["tmpfs", "ramfs", "rootfs"];

/// The one type the kernel lists without `nodev` whose files are not on
/// its block device: FUSE on a block device, served by a daemon
/// (`FS_REQUIRES_DEV | FS_HAS_SUBTYPE`, `fs/fuse/inode.c`; ADR-067, D1).
const FUSEBLK: &[u8] = b"fuseblk";

/// How many directory entries the ecryptfs proof of ADR-067 D4 may
/// examine, across every level of its walk and the scan for its mark. At
/// 0.59 µs per cached entry (measured on the development host, 200,000
/// entries in 0.118 s) that is about 0.62 s in the worst case, paid once
/// per check; 2^16 would refuse a home directory level of tens of
/// thousands of entries, 2^24 would let a hostile lower tree stall a
/// `create` for about 10 s.
pub(crate) const LOWER_SCAN_LIMIT: usize = 1 << 20;

/// Whether the type `kind`, as decoded from mountinfo, is one of `list`.
fn listed(list: &[&str], kind: &[u8]) -> bool {
    list.iter().any(|name| name.as_bytes() == kind)
}

/// Whether a backing directory on the type `kind`, which is not ext2,
/// ext3 or ext4 (D2 judges those), keeps its own files, so that its device
/// is the one a write there reaches (ADR-067, D1): a type of [`MEMORY`],
/// or one the kernel lists in `/proc/filesystems` without `nodev`, which
/// it prints exactly for a driver that set `FS_REQUIRES_DEV` and so stores
/// its files on its block device; [`FUSEBLK`] excepted. Every other type
/// can show the files of another directory, or cannot be shown not to: a
/// stacking, FUSE, network or out-of-tree file system mounted over the
/// directory's path after the stacked mount would pass the mark while its
/// own device is not the one `fsync` reaches. The mountinfo type is
/// matched whole, so a FUSE subtype (`fuse.sshfs`) is never a listed name.
/// An error is the reason it cannot be told.
fn backing_type_known(sources: &Sources, kind: &[u8]) -> Result<(), String> {
    if listed(&MEMORY, kind) {
        return Ok(());
    }
    let file = sources.proc.join("filesystems");
    let text = fs::read(&file).map_err(|e| format!("{} cannot be read: {e}", file.display()))?;
    let types = filesystems(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    if kind.contains(&b'.') {
        return Err(String::from(
            "its type names a FUSE subtype after a `.`, which the kernel prints for FUSE mounts \
             only, and a FUSE daemon can take its files from any directory",
        ));
    }
    match std::str::from_utf8(kind).ok().and_then(|k| types.get(k)) {
        None => Err(format!(
            "{} does not list it, so no file system of the kernel's has that name",
            file.display()
        )),
        Some(true) => Err(format!(
            "{} lists it as nodev: the kernel does not store its files on a block device of its \
             own, so a directory on it can show the files of another directory (a stacking, \
             FUSE, network or pseudo file system)",
            file.display()
        )),
        Some(false) if kind == FUSEBLK => Err(String::from(
            "fuseblk mounts a block device, but its files are served by a user-space daemon, \
             which can take them from any directory",
        )),
        Some(false) => Ok(()),
    }
}

/// The types of a `/proc/filesystems` text, each with whether it is
/// listed `nodev`: every line `\t<name>` or `nodev\t<name>`, as
/// `filesystems_proc_show` prints them, `<name>` non-empty UTF-8; the text
/// ends with a newline; a name listed twice must agree. Anything else is
/// an error.
fn filesystems(text: &[u8]) -> Result<BTreeMap<&str, bool>, String> {
    let Some(body) = text.strip_suffix(b"\n") else {
        return Err(String::from(if text.is_empty() {
            "it lists no file system"
        } else {
            "it does not end with a newline"
        }));
    };
    let mut types = BTreeMap::new();
    for (n, line) in body.split(|b| *b == b'\n').enumerate() {
        let n = n + 1;
        let shown = line.escape_ascii();
        let mut fields = line.split(|b| *b == b'\t');
        let (Some(first), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(format!(
                "line {n} \"{shown}\" is not `nodev` or nothing, one tab and a name"
            ));
        };
        let nodev = match first {
            b"" => false,
            b"nodev" => true,
            _ => {
                return Err(format!(
                    "line {n} \"{shown}\" starts with neither `nodev` nor a tab"
                ));
            }
        };
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("line {n} \"{shown}\" has no name, or one that is not UTF-8"))?;
        if types.insert(name, nodev).is_some_and(|seen| seen != nodev) {
            return Err(format!("it lists {name} twice, once as nodev and once not"));
        }
    }
    Ok(types)
}

/// The name a mark file starts with, before the process id and a counter.
const MARK_FILE: &str = "stack-mark-";

/// One probe: a new file of one byte in `root`, written back with
/// `fdatasync`, then removed. On ext4 with fast commits that is a fast
/// commit, which `fc_info` counts.
fn probe(root: &Path) -> io::Result<()> {
    let path = root.join(PROBE_FILE);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let written = file.write_all(b"\0").and_then(|()| file.sync_data());
    drop(file);
    let removed = fs::remove_file(&path);
    written.and(removed)
}

/// The fast commit check of the adapter root (ADR-049): the root's file
/// system, from its device number and `self/mountinfo`; for an ext2, ext3
/// or ext4 mount, the counters of `fs/ext4/<device>/fc_info`, which move
/// only where fast commits are on. While they read 0 it runs up to
/// `probes` probes and reads them again. What it cannot read or parse
/// refuses. On an overlay or ecryptfs root it judges the file system of the
/// upper or lower directory instead, once it proved that directory
/// ([`stacked_backing`]); the probes still go through the root. `aufs` and
/// `shiftfs` roots cannot be told (ADR-049, D7), and neither can a backing
/// directory on a type that is not shown to keep its own files
/// ([`backing_type_known`], ADR-067). `new` asks for
/// [`FAST_COMMIT_PROBES`]; every `create` for none, since its own name
/// files are a probe and fast commits cannot be turned on by a remount.
/// mountinfo is read as bytes, and only the lines of the devices it looks
/// up must parse (ADR-063, D2), except where a backing directory's device
/// has no line, and any line may be the mount that holds it (ADR-067).
pub(crate) fn root_file_system(
    sources: &Sources,
    root: &Path,
    host: HostOverrides,
    probes: u32,
) -> Result<Option<Overridden>, HostGap> {
    match fast_commits(sources, root, probes) {
        Ok(()) => Ok(None),
        Err(gap) if gap.overridden_by(host) => Ok(Some(Overridden::Host(gap))),
        Err(gap) => Err(gap),
    }
}

fn fast_commits(sources: &Sources, root: &Path, probes: u32) -> Result<(), HostGap> {
    let unknown = |what: String| HostGap::Ext4FastCommit {
        why: format!(
            "whether the file system of the adapter root {} has ext4 fast commits cannot be \
             told: {what}",
            root.display()
        ),
    };
    let (dev, root_ino) = (sources.stat)(root)
        .map_err(|e| unknown(format!("{} cannot be looked at: {e}", root.display())))?;
    let (major, minor) = dev_numbers(dev);
    let file = sources.proc.join("self/mountinfo");
    let mountinfo = read_mountinfo(&file)
        .map_err(|e| unknown(format!("{} cannot be read: {e}", file.display())))?;
    let lines = mount_lines(&mountinfo, major, minor).map_err(unknown)?;
    // No line names a device number a file system gives its files on its
    // own (a btrfs subvolume); ext4 reports its block device in `st_dev`
    // and in mountinfo alike.
    let Some(found) = agreed_type(&lines, major, minor).map_err(unknown)? else {
        return Ok(());
    };
    let shown = found.escape_ascii().to_string();
    if listed(&UNRESOLVED, found) {
        return Err(unknown(format!(
            "it is on {shown}, a stacking file system whose lower file system this check does \
             not resolve (ADR-049, D7)"
        )));
    }
    let Some(kind) = STACKED.into_iter().find(|t| t.as_bytes() == found) else {
        if !listed(&EXT_TYPES, found) {
            return Ok(());
        }
        let subject = format!("the adapter root {}", root.display());
        return counters(
            sources,
            root,
            probes,
            (major, minor),
            &shown,
            &subject,
            &unknown,
        );
    };
    let Some(backing) =
        stacked_backing(sources, root, (dev, root_ino), kind, &lines).map_err(unknown)?
    else {
        return Ok(());
    };
    // One level is resolved: the backing directory's own file system, by
    // the same steps as a plain root's.
    let chain = format!(
        "it is on {kind}, whose {} directory {}",
        backing.role,
        backing.named.display()
    );
    let (back_dev, back_ino) = (sources.stat)(&backing.dir).map_err(|e| {
        unknown(format!(
            "{chain}: {} cannot be looked at: {e}",
            backing.dir.display()
        ))
    })?;
    let (back_major, back_minor) = dev_numbers(back_dev);
    let back_lines = mount_lines(&mountinfo, back_major, back_minor)
        .map_err(|e| unknown(format!("{chain}: {e}")))?;
    let agreed = agreed_type(&back_lines, back_major, back_minor)
        .map_err(|e| unknown(format!("{chain}: {e}")))?
        .map(<[u8]>::to_vec);
    // No line names the device (a btrfs subvolume, D2.2): the type is the
    // one of the mount that holds the directory (ADR-067, D2).
    let covered = agreed.is_none();
    let back_found = match agreed {
        Some(found) => found,
        None => covering_type(sources, &mountinfo, &backing.dir, (back_dev, back_ino))
            .map_err(|e| unknown(format!("{chain}: {e}")))?,
    };
    let back_kind = back_found.escape_ascii().to_string();
    if !listed(&EXT_TYPES, &back_found) {
        return backing_type_known(sources, &back_found).map_err(|why| {
            unknown(format!(
                "{chain} is on {back_kind}, which is not shown to keep its own files: {why}; so \
                 its own device need not be the one a write there reaches (ADR-067)"
            ))
        });
    }
    if covered {
        // ext4 names its block device in `st_dev` and in mountinfo alike
        // (D2.2): a directory beneath an ext4 mount on a device with no
        // line is not on that file system.
        return Err(unknown(format!(
            "{chain}: its device {back_major}:{back_minor} has no mountinfo line, and the mount \
             that holds it is {back_kind}, which names its own device there (ADR-067)"
        )));
    }
    let subject = format!(
        "the adapter root {} is on {kind}, whose {} directory {}",
        root.display(),
        backing.role,
        backing.named.display()
    );
    let unknown_below = |what: String| unknown(format!("{chain} is on {back_kind}: {what}"));
    counters(
        sources,
        root,
        probes,
        (back_major, back_minor),
        &back_kind,
        &subject,
        &unknown_below,
    )
}

/// The counters of the ext2, ext3 or ext4 file system on device
/// `<major>:<minor>`, and the probes through `root` while they read 0
/// (ADR-049, D2 steps 3 to 5). `subject` names what is on that file system
/// in a refusal: the root, or the root and its upper or lower directory.
fn counters(
    sources: &Sources,
    root: &Path,
    probes: u32,
    (major, minor): (u32, u32),
    kind: &str,
    subject: &str,
    unknown: &dyn Fn(String) -> HostGap,
) -> Result<(), HostGap> {
    let link = sources.sys.join(format!("dev/block/{major}:{minor}"));
    let target = fs::read_link(&link)
        .map_err(|e| unknown(format!("{} cannot be read: {e}", link.display())))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| unknown(format!("{} reads {}", link.display(), target.display())))?;
    let info = sources.proc.join("fs/ext4").join(name).join("fc_info");
    let mut done = 0;
    loop {
        let text = fs::read_to_string(&info)
            .map_err(|e| unknown(format!("{} cannot be read: {e}", info.display())))?;
        let (commits, ineligible) =
            fc_counters(&text).map_err(|e| unknown(format!("{}: {e}", info.display())))?;
        if commits > 0 || ineligible > 0 {
            return Err(HostGap::Ext4FastCommit {
                why: format!(
                    "{subject} is on {kind} with fast commits: {} of device {name} reads \
                     {commits} commits and {ineligible} ineligible",
                    info.display()
                ),
            });
        }
        if done >= probes {
            return Ok(());
        }
        // Through the root, so through the stacking layer where there is
        // one: what a pod's `fsync` takes.
        (sources.probe)(root).map_err(|e| {
            unknown(format!(
                "the probe write and fdatasync in {} failed: {e}",
                root.display()
            ))
        })?;
        done += 1;
    }
}

/// The directory beneath a stacked root whose file system its `fsync`
/// reaches: for overlay the root's place in the upper directory, for
/// ecryptfs the lower directory.
struct Backing {
    /// `upper` or `lower`.
    role: &'static str,
    /// The directory as the mount names it: `upperdir=` or the source.
    named: PathBuf,
    /// The directory to stat.
    dir: PathBuf,
}

/// The backing directory of `root`, whose device and inode number are
/// `root_id`, on the stacked mount `kind` of that device, whose mountinfo
/// lines are `lines`, proved to be the one the
/// kernel writes to (ADR-049, D7); `None` for an overlay without an upper
/// layer, which is read-only. An error is a "cannot be told".
fn stacked_backing(
    sources: &Sources,
    root: &Path,
    root_id: (u64, u64),
    kind: &str,
    lines: &[MountLine],
) -> Result<Option<Backing>, String> {
    // One superblock: every mount of it shows its source and its super
    // options.
    let first = &lines[0];
    if lines
        .iter()
        .any(|l| l.source != first.source || l.options != first.options)
    {
        return Err(format!(
            "it is on {kind}, and the mountinfo lines of its device disagree on the source or \
             the options"
        ));
    }
    // The mount the root is reached through: the deepest mount point that
    // holds it, component by component.
    let mut holding: Option<(&MountLine, &Path)> = None;
    for line in lines {
        let Ok(rest) = root.strip_prefix(&line.point) else {
            continue;
        };
        match holding {
            Some((seen, _))
                if seen.point.components().count() > line.point.components().count() => {}
            Some((seen, _)) if seen.point == line.point => {
                if seen.root != line.root {
                    return Err(format!(
                        "it is on {kind}, and two mounts of it at {} have the mount roots {} and \
                         {}",
                        line.point.display(),
                        seen.root.display(),
                        line.root.display()
                    ));
                }
            }
            _ => holding = Some((line, rest)),
        }
    }
    let Some((line, rest)) = holding else {
        return Err(format!(
            "it is on {kind}, and no mountinfo line of its device has a mount point that holds it"
        ));
    };
    if kind == "overlay" {
        overlay_backing(sources, root, line, rest)
    } else {
        ecryptfs_backing(sources, root, root_id, lines, line, rest).map(Some)
    }
}

/// An overlay's upper directory: the `upperdir=` option, with the mount
/// root and the rest of the root's path below it, proved by a mark made in
/// the root that appears there.
fn overlay_backing(
    sources: &Sources,
    root: &Path,
    line: &MountLine,
    rest: &Path,
) -> Result<Option<Backing>, String> {
    let Some(upper) = overlay_upper(&line.options).map_err(|e| format!("it is on overlay: {e}"))?
    else {
        // The kernel forces an overlay without an upper layer read-only:
        // no write and no `fsync` reaches a layer.
        if line.options.split(|b| *b == b',').next() == Some(b"ro".as_slice()) {
            return Ok(None);
        }
        return Err(String::from(
            "it is on overlay, whose mount has no upperdir= option and is not read-only",
        ));
    };
    let named = PathBuf::from(OsString::from_vec(upper.clone()));
    // The kernel looked the string up relative to the mounter's working
    // directory, after its own unescaping of `\`: neither can be read back.
    if upper.first() != Some(&b'/') {
        return Err(format!(
            "it is on overlay, whose upperdir= {:?} is not an absolute path",
            named.display()
        ));
    }
    if upper.contains(&b'\\') {
        return Err(format!(
            "it is on overlay, whose upperdir= {} holds a `\\`, which the kernel unescaped \
             before its lookup",
            named.display()
        ));
    }
    let Ok(below) = line.root.strip_prefix("/") else {
        return Err(format!(
            "it is on overlay, whose mount root {} is not absolute",
            line.root.display()
        ));
    };
    let mut dir = named.clone();
    for part in below.components().chain(rest.components()) {
        dir.push(part);
    }
    let chain = format!(
        "it is on overlay, whose upper directory {}",
        named.display()
    );
    match (sources.mark)(root, &dir) {
        // An overlay shows a file of its upper layer with that file's inode
        // number; a decoy of the mark's predictable name, made before the
        // mark, has another one (ADR-067, D3).
        Ok(MarkSeen::Seen {
            root_ino,
            backing_ino,
        }) if root_ino == backing_ino => Ok(Some(Backing {
            role: "upper",
            named,
            dir,
        })),
        Ok(MarkSeen::Seen {
            root_ino,
            backing_ino,
        }) => Err(format!(
            "{chain}: a file made in the root has inode {root_ino} there, and the file of its \
             name in {} has inode {backing_ino}, so that is another file and {} is not this \
             overlay's upper directory now (ADR-067)",
            dir.display(),
            named.display()
        )),
        Ok(MarkSeen::Absent) => Err(format!(
            "{chain}: a file made in the root did not appear in {}, so {} is not this overlay's \
             upper directory now",
            dir.display(),
            named.display()
        )),
        Err(e) => Err(format!(
            "{chain}: a file made in the root to find in {} failed: {e}",
            dir.display()
        )),
    }
}

/// ecryptfs's lower directory: its source, proved by a mount of its root,
/// which reports the lower directory's inode number (`ecryptfs_getattr`)
/// and the lower file system's id (`ecryptfs_statfs`): the source must have
/// both, on a device other than this mount's. Then by a file made in the
/// root, `root_id` reached through `line` with `rest` below its mount
/// point, that must appear in the root's lower directory (ADR-067, D4):
/// another file system with the same id and root inode over the source's
/// path (a clone) does not show it.
fn ecryptfs_backing(
    sources: &Sources,
    root: &Path,
    root_id: (u64, u64),
    lines: &[MountLine],
    line: &MountLine,
    rest: &Path,
) -> Result<Backing, String> {
    let dev = root_id.0;
    let named = PathBuf::from(OsString::from_vec(lines[0].source.clone()));
    if !named.is_absolute() {
        return Err(format!(
            "it is on ecryptfs, whose source {:?} is not an absolute path",
            named.display()
        ));
    }
    let chain = format!(
        "it is on ecryptfs, whose lower directory {}",
        named.display()
    );
    let top = lines
        .iter()
        .find(|l| l.root == Path::new("/"))
        .ok_or_else(|| format!("{chain}: no mountinfo line of it has the mount root /"))?;
    let (point_dev, point_ino) = (sources.stat)(&top.point)
        .map_err(|e| format!("{chain}: {} cannot be looked at: {e}", top.point.display()))?;
    let (lower_dev, lower_ino) =
        (sources.stat)(&named).map_err(|e| format!("{chain}: it cannot be looked at: {e}"))?;
    // The source path reaches this mount itself (`mount -t ecryptfs /d /d`,
    // or a bind of the mount over the source): the lower directory is
    // hidden under the mount and cannot be reached by its path.
    if lower_dev == dev {
        return Err(format!(
            "{chain}: the path reaches this ecryptfs mount itself, so the lower directory is \
             hidden under the mount"
        ));
    }
    if point_dev != dev || point_ino != lower_ino {
        return Err(format!(
            "{chain}: its mount point {} has inode {point_ino} on device {}:{} and the source \
             inode {lower_ino}, so the source is not this mount's lower directory now",
            top.point.display(),
            dev_numbers(point_dev).0,
            dev_numbers(point_dev).1
        ));
    }
    // The inode number alone does not name a file system (every ext4 root
    // is inode 2, a btrfs subvolume root 256). ecryptfs reports its lower
    // file system's id (`ecryptfs_statfs`); the source's must be that one,
    // and an id of 0 proves nothing.
    let point_id = (sources.fs_id)(&top.point).map_err(|e| {
        format!(
            "{chain}: the file system id of {} cannot be read: {e}",
            top.point.display()
        )
    })?;
    let lower_id = (sources.fs_id)(&named)
        .map_err(|e| format!("{chain}: its file system id cannot be read: {e}"))?;
    if point_id == 0 {
        return Err(format!(
            "{chain}: its mount point {} reports no file system id (0), so the source cannot \
             be proved to be this mount's lower directory",
            top.point.display()
        ));
    }
    if point_id != lower_id {
        return Err(format!(
            "{chain}: its mount point {} reports the file system id {point_id:#x} and the \
             source {lower_id:#x}, so the source is not this mount's lower directory now",
            top.point.display()
        ));
    }
    // The root's path below the mount point of `top`: the mount root of
    // the line it is reached through, then the rest (a bind of `/sub` at
    // `/bind` reaches `/bind/r` as `sub/r`).
    let below = line.root.strip_prefix("/").map_err(|_| {
        format!(
            "{chain}: the mount root {} is not absolute",
            line.root.display()
        )
    })?;
    let mut components = Vec::new();
    for part in below.components().chain(rest.components()) {
        let Component::Normal(name) = part else {
            return Err(format!(
                "{chain}: the root's path below {} holds {:?}",
                top.point.display(),
                part.as_os_str()
            ));
        };
        components.push(name.to_os_string());
    }
    let proof = LowerProof {
        root: root.to_path_buf(),
        point: top.point.clone(),
        components,
        source: named.clone(),
        source_dev: lower_dev,
        root_id,
        budget: LOWER_SCAN_LIMIT,
    };
    match (sources.lower_proof)(&proof) {
        Ok(LowerVerdict::Proved) => Ok(Backing {
            role: "lower",
            dir: named.clone(),
            named,
        }),
        Ok(verdict) => Err(format!("{chain}: {}", lower_refusal(&proof, &verdict))),
        Err(e) => Err(format!(
            "{chain}: a file made in the root to find in it failed: {e} (ADR-067)"
        )),
    }
}

/// Why a lower proof that did not prove refused (ADR-067, D4).
fn lower_refusal(proof: &LowerProof, verdict: &LowerVerdict) -> String {
    let point = proof.point.display();
    let not_now = "so the source is not this mount's lower directory now (ADR-067)";
    match verdict {
        LowerVerdict::Proved => String::from("proved"),
        LowerVerdict::NotDirectory { path, what } => format!(
            "the root's path through the mount point {point} reaches {} as {what}, not a \
             directory of this mount, so the root cannot be followed into the lower directory \
             by inode numbers (ADR-067)",
            path.display()
        ),
        LowerVerdict::WrongPath { path } => format!(
            "the root's path through the mount point {point}, {}, is not the adapter root now, \
             so the root cannot be followed into the lower directory (ADR-067)",
            path.display()
        ),
        LowerVerdict::NoLevel {
            dir,
            ino,
            unconfirmed,
        } => {
            let found = if *unconfirmed {
                "only entries that are not a directory with that inode carry it"
            } else {
                "no entry carries it"
            };
            format!(
                "the root's path goes through a directory with inode {ino}, and in {} {found}, \
                 {not_now}",
                dir.display()
            )
        }
        LowerVerdict::Unlistable { path, error } => format!(
            "{} cannot be listed: {error}, so the root's lower directory cannot be found \
             (ADR-067)",
            path.display()
        ),
        LowerVerdict::Missing { dir } => format!(
            "a file made in the root did not appear in {}, the root's place in it: another file \
             system with the same id and root inode, such as a clone, can stand over its path, \
             {not_now}",
            dir.display()
        ),
        LowerVerdict::StillThere { path } => format!(
            "{}, which has the inode of a file made in the root, is still there after that \
             file was removed, so it is not that file's lower file, {not_now}",
            path.display()
        ),
        LowerVerdict::TooMany { limit } => format!(
            "finding the root and a file made in it there takes more than {limit} directory \
             entries, the limit of one check (ADR-067)"
        ),
        LowerVerdict::OtherDevice { path, dev } => {
            let (major, minor) = dev_numbers(*dev);
            let (source_major, source_minor) = dev_numbers(proof.source_dev);
            format!(
                "{}, where the root's lower files are, is on device {major}:{minor} and the \
                 source on {source_major}:{source_minor}, so another mount stands in the lower \
                 tree and the source's file system is not the one that holds them (ADR-067)",
                path.display()
            )
        }
    }
}

/// What the ecryptfs proof of ADR-067 D4 is given. Nothing is written
/// outside `root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LowerProof {
    /// The adapter root: the mark is made here.
    pub(crate) root: PathBuf,
    /// The mount point of an ecryptfs line with the mount root `/`.
    pub(crate) point: PathBuf,
    /// The root's path below `point`, by component.
    pub(crate) components: Vec<OsString>,
    /// The ecryptfs source: `point`'s lower directory.
    pub(crate) source: PathBuf,
    /// The source's device, the one the check judges: every level and the
    /// lower file of the file made in the root must be on it.
    pub(crate) source_dev: u64,
    /// The root's device, the ecryptfs mount's, and its inode number.
    pub(crate) root_id: (u64, u64),
    /// How many directory entries the proof may examine in all.
    pub(crate) budget: usize,
}

/// What the ecryptfs proof found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LowerVerdict {
    /// A file made in the root appeared in the root's lower directory under
    /// its inode number, and was gone there once removed.
    Proved,
    /// A component of the root's path through the mount point is not a
    /// directory of the mount: a symlink, a file, another mount.
    NotDirectory { path: PathBuf, what: String },
    /// The path through the mount point does not reach the root.
    WrongPath { path: PathBuf },
    /// No directory of the level's inode number in the lower directory
    /// above it; `unconfirmed`: some entry carried the number but was not
    /// such a directory.
    NoLevel {
        dir: PathBuf,
        ino: u64,
        unconfirmed: bool,
    },
    /// A lower directory could not be listed.
    Unlistable { path: PathBuf, error: String },
    /// The file made in the root has no entry in the lower directory.
    Missing { dir: PathBuf },
    /// The entry with the file's inode number survived the file's removal.
    StillThere { path: PathBuf },
    /// More than the budget of entries examined.
    TooMany { limit: usize },
    /// A level, or the lower file of the file made in the root, is on
    /// another device than the source: another mount stands in the lower
    /// tree.
    OtherDevice { path: PathBuf, dev: u64 },
}

/// A node of the lower proof's file system view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) kind: NodeKind,
}

/// What a node is, as `lstat` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Directory,
    File,
    Symlink,
    Other,
}

impl NodeKind {
    fn of(kind: fs::FileType) -> NodeKind {
        if kind.is_dir() {
            NodeKind::Directory
        } else if kind.is_file() {
            NodeKind::File
        } else if kind.is_symlink() {
            NodeKind::Symlink
        } else {
            NodeKind::Other
        }
    }

    fn said(self) -> &'static str {
        match self {
            NodeKind::Directory => "a directory",
            NodeKind::File => "a regular file",
            NodeKind::Symlink => "a symbolic link",
            NodeKind::Other => "neither a directory nor a regular file",
        }
    }
}

/// The entries of a directory: each name with its `d_ino`.
pub(crate) type Entries = Box<dyn Iterator<Item = io::Result<(OsString, u64)>>>;

/// What the lower proof reads, a seam for its tests: the entries of a
/// directory with the inode numbers `readdir` gives, and `lstat`.
pub(crate) trait LowerFs {
    fn entries(&self, dir: &Path) -> io::Result<Entries>;
    fn lstat(&self, path: &Path) -> io::Result<Node>;
}

/// This host's.
pub(crate) struct HostFs;

impl LowerFs for HostFs {
    fn entries(&self, dir: &Path) -> io::Result<Entries> {
        let read = fs::read_dir(dir)?;
        Ok(Box::new(read.map(|e| e.map(|e| (e.file_name(), e.ino())))))
    }

    fn lstat(&self, path: &Path) -> io::Result<Node> {
        fs::symlink_metadata(path).map(|m| Node {
            dev: m.dev(),
            ino: m.ino(),
            kind: NodeKind::of(m.file_type()),
        })
    }
}

/// The ecryptfs proof on this host.
fn lower_proof(proof: &LowerProof) -> io::Result<LowerVerdict> {
    prove_lower(&HostFs, proof)
}

/// The ecryptfs proof of ADR-067 D4. ecryptfs gives every inode its lower
/// inode's number (`ecryptfs_inode_set`) and encrypts names, so the root's
/// lower directory is found by number: each component of the root's path
/// through the mount point is a directory of the mount with a number, and
/// each level of the source has a directory entry with it, confirmed by
/// `lstat`. Then a file made in the root must have an entry in that
/// directory with its number, which is gone once the file is removed
/// through the root. Every level found and that entry must be on the
/// source's device, the one the check judges: ecryptfs never crosses a
/// mount on its lower side, so another device there is another mount
/// standing in the lower tree. Every entry examined counts against the
/// budget. The
/// file is removed on every path.
pub(crate) fn prove_lower(fs: &dyn LowerFs, proof: &LowerProof) -> io::Result<LowerVerdict> {
    let (dev, root_ino) = proof.root_id;
    let looked = |path: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("{} cannot be looked at: {e}", path.display()),
        )
    };
    let mut path = proof.point.clone();
    let mut last = fs.lstat(&path).map_err(|e| looked(&path, e))?;
    let mut numbers = Vec::with_capacity(proof.components.len());
    for part in &proof.components {
        path.push(part);
        let node = fs.lstat(&path).map_err(|e| looked(&path, e))?;
        if node.kind != NodeKind::Directory {
            return Ok(LowerVerdict::NotDirectory {
                path,
                what: node.kind.said().to_string(),
            });
        }
        if node.dev != dev {
            let (major, minor) = dev_numbers(node.dev);
            return Ok(LowerVerdict::NotDirectory {
                path,
                what: format!("another mount (device {major}:{minor})"),
            });
        }
        numbers.push(node.ino);
        last = node;
    }
    if (last.dev, last.ino) != (dev, root_ino) {
        return Ok(LowerVerdict::WrongPath { path });
    }
    let mut left = proof.budget;
    let mut lower = proof.source.clone();
    for ino in numbers {
        match find_entry(
            fs,
            &lower,
            ino,
            NodeKind::Directory,
            &mut left,
            proof.budget,
        ) {
            // ecryptfs never crosses a mount on its lower side, so the
            // root's lower directories are on the source's device, the one
            // the check judges.
            Ok((Some((found, node)), _)) if node.dev != proof.source_dev => {
                return Ok(LowerVerdict::OtherDevice {
                    path: found,
                    dev: node.dev,
                });
            }
            Ok((Some((found, _)), _)) => lower = found,
            Ok((None, unconfirmed)) => {
                return Ok(LowerVerdict::NoLevel {
                    dir: lower,
                    ino,
                    unconfirmed,
                });
            }
            Err(verdict) => return Ok(verdict),
        }
    }
    let mark = proof.root.join(mark_name());
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&mark)?;
    let found = file
        .metadata()
        .map(|m| find_entry(fs, &lower, m.ino(), NodeKind::File, &mut left, proof.budget));
    drop(file);
    let removed = fs::remove_file(&mark);
    let found = found?;
    removed?;
    match found {
        Err(verdict) => Ok(verdict),
        Ok((None, _)) => Ok(LowerVerdict::Missing { dir: lower }),
        Ok((Some((entry, node)), _)) if node.dev != proof.source_dev => {
            Ok(LowerVerdict::OtherDevice {
                path: entry,
                dev: node.dev,
            })
        }
        Ok((Some((entry, _)), _)) => match fs.lstat(&entry) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(LowerVerdict::Proved),
            Ok(_) => Ok(LowerVerdict::StillThere { path: entry }),
            Err(e) => Err(looked(&entry, e)),
        },
    }
}

/// The first entry of `dir` whose `d_ino` is `ino` and whose `lstat` is a
/// `want` with that number, with that `lstat`, and whether an entry
/// carried the number without that; each entry examined takes one of
/// `left`.
fn find_entry(
    fs: &dyn LowerFs,
    dir: &Path,
    ino: u64,
    want: NodeKind,
    left: &mut usize,
    limit: usize,
) -> Result<(Option<(PathBuf, Node)>, bool), LowerVerdict> {
    let unlistable = |e: io::Error| LowerVerdict::Unlistable {
        path: dir.to_path_buf(),
        error: e.to_string(),
    };
    let mut unconfirmed = false;
    for entry in fs.entries(dir).map_err(unlistable)? {
        let (name, number) = entry.map_err(unlistable)?;
        *left = left.checked_sub(1).ok_or(LowerVerdict::TooMany { limit })?;
        if number != ino {
            continue;
        }
        let path = dir.join(&name);
        match fs.lstat(&path) {
            Ok(node) if node.kind == want && node.ino == ino => {
                return Ok((Some((path, node)), unconfirmed));
            }
            _ => unconfirmed = true,
        }
    }
    Ok((None, unconfirmed))
}

/// The name of the next mark file: unique per process and call, so
/// concurrent checks of one root never collide.
pub(crate) fn mark_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{MARK_FILE}{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// What a mark found in the directory it looked in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MarkSeen {
    /// No regular file of the mark's name.
    Absent,
    /// A regular file of the mark's name: the inode number the root shows
    /// for the mark, and the one the directory shows for its file.
    Seen { root_ino: u64, backing_ino: u64 },
}

/// The proof of an overlay's upper directory: an empty file made in `root`
/// is a regular file in `backing` too, with the inode number the root
/// shows for it. Nothing is written or synced; the file is removed through
/// `root` whatever the lookup found.
pub(crate) fn mark(root: &Path, backing: &Path) -> io::Result<MarkSeen> {
    mark_in(root, backing, &mark_name())
}

/// [`mark`] under the name `name`.
pub(crate) fn mark_in(root: &Path, backing: &Path, name: &str) -> io::Result<MarkSeen> {
    let path = root.join(name);
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let seen = file
        .metadata()
        .and_then(|made| match fs::symlink_metadata(backing.join(name)) {
            Ok(meta) if meta.file_type().is_file() => Ok(MarkSeen::Seen {
                root_ino: made.ino(),
                backing_ino: meta.ino(),
            }),
            Ok(_) => Ok(MarkSeen::Absent),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(MarkSeen::Absent),
            Err(e) => Err(e),
        });
    drop(file);
    let removed = fs::remove_file(&path);
    let seen = seen?;
    removed?;
    Ok(seen)
}

/// `realpath`, for the mount that holds a backing directory.
fn canonical(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path)
}

/// `stat` with symlinks followed, as the kernel looked up `upperdir=` and
/// an ecryptfs source (`LOOKUP_FOLLOW`).
fn stat(path: &Path) -> io::Result<(u64, u64)> {
    fs::metadata(path).map(|m| (m.dev(), m.ino()))
}

/// `statfs`'s file system id, from `boneli-sys`.
fn fs_id(path: &Path) -> io::Result<u64> {
    boneli_sys::fs::file_system_id(path).map_err(|e| io::Error::other(e.to_string()))
}

/// A device number's major and minor, as glibc's `gnu_dev_major` and
/// `gnu_dev_minor` split it: the major is bits 8 to 19 and 44 to 63, the
/// minor bits 0 to 7 and 20 to 43.
pub(crate) fn dev_numbers(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    // Both are masked to 32 bits.
    (major as u32, minor as u32)
}

/// One line of `self/mountinfo` (proc(5)), with the mount root, the mount
/// point, the type and the source decoded: all of them bytes, since the
/// kernel prints any byte above 0x7f raw (ADR-063).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MountLine {
    /// The directory of the file system that is the root of this mount.
    pub(crate) root: PathBuf,
    /// Where it is mounted.
    pub(crate) point: PathBuf,
    /// The file system type; a FUSE subtype is the mounter's string and
    /// may hold escaped bytes.
    pub(crate) kind: Vec<u8>,
    /// The source: a device, a directory, or anything the mounter passed.
    pub(crate) source: Vec<u8>,
    /// The super options as printed: their values are escaped, and a `,`
    /// in one is `\054`.
    pub(crate) options: Vec<u8>,
}

/// The bytes of a mountinfo file. A mount point is any byte string its
/// mounter chose, so the text is not UTF-8 in general, and a decode of the
/// whole file would refuse a host for a mount nothing here looks at
/// (ADR-063).
fn read_mountinfo(file: &Path) -> io::Result<Vec<u8>> {
    fs::read(file)
}

/// The lines of a mountinfo text: they end at `\n` only, so a `\r` stays a
/// byte of the last field (ADR-063, D1).
fn text_lines(mountinfo: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    mountinfo.split(|b| *b == b'\n')
}

/// The fields of a mountinfo line, split at single blanks.
fn fields(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|b| *b == b' ')
}

/// The mountinfo lines of the device `<major>:<minor>`, in order. An error
/// when such a line is cut short or holds an escape the kernel does not
/// print. Lines of other devices are matched by their third field only,
/// whatever their bytes or their shape (ADR-063, D2).
pub(crate) fn mount_lines(
    mountinfo: &[u8],
    major: u32,
    minor: u32,
) -> Result<Vec<MountLine>, String> {
    let dev = format!("{major}:{minor}");
    let mut found = Vec::new();
    for line in text_lines(mountinfo) {
        let fields: Vec<&[u8]> = fields(line).collect();
        if fields.get(2).copied() != Some(dev.as_bytes()) {
            continue;
        }
        found.push(mount_line(line, &fields, &dev)?);
    }
    Ok(found)
}

/// Every line of a mountinfo text, each parsed as strictly as
/// [`mount_lines`] parses the lines of its device; empty lines are none.
fn all_mount_lines(mountinfo: &[u8]) -> Result<Vec<MountLine>, String> {
    let mut found = Vec::new();
    for line in text_lines(mountinfo).filter(|l| !l.is_empty()) {
        let fields: Vec<&[u8]> = fields(line).collect();
        let dev = fields
            .get(2)
            .map_or_else(String::new, |d| d.escape_ascii().to_string());
        found.push(mount_line(line, &fields, &dev)?);
    }
    Ok(found)
}

/// One mountinfo line, split into `fields`, of the device `dev` (for the
/// error).
fn mount_line(line: &[u8], fields: &[&[u8]], dev: &str) -> Result<MountLine, String> {
    // The root and the mount point start with `/`, and no option or
    // optional field is `-`, so the first `-` is the separator.
    let sep = fields
        .iter()
        .skip(3)
        .position(|f| *f == b"-")
        .map(|i| i + 3);
    let kind = sep
        .and_then(|s| fields.get(s + 1))
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            format!(
                "a mountinfo line of device {dev} has no type: \"{}\"",
                line.escape_ascii()
            )
        })?;
    let (Some(root), Some(point), Some(source), Some(options)) = (
        fields.get(3),
        fields.get(4),
        sep.and_then(|s| fields.get(s + 2)),
        sep.and_then(|s| fields.get(s + 3)),
    ) else {
        return Err(format!(
            "a mountinfo line of device {dev} is cut short: \"{}\"",
            line.escape_ascii()
        ));
    };
    let decoded = |field: &[u8]| {
        unescape(field).map_err(|e| format!("a mountinfo line of device {dev}: {e}"))
    };
    Ok(MountLine {
        root: PathBuf::from(OsString::from_vec(decoded(root)?)),
        point: PathBuf::from(OsString::from_vec(decoded(point)?)),
        kind: decoded(kind)?,
        source: decoded(source)?,
        options: options.to_vec(),
    })
}

/// The type of the mount that holds a directory whose device
/// `<major>:<minor>` has no mountinfo line (a btrfs subvolume, D2.2): of
/// every line, the deepest mount point that holds the directory's resolved
/// path component by component (`/srv/a` does not hold `/srv/ab`), and
/// every line at that mount point must name one type. Every line must
/// parse, since any of them could be that mount. The resolved path must
/// be the directory itself, `id` (device and inode): a device mounted only
/// in another mount namespace has no line here either, and a path through
/// `/proc/<pid>/root` resolves into this namespace, where another mount
/// holds the path (ADR-067, D2).
fn covering_type(
    sources: &Sources,
    mountinfo: &[u8],
    dir: &Path,
    id: (u64, u64),
) -> Result<Vec<u8>, String> {
    let (major, minor) = dev_numbers(id.0);
    let resolved = (sources.canonical)(dir)
        .map_err(|e| format!("{} cannot be resolved: {e}", dir.display()))?;
    let again = (sources.stat)(&resolved).map_err(|e| {
        format!(
            "{}, the resolved path of {}, cannot be looked at: {e}",
            resolved.display(),
            dir.display()
        )
    })?;
    if again != id {
        let (again_major, again_minor) = dev_numbers(again.0);
        return Err(format!(
            "its device {major}:{minor} has no mountinfo line, and its resolved path {} is \
             inode {} on device {again_major}:{again_minor}, not the directory (inode {} on \
             {major}:{minor}): the path leaves this mount namespace (through /proc/<pid>/root) \
             or changed while it was read, so no mount here is shown to hold it (ADR-067)",
            resolved.display(),
            again.1,
            id.1
        ));
    }
    let lines = all_mount_lines(mountinfo)?;
    let mut deepest: Option<&Path> = None;
    for line in &lines {
        if resolved.starts_with(&line.point)
            && deepest.is_none_or(|d| line.point.components().count() > d.components().count())
        {
            deepest = Some(&line.point);
        }
    }
    let Some(point) = deepest else {
        return Err(format!(
            "its device {major}:{minor} has no mountinfo line, and no line has a mount point \
             that holds {}",
            resolved.display()
        ));
    };
    let mut kind: Option<&[u8]> = None;
    for line in lines.iter().filter(|l| l.point == point) {
        match kind {
            Some(seen) if seen != line.kind => {
                return Err(format!(
                    "its device {major}:{minor} has no mountinfo line, and the lines of {}, \
                     the mount point that holds {}, name the types {} and {}",
                    point.display(),
                    resolved.display(),
                    seen.escape_ascii(),
                    line.kind.escape_ascii()
                ));
            }
            _ => kind = Some(&line.kind),
        }
    }
    Ok(kind.map(<[u8]>::to_vec).unwrap_or_default())
}

/// The one type of the lines of a device: `None` when there is no line,
/// an error when they disagree.
fn agreed_type(lines: &[MountLine], major: u32, minor: u32) -> Result<Option<&[u8]>, String> {
    let mut found: Option<&[u8]> = None;
    for line in lines {
        match found {
            None => found = Some(&line.kind),
            Some(seen) if seen == line.kind => {}
            Some(seen) => {
                return Err(format!(
                    "the mountinfo lines of device {major}:{minor} name the types {} and {}",
                    seen.escape_ascii(),
                    line.kind.escape_ascii()
                ));
            }
        }
    }
    Ok(found)
}

/// The file system type of the device `<major>:<minor>` in a mountinfo
/// text: the field after the ` - ` separator of every line whose third
/// field names the device, decoded. `None` when no line does; an error
/// when the lines disagree or one has no type. The check itself reads
/// [`mount_lines`]; this is the tests' view.
#[cfg(test)]
pub(crate) fn mount_type(
    mountinfo: &[u8],
    major: u32,
    minor: u32,
) -> Result<Option<Vec<u8>>, String> {
    let lines = mount_lines(mountinfo, major, minor)?;
    agreed_type(&lines, major, minor).map(|k| k.map(<[u8]>::to_vec))
}

/// A mountinfo field decoded: the kernel prints a byte it escapes as `\`
/// and exactly three octal digits (`seq_escape`, `mangle`), never `\000`,
/// and every other byte as itself. Any other `\` is an error.
pub(crate) fn unescape(field: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while let Some(&b) = field.get(i) {
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let byte = field
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .map(|d| d.iter().fold(0u32, |v, c| v * 8 + u32::from(c - b'0')))
            .and_then(|v| u8::try_from(v).ok())
            .filter(|v| *v != 0)
            .ok_or_else(|| {
                format!(
                    "\"{}\" has a `\\` that is not an octal escape of a byte from 1 to 255",
                    field.escape_ascii()
                )
            })?;
        out.push(byte);
        i += 4;
    }
    Ok(out)
}

/// The decoded value of an overlay's `upperdir=` super option: `None`
/// without one; an error when it is there twice, has no value or does not
/// decode. The options are split at `,` and the first `=` as printed, and
/// the key is compared byte for byte after decoding.
pub(crate) fn overlay_upper(options: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut found = None;
    for option in options.split(|b| *b == b',') {
        let (key, value) = match option.iter().position(|b| *b == b'=') {
            Some(at) => {
                let (key, rest) = option.split_at(at);
                (key, rest.get(1..))
            }
            None => (option, None),
        };
        if unescape(key)? != b"upperdir" {
            continue;
        }
        let value = value.ok_or("its upperdir option has no value")?;
        if found.is_some() {
            return Err(String::from("its options name upperdir= twice"));
        }
        found = Some(unescape(value)?);
    }
    Ok(found)
}

/// The `commits` and `ineligible` counters of an `fc_info` text: exactly
/// one `<n> commits` and one `<n> ineligible` line each, `<n>` a decimal
/// `u64` (Linux 6.1 and 7.2 print `%ld`).
pub(crate) fn fc_counters(text: &str) -> Result<(u64, u64), String> {
    let count = |key: &str| -> Result<u64, String> {
        let mut found = None;
        for line in text.lines() {
            let mut fields = line.split_ascii_whitespace();
            let (Some(n), Some(k), None) = (fields.next(), fields.next(), fields.next()) else {
                continue;
            };
            if k != key {
                continue;
            }
            if found.is_some() {
                return Err(format!("more than one {key} line"));
            }
            if !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("{key} reads {n:?}, not a decimal count"));
            }
            let value = n
                .parse()
                .map_err(|_| format!("{key} reads {n:?}, more than a u64"))?;
            found = Some(value);
        }
        found.ok_or_else(|| format!("no {key} line"))
    };
    Ok((count("commits")?, count("ineligible")?))
}

fn nsdelegate(proc: &Path) -> Result<(), HostGap> {
    let file = proc.join("self/mountinfo");
    match fs::read(&file) {
        Ok(text) => Features::nsdelegate(&text).map_err(HostGap::Nsdelegate),
        Err(e) => Err(HostGap::Nsdelegate(Missing::CgroupNsdelegate {
            options: format!("{} unreadable: {e}", file.display()),
        })),
    }
}

/// The fields after `key` on its line of a `/proc/<pid>/status` text.
fn status_field<'a>(status: &'a str, key: &str) -> Option<Vec<&'a str>> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|rest| rest.split_ascii_whitespace().collect())
}

/// The id at `index` of a `Uid:` or `Gid:` line: 1 is the effective one.
fn status_id(status: &str, key: &str, index: usize) -> Result<u32, String> {
    let fields = status_field(status, key).ok_or_else(|| format!("no {key} line"))?;
    let field = fields
        .get(index)
        .ok_or_else(|| format!("a short {key} line"))?;
    field
        .parse()
        .map_err(|_| format!("{key} has {field:?}, not an id"))
}

fn read_status(proc: &Path) -> Result<String, String> {
    let file = proc.join("self/status");
    fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))
}

fn groups(proc: &Path) -> Result<(), HostGap> {
    let gap = |why: String| HostGap::SupplementaryGroups { why };
    let status =
        read_status(proc).map_err(|e| gap(format!("the runner's groups are unknown: {e}")))?;
    let gid = status_id(&status, "Gid:", 1)
        .map_err(|e| gap(format!("the runner's gid is unknown: {e}")))?;
    let listed = status_field(&status, "Groups:").ok_or_else(|| {
        gap(String::from(
            "the runner's groups are unknown: no Groups: line",
        ))
    })?;
    let mut others = Vec::new();
    for group in listed {
        let id: u32 = group.parse().map_err(|_| {
            gap(format!(
                "the runner's groups are unknown: {group:?} is no id"
            ))
        })?;
        if id != gid {
            others.push(id.to_string());
        }
    }
    if others.is_empty() {
        Ok(())
    } else {
        Err(gap(format!(
            "the runner has the supplementary group(s) {} besides its gid {gid}",
            others.join(", ")
        )))
    }
}

/// The inode of the initial user namespace, fixed since Linux 3.8
/// (`USER_NS_INIT_INO` in uapi `linux/nsfs.h`, `PROC_USER_INIT_INO` before
/// 6.17).
const USER_NS_INIT_INO: u64 = 0xEFFF_FFFD;

/// The inode of the initial PID namespace, fixed likewise
/// (`PID_NS_INIT_INO`).
const PID_NS_INIT_INO: u64 = 0xEFFF_FFFC;

/// The inode of the initial mount namespace (`MNT_NS_INIT_INO`), fixed only
/// since Linux 6.17: commit 7f4f229195b7 ("mntns: use stable inode number
/// for initial mount ns"), merged for 6.17-rc1. Before it the initial
/// mount namespace's inode is allocated at boot like any other.
const MNT_NS_INIT_INO: u64 = 0xEFFF_FFF8;

/// The first release whose initial mount namespace has
/// [`MNT_NS_INIT_INO`].
const MNT_NS_INIT_INO_SINCE: (u32, u32) = (6, 17);

/// The inode a `/proc/self/ns/<kind>` link names (`<kind>:[<inode>]`).
fn ns_inode(proc: &Path, kind: &str) -> Result<u64, String> {
    let link = proc.join("self/ns").join(kind);
    let target =
        fs::read_link(&link).map_err(|e| format!("{} cannot be read: {e}", link.display()))?;
    let text = target.to_string_lossy();
    text.strip_prefix(kind)
        .and_then(|t| t.strip_prefix(":["))
        .and_then(|t| t.strip_suffix(']'))
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| format!("{} reads {text:?}", link.display()))
}

/// The major and minor of a kernel release (`7.2.10-200.fc44.x86_64`).
fn release_of(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// The mount at `/` in a mountinfo text, as its mount ID and its root
/// field: the last line whose mount point is `/`, since a later mount on
/// the point hides the earlier ones. `None` when no line has it, which is
/// what a process whose root is no mount point sees (a chroot: the kernel
/// skips mounts its root cannot reach). A line with fewer than five fields
/// is skipped, and both fields are compared as printed, byte for byte
/// (ADR-063).
fn root_mount(mountinfo: &[u8]) -> Option<(&[u8], &[u8])> {
    text_lines(mountinfo)
        .filter_map(|line| {
            let mut fields = fields(line);
            let id = fields.next()?;
            let root = fields.nth(2)?;
            (fields.next()? == b"/").then_some((id, root))
        })
        .next_back()
}

/// Whether the runner is detectably outside the host's mount namespace,
/// with why. The kernel's modprobe helper runs with the init task's root
/// and mounts, and a binfmt_misc interpreter was opened where it was
/// registered, so the module tree, kmod's configuration and the
/// interpreters this preflight reads are the host's only there. In order:
///
/// - The initial user and PID namespaces have fixed inodes on every
///   supported kernel: another one refuses (in a PID namespace of its own,
///   `/proc/1` would be a container's init, not the host's).
/// - The initial mount namespace has a fixed inode since 6.17: another one
///   refuses there; a release whose version cannot be read so refuses.
/// - The mount at `/` of `/proc/self/mountinfo` against `/proc/1/mountinfo`
///   (mode 0444, no ptrace check; with the PID check above, PID 1 is the
///   host's init): mount IDs come from one global allocator, so a copied
///   mount namespace has its own, and a chroot shows no `/` at all, or
///   another mount there. No `/` line, or another mount ID or root field,
///   refuses on every kernel.
/// - Where `/proc/1/mountinfo` cannot be read (`hidepid`), the initial
///   mount inode decides on 6.17 and newer; before 6.17 nothing can, and it
///   refuses.
fn outside_host_mounts(proc: &Path) -> Option<String> {
    for (kind, initial) in [("user", USER_NS_INIT_INO), ("pid", PID_NS_INIT_INO)] {
        match ns_inode(proc, kind) {
            Err(why) => return Some(why),
            Ok(ino) if ino != initial => {
                return Some(format!(
                    "the runner is in a {kind} namespace of its own ({kind}:[{ino}], the initial \
                     one is {kind}:[{initial}]), so not in the host's mount namespace"
                ));
            }
            Ok(_) => {}
        }
    }
    let mnt = match ns_inode(proc, "mnt") {
        Err(why) => return Some(why),
        Ok(ino) => ino,
    };
    let file = proc.join("sys/kernel/osrelease");
    let release = match fs::read_to_string(&file) {
        Err(e) => return Some(format!("{} cannot be read: {e}", file.display())),
        Ok(text) => text,
    };
    let release = release.trim_end();
    let fixed_inode = match release_of(release) {
        _ if mnt == MNT_NS_INIT_INO => true,
        None => {
            return Some(format!(
                "{} reads {release:?}, so whether mnt:[{mnt}] is the initial mount namespace \
                 cannot be told",
                file.display()
            ));
        }
        Some(version) if version >= MNT_NS_INIT_INO_SINCE => {
            return Some(format!(
                "the runner's mount namespace mnt:[{mnt}] is not the initial one, \
                 mnt:[{MNT_NS_INIT_INO}] on Linux 6.17 and newer ({release})"
            ));
        }
        // Before 6.17 the initial mount namespace has no fixed inode.
        Some(_) => false,
    };
    let own_file = proc.join("self/mountinfo");
    let own = match read_mountinfo(&own_file) {
        Err(e) => return Some(format!("{} cannot be read: {e}", own_file.display())),
        Ok(text) => text,
    };
    let Some((own_id, own_root)) = root_mount(&own) else {
        return Some(String::from(
            "the runner's mountinfo has no mount at /, so its root is no mount point (a chroot)",
        ));
    };
    let init = proc.join("1/mountinfo");
    match read_mountinfo(&init) {
        Ok(text) => match root_mount(&text) {
            Some((id, root)) if id == own_id && root == own_root => None,
            Some((id, root)) => Some(format!(
                "the runner's / is mount {} (root {}), the host init's is mount {} (root {})",
                own_id.escape_ascii(),
                own_root.escape_ascii(),
                id.escape_ascii(),
                root.escape_ascii()
            )),
            None => Some(format!("{} has no mount at /", init.display())),
        },
        Err(_) if fixed_inode => None,
        Err(e) => Some(format!(
            "{} cannot be read ({e}), and before Linux 6.17 the mount namespace mnt:[{mnt}] \
             cannot be told from the initial one without it",
            init.display()
        )),
    }
}

/// The refusal text of a check whose sources are the host's only in the
/// host's mount namespace.
fn not_the_hosts(why: &str) -> String {
    format!(
        "{why}; the kernel's modprobe and binfmt_misc interpreters resolve in the host's mount \
         namespace, so what this runner reads there is not what they use. Run the runner in the \
         host's mount namespace"
    )
}

/// The binfmt_misc entries a sandbox could change the interpreter of.
fn binfmt(proc: &Path) -> Result<(), HostGap> {
    let gap = |why: String| HostGap::BinfmtInterpreter { why };
    let dir = proc.join("sys/fs/binfmt_misc");
    let entries = match fs::read_dir(&dir) {
        // No binfmt_misc in this kernel: nothing is registered.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(gap(format!("{} cannot be listed: {e}", dir.display()))),
        Ok(entries) => entries,
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|e| gap(format!("{} cannot be listed: {e}", dir.display())))?;
        names.insert(entry.file_name());
    }
    // An empty mount point: entries registered before an unmount stay in the
    // kernel and cannot be read.
    if !names.contains(&OsString::from("status")) {
        return Err(gap(format!(
            "binfmt_misc is not mounted at {}, so its entries cannot be read (mount it with \
             `mount -t binfmt_misc binfmt_misc {}` as root)",
            dir.display(),
            dir.display()
        )));
    }
    let read = |name: &OsString| {
        let file = dir.join(name);
        fs::read_to_string(&file)
            .map_err(|e| gap(format!("{} cannot be read: {e}", file.display())))
    };
    if read(&OsString::from("status"))?.trim_end() == "disabled" {
        return Ok(());
    }
    if let Some(why) = outside_host_mounts(proc) {
        return Err(gap(not_the_hosts(&why)));
    }
    let status = read_status(proc).map_err(|e| gap(format!("the runner's uid is unknown: {e}")))?;
    let uid = status_id(&status, "Uid:", 1)
        .map_err(|e| gap(format!("the runner's uid is unknown: {e}")))?;
    let mut found = Vec::new();
    for name in names.iter().filter(|n| *n != "status" && *n != "register") {
        let text = read(name)?;
        let shown = name.to_string_lossy();
        if let Some(why) = entry_problem(&text, uid) {
            found.push(format!("{shown}: {why}"));
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(gap(format!(
            "binfmt_misc entries with the flag F: {}",
            found.join("; ")
        )))
    }
}

/// What makes one binfmt_misc entry a gap for a runner of `uid`, if
/// anything: enabled, with the flag `F`, and an interpreter the runner's
/// user owns or that its group or others may write, or one that cannot be
/// looked at. The kernel opened the interpreter when it was registered and
/// runs that file, so only the file counts, not the directories above it.
fn entry_problem(text: &str, uid: u32) -> Option<String> {
    let mut lines = text.lines();
    if lines.next() != Some("enabled") {
        return None;
    }
    let mut interpreter = None;
    let mut flags = "";
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("interpreter ") {
            interpreter = Some(path);
        } else if let Some(f) = line.strip_prefix("flags:") {
            flags = f.trim();
        }
    }
    if !flags.contains('F') {
        return None;
    }
    let Some(path) = interpreter else {
        return Some(String::from("no interpreter line"));
    };
    match fs::metadata(path) {
        Err(e) => Some(format!("its interpreter {path} cannot be looked at: {e}")),
        Ok(meta) if meta.uid() == uid => Some(format!(
            "its interpreter {path} is owned by the runner's uid {uid}"
        )),
        Ok(meta) if meta.permissions().mode() & 0o022 != 0 => Some(format!(
            "its interpreter {path} has mode {:o}, writable by its group or others",
            meta.permissions().mode() & 0o7777
        )),
        Ok(_) => None,
    }
}

/// Yama's ptrace scope (ADR-060, D2): the kernel holds 0 to 3 and prints
/// the value with a newline. 1, 2 and 3 pass; 0 refuses, and so does a
/// kernel without Yama, which behaved exactly like 0 (measured). Anything
/// else cannot come from the kernel and refuses as well: the value is
/// neither trimmed nor parsed. Yama keeps one value for the whole host, so
/// the file reads the same in every namespace.
fn ptrace_scope(proc: &Path) -> Result<(), HostGap> {
    let gap = |why: String| HostGap::YamaPtraceScope { why };
    let file = proc.join("sys/kernel/yama/ptrace_scope");
    match fs::read_to_string(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => Err(gap(format!(
            "{} does not exist: Yama is not built into this kernel or not enabled (the lsm= \
             boot parameter or CONFIG_LSM must list yama)",
            file.display()
        ))),
        Err(e) => Err(gap(format!("{} cannot be read: {e}", file.display()))),
        Ok(text) => match text.strip_suffix('\n').unwrap_or(&text) {
            "1" | "2" | "3" => Ok(()),
            "0" => Err(gap(String::from("kernel.yama.ptrace_scope is 0"))),
            other => Err(gap(format!(
                "{} reads {other:?}, not 0, 1, 2 or 3, so the scope cannot be told",
                file.display()
            ))),
        },
    }
}

/// The module autoload check.
fn modules(sources: &Sources) -> Result<(), HostGap> {
    let gap = |why: String| HostGap::ModuleCheck { why };
    let file = sources.proc.join("sys/kernel/modules_disabled");
    match fs::read_to_string(&file) {
        // A kernel without module support loads nothing.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(gap(format!("{}: {e}", file.display()))),
        Ok(text) => match text.strip_suffix('\n').unwrap_or(&text) {
            "1" => return Ok(()),
            "0" => {}
            other => return Err(gap(format!("{} reads {other:?}", file.display()))),
        },
    }
    if let Some(why) = outside_host_mounts(&sources.proc) {
        return Err(gap(not_the_hosts(&why)));
    }
    let file = sources.proc.join("sys/kernel/osrelease");
    let release = fs::read_to_string(&file).map_err(|e| gap(format!("{}: {e}", file.display())))?;
    let release = release.strip_suffix('\n').unwrap_or(&release);
    if release.is_empty() || release == "." || release == ".." || release.contains('/') {
        return Err(gap(format!("{} reads {release:?}", file.display())));
    }
    let mut seen = BTreeSet::new();
    let mut wanted = BTreeSet::new();
    for base in &sources.modules {
        let dir = base.join(release);
        let meta = match fs::metadata(&dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(gap(format!("{}: {e}", dir.display()))),
            Ok(meta) => meta,
        };
        if !meta.is_dir() {
            return Err(gap(format!("{} is no directory", dir.display())));
        }
        if !seen.insert((meta.dev(), meta.ino())) {
            continue;
        }
        let read = |name: &str| {
            let file = dir.join(name);
            fs::read(&file).map_err(|e| gap(format!("{}: {e}", file.display())))
        };
        wanted.extend(alias_modules(&read("modules.alias")?));
        wanted.extend(dep_modules(&read("modules.dep")?));
    }
    // Modules are enabled, so the kernel has a tree somewhere: one this
    // runner cannot see may be the host's, which modprobe reads.
    if seen.is_empty() {
        let bases: Vec<String> = sources
            .modules
            .iter()
            .map(|b| b.display().to_string())
            .collect();
        return Err(gap(format!(
            "kernel.modules_disabled is 0, but no module tree of {release} is under {}; \
             modprobe reads the host's",
            bases.join(" or ")
        )));
    }
    // A tree without any of these modules: nothing to keep out.
    if wanted.is_empty() {
        return Ok(());
    }
    let config = Config::load(&sources.modprobe).map_err(gap)?;
    let modules: Vec<String> = wanted.into_iter().filter(|m| !config.covers(m)).collect();
    if modules.is_empty() {
        Ok(())
    } else {
        Err(HostGap::ModuleAutoload { modules })
    }
}

/// A module name as kmod compares it: `-` is `_`.
fn underscored(name: &str) -> String {
    name.replace('-', "_")
}

/// The modules a `net-cls-*`, `binfmt-*` or `cls-*` alias of a
/// `modules.alias` text names (`-` or `_` alike; 6.1's `cls_<kind>` request
/// resolves a plain `cls_*` alias too). depmod writes one `alias <name> <module>` per line; the prefix is
/// compared on the bytes, so the other aliases of a 1.5 MB list cost one
/// comparison each (it runs before every `create`).
fn alias_modules(text: &[u8]) -> BTreeSet<String> {
    const WANTED: [&[u8]; 6] = [
        b"net-cls-",
        b"net_cls_",
        b"binfmt-",
        b"binfmt_",
        b"cls-",
        b"cls_",
    ];
    text.split(|b| *b == b'\n')
        .filter_map(|line| {
            let alias = line.strip_prefix(b"alias ")?;
            if !WANTED.iter().any(|w| alias.starts_with(w)) {
                return None;
            }
            let line = String::from_utf8_lossy(alias);
            let mut fields = line.split_ascii_whitespace();
            fields.next()?;
            Some(underscored(fields.next()?))
        })
        .collect()
}

/// The modules a `modules.dep` text lists whose name starts with `cls_`, in
/// any directory: Linux 6.1 asks for `cls_<kind>` by module name (ADR-044
/// D4), so an out-of-tree classifier without a `net-cls-` alias
/// (`updates/dkms/cls_x.ko`) loads too. The name is the file name up to its
/// first `.` with `-` as `_`, as kmod names it.
fn dep_modules(text: &[u8]) -> BTreeSet<String> {
    text.split(|b| *b == b'\n')
        .filter_map(|line| {
            let path = line.split(|b| *b == b':').next()?;
            let file = path.rsplit(|b| *b == b'/').next()?;
            file.windows(3).position(|w| w == b".ko")?;
            // kmod's module name: the file name up to its first `.`
            // (`cls_qq.v2.ko` is `cls_qq`), `-` as `_` (`cls-zz.ko` is
            // `cls_zz`).
            let end = file.iter().position(|b| *b == b'.')?;
            let name = underscored(&String::from_utf8_lossy(&file[..end]));
            name.starts_with("cls_").then_some(name)
        })
        .collect()
}

/// One `install` line of the configuration, in kmod's terms.
#[derive(Debug, PartialEq, Eq)]
struct Install {
    /// The module pattern, with `-` as `_` outside brackets.
    pattern: Vec<u8>,
    /// Whether the command does nothing (one of [`NO_LOAD`]).
    keeps_out: bool,
}

/// The `install` lines of kmod's configuration, in the order kmod reads
/// them.
#[derive(Debug, Default)]
struct Config {
    installs: Vec<Install>,
}

impl Config {
    /// Reads the configuration as kmod does: of the `*.conf` files (not
    /// hidden, not directories) of every directory, the one of a name in
    /// the directory of highest precedence, all sorted by name and read in
    /// that order. A directory that does not exist is skipped; anything
    /// else that cannot be read fails.
    fn load(dirs: &[PathBuf]) -> Result<Config, String> {
        let mut files: BTreeMap<OsString, PathBuf> = BTreeMap::new();
        for dir in dirs {
            let entries = match fs::read_dir(dir) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{} cannot be listed: {e}", dir.display())),
                Ok(entries) => entries,
            };
            for entry in entries {
                let entry =
                    entry.map_err(|e| format!("{} cannot be listed: {e}", dir.display()))?;
                let name = entry.file_name();
                let bytes = name.as_bytes();
                if bytes.first() == Some(&b'.') || !bytes.ends_with(b".conf") {
                    continue;
                }
                let path = dir.join(&name);
                let meta = fs::metadata(&path)
                    .map_err(|e| format!("{} cannot be looked at: {e}", path.display()))?;
                if meta.is_dir() {
                    continue;
                }
                files.entry(name).or_insert(path);
            }
        }
        let mut config = Config::default();
        for path in files.values() {
            let text =
                fs::read(path).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
            config.parse(&text);
        }
        Ok(config)
    }

    /// Adds the `install` lines of one file's text.
    fn parse(&mut self, text: &[u8]) {
        for line in logical_lines(text) {
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let mut rest: &[u8] = &line;
            let Some(command) = token(&mut rest) else {
                continue;
            };
            if command != b"install" {
                continue;
            }
            let Some(module) = token(&mut rest) else {
                continue;
            };
            let Some(pattern) = kmod_underscores(module) else {
                continue;
            };
            let run = rest.trim_ascii();
            self.installs.push(Install {
                pattern,
                keeps_out: NO_LOAD.iter().any(|c| c.as_bytes() == run),
            });
        }
    }

    /// Whether the first `install` line whose pattern matches `module`
    /// keeps it out. kmod takes the first match; a pattern this parser
    /// cannot decide counts as a match that does not keep it out.
    fn covers(&self, module: &str) -> bool {
        for install in &self.installs {
            match fnmatch(&install.pattern, module.as_bytes()) {
                Some(false) => continue,
                Some(true) => return install.keeps_out,
                None => return false,
            }
        }
        false
    }
}

/// kmod's lines: `\` and a newline join two lines, `\` before any other
/// byte stands for that byte.
fn logical_lines(text: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut line = Vec::new();
    let mut bytes = text.iter().copied();
    while let Some(b) = bytes.next() {
        match b {
            b'\n' => lines.push(std::mem::take(&mut line)),
            b'\\' => match bytes.next() {
                Some(b'\n') => {}
                Some(other) => line.push(other),
                None => break,
            },
            other => line.push(other),
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// `strtok_r(.., "\t ")`: skips blanks, takes the token, and leaves `rest`
/// after the one blank that ended it.
fn token<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let start = rest.iter().position(|b| *b != b' ' && *b != b'\t')?;
    let from = &rest[start..];
    let end = from
        .iter()
        .position(|b| *b == b' ' || *b == b'\t')
        .unwrap_or(from.len());
    let found = &from[..end];
    *rest = from.get(end + 1..).unwrap_or(&[]);
    Some(found)
}

/// kmod's `underscores`: `-` becomes `_` outside brackets; a `]` outside
/// them or a `[` that is not closed makes the line a syntax error, which
/// kmod ignores (`None`).
fn kmod_underscores(module: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(module.len());
    let mut i = 0;
    while i < module.len() {
        match module[i] {
            b'-' => out.push(b'_'),
            b']' => return None,
            b'[' => {
                let close = module[i..].iter().position(|b| *b == b']')?;
                out.extend_from_slice(&module[i..=i + close]);
                i += close;
            }
            other => out.push(other),
        }
        i += 1;
    }
    Some(out)
}

/// `fnmatch(pattern, name, 0)` for `*`, `?`, bracket expressions with
/// ranges and `!` or `^`, and `\` escapes; `None` for what it does not
/// decide (character classes, collating elements, a malformed bracket).
fn fnmatch(pattern: &[u8], name: &[u8]) -> Option<bool> {
    // Backtracking over the last `*`, so linear in practice.
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if p < pattern.len() {
            match pattern[p] {
                b'*' => {
                    star = Some((p, n));
                    p += 1;
                    continue;
                }
                b'?' if n < name.len() => {
                    p += 1;
                    n += 1;
                    continue;
                }
                b'[' if n < name.len() => {
                    let (hit, len) = bracket(&pattern[p..], name[n])?;
                    if hit {
                        p += len;
                        n += 1;
                        continue;
                    }
                }
                // A trailing `\` is left to fnmatch's own reading.
                b'\\' if p + 1 == pattern.len() => return None,
                b'\\' if n < name.len() && pattern[p + 1] == name[n] => {
                    p += 2;
                    n += 1;
                    continue;
                }
                c if c != b'?' && c != b'[' && c != b'\\' && n < name.len() && c == name[n] => {
                    p += 1;
                    n += 1;
                    continue;
                }
                _ => {}
            }
        } else if n == name.len() {
            return Some(true);
        }
        match star {
            Some((sp, sn)) if sn < name.len() => {
                star = Some((sp, sn + 1));
                p = sp + 1;
                n = sn + 1;
            }
            _ => return Some(false),
        }
    }
}

/// One bracket expression at the start of `pattern` against `c`: whether it
/// matches and its length; `None` for one this parser does not decide.
fn bracket(pattern: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(pattern.get(i), Some(b'!' | b'^'));
    if negate {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    loop {
        let b = *pattern.get(i)?;
        if b == b']' && !first {
            return Some((hit != negate, i + 1));
        }
        if b == b'[' && matches!(pattern.get(i + 1), Some(b':' | b'=' | b'.')) {
            return None;
        }
        first = false;
        let lo = if b == b'\\' {
            i += 1;
            *pattern.get(i)?
        } else {
            b
        };
        if pattern.get(i + 1) == Some(&b'-') && pattern.get(i + 2).is_some_and(|x| *x != b']') {
            let hi = *pattern.get(i + 2)?;
            hit |= lo <= c && c <= hi;
            i += 3;
        } else {
            hit |= lo == c;
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests;
