//! What a [`LinuxSandbox`](crate::LinuxSandbox) is built from, and the
//! checks `new` makes of its host.

use std::error::Error as StdError;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use boneli_app::RootfsRef;
use boneli_sys::Parent;

use crate::preflight::HostGap;

/// Why a [`Rootfs`] could not do what was asked, in its own words.
pub type RootfsError = Box<dyn StdError + Send + Sync>;

/// Where the pod's root filesystems come from: the seam to the image store
/// (ADR-042, D4). An adapter depends on no other adapter, so a composition
/// root implements it over `boneli-oci`'s store with a newtype.
pub trait Rootfs: Send + Sync {
    /// Leases the root filesystem: its layers stay on disk until the lease
    /// is dropped. The adapter takes one per container before it starts
    /// any process of the pod and drops it when `destroy` is done.
    fn lease(&self, rootfs: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError>;
}

/// A leased root filesystem (ADR-025, D2).
pub trait LeasedRootfs: Send {
    /// The layer directories, bottom first, as absolute paths without a
    /// symlink in them; from 1 to [`MAX_IMAGE_LAYERS`].
    fn layers(&self) -> &[PathBuf];

    /// New descriptors that pin the layers while any process holds them,
    /// also past the runner's death. The container's anchor holds them for
    /// the pod's life (ADR-042, D3).
    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError>;
}

/// The most layers an image may have: the root overlay's options fit one
/// page with 163 (ADR-007, D7), and the adapter's own top layer is one of
/// them (ADR-042, D7).
pub const MAX_IMAGE_LAYERS: usize = 162;

/// Host requirements the operator takes on himself, each off by default.
/// What an override lets through is reported by
/// [`LinuxSandbox::overridden`](crate::LinuxSandbox::overridden).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostOverrides {
    /// Run although the runner's own cgroup may swap. The copied-in
    /// workspace pages are charged to the runner, so without its swap
    /// limit at 0 what a pod writes into them can reach the host's disk
    /// (ADR-042, D4).
    pub allow_runner_swap: bool,
    /// Run although a sandbox can make the kernel load a tc classifier or
    /// a binfmt handler module (ADR-007 D2, residual risks 3 and 4): the
    /// module's code then runs in the host kernel (ADR-042, D9).
    pub allow_module_autoload: bool,
    /// Run although the runner has supplementary groups, which a sandbox
    /// keeps and cannot drop (ADR-007, D1; ADR-042, D9).
    pub allow_supplementary_groups: bool,
    /// Run although a binfmt_misc entry with the flag `F` has an
    /// interpreter that a sandbox could change through `/proc/self/exe`
    /// (ADR-047, known limits; ADR-042, D9).
    pub allow_binfmt_interpreters: bool,
    /// Run although the adapter root is on ext4 with fast commits, or
    /// although that cannot be told: on Linux 6.1 a pod's `fsync` of a host
    /// file it read held every write to that file system for up to 11.6 s
    /// (ADR-049).
    pub allow_ext4_fast_commit: bool,
    /// Run although `kernel.yama.ptrace_scope` is 0, or Yama is not there:
    /// every program of an exec can then attach to every other process of
    /// that exec, its ancestors included (for the agent, the claude
    /// process), write their memory and take their descriptors (ADR-060).
    /// At every scope, with or without it, a program of an exec can still
    /// read their environment and reopen their pipes through
    /// `/proc/<pid>/fd/<n>`, so it can forge the agent's result on claude's
    /// standard output (ADR-060, D7 item 2; #216).
    pub allow_yama_ptrace_scope: bool,
}

/// What a [`LinuxSandbox`](crate::LinuxSandbox) is built from. No field has
/// a default.
pub struct LinuxSandboxConfig {
    /// The delegated cgroup the pods' cgroups are created in.
    pub parent: Parent,
    /// The adapter's directory: pod directories and sealed layers. It must
    /// not exist yet; its parent must exist, resolved, under the ancestor
    /// rules of ADR-024. It must be on disk, not on a memory file system,
    /// or sealed layers live in memory.
    pub root: PathBuf,
    /// Where the containers' root filesystems come from.
    pub rootfs: Box<dyn Rootfs>,
    /// The host requirements the operator overrides.
    pub host: HostOverrides,
    /// The shim (#9, ADR-050), bound read-only at
    /// [`SHIM_PATH`](crate::SHIM_PATH) in every container, or `None` for
    /// pods without it. An absolute path without any symlink to a regular
    /// file owned by root or the runner's user, writable by its owner at
    /// most and executable by the runner ([`LinuxSandbox::new`](crate::LinuxSandbox::new)
    /// checks it).
    pub shim: Option<PathBuf>,
    /// The most disk one sealed layer may take, in bytes, as the seal
    /// charges it (ADR-064): every node 4,096 bytes and its blocks with
    /// 1/32 of them on top. A seal past it fails closed and adds no
    /// layer. Per layer: what all layers kept at once take is bounded by
    /// [`LinuxSandboxConfig::total_layer_disk_budget`]. A value below
    /// 4,096, 0 included, refuses every seal.
    /// [`DEFAULT_LAYER_DISK_BUDGET`] is the default the ADR derives.
    pub layer_disk_budget: u64,
    /// The most disk all sealed layers of the adapter may take at once, in
    /// bytes, as their seals charge them (ADR-073): the layers kept, the
    /// seals in progress and the directories not removed yet. Each seal is
    /// granted the smaller of `layer_disk_budget` and the room left when
    /// it starts, gives back what its layer did not use when it ends, and
    /// fails closed past its grant; only `release` frees room, once the
    /// layer's directory is gone. A value below `layer_disk_budget` binds
    /// in its place; one below 4,096 refuses every seal before it writes.
    /// [`DEFAULT_TOTAL_LAYER_DISK_BUDGET`] is the default the ADR derives.
    pub total_layer_disk_budget: u64,
}

/// The default of [`LinuxSandboxConfig::layer_disk_budget`]: 12 GiB,
/// 12,884,901,888 bytes (ADR-064, D2). The smallest whole GiB between
/// 1.5 times the largest charge estimated for a real install (Twenty's
/// 346,000 nodes on xfs with parent pointers, 8,260,062,889 bytes, so
/// 12,390,094,334) and the smallest charge a hostile install reaches at
/// the first replica's prepare limits (15,206,995,328 bytes on btrfs, by
/// 1-byte files with paths of 3 to 6 bytes), above which the budget would
/// bound nothing there. Cal.diy's tree is charged 1.80 to 2.20 times
/// below it by the upper estimates. A host with 64 KiB blocks needs a
/// larger one.
pub const DEFAULT_LAYER_DISK_BUDGET: u64 = 12 << 30;

/// The default of [`LinuxSandboxConfig::total_layer_disk_budget`]: 25 GiB,
/// 26,843,545,600 bytes (ADR-073, D1), twice the per-layer default and
/// 1 GiB. The smallest whole GiB at or above what one run of the runner
/// keeps at once at worst: the agent binary's layer (claude 2.1.332 for
/// linux-x64, 402,325,736 bytes, charged 414,974,080 on 4 KiB blocks,
/// derived), one dependency layer kept and one being sealed, both at the
/// full per-layer budget, 26,184,777,856 in all. 24 GiB misses that by the
/// binary's layer. Far below the hosted runners' free disk less the image
/// cache's default (70,853,779,456, measured), above which the disk would
/// fill before the budget binds. A runner with concurrent jobs or one
/// that keeps layers across runs needs a larger one.
pub const DEFAULT_TOTAL_LAYER_DISK_BUDGET: u64 = 2 * DEFAULT_LAYER_DISK_BUDGET + (1 << 30);

impl fmt::Debug for LinuxSandboxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxSandboxConfig")
            .field("parent", &self.parent)
            .field("root", &self.root)
            .field("host", &self.host)
            .field("shim", &self.shim)
            .field("layer_disk_budget", &self.layer_disk_budget)
            .field("total_layer_disk_budget", &self.total_layer_disk_budget)
            .finish_non_exhaustive()
    }
}

/// A host requirement that does not hold and runs under its override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Overridden {
    /// [`HostOverrides::allow_runner_swap`].
    RunnerSwap {
        /// Why the runner's swap limit is not 0.
        why: String,
    },
    /// A host check of the preflight that has an override (ADR-042, D9).
    Host(HostGap),
}

impl fmt::Display for Overridden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Overridden::RunnerSwap { why } => {
                write!(f, "allow_runner_swap: the runner may swap: {why}")
            }
            Overridden::Host(gap) => {
                let name = gap.override_name().unwrap_or("no override");
                let name = name.strip_prefix("HostOverrides::").unwrap_or(name);
                write!(f, "{name}: {gap}")
            }
        }
    }
}

/// Why a [`LinuxSandbox`](crate::LinuxSandbox) could not be built.
#[derive(Debug)]
pub enum OpenError {
    /// The root breaks a rule of ADR-024, or is not the resolved path the
    /// overlay options can carry.
    Root {
        /// The path.
        path: PathBuf,
        /// The rule.
        reason: &'static str,
    },
    /// The file system failed.
    Io {
        /// Where.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The runner's own cgroup may swap, and no override says it may.
    RunnerSwap {
        /// Why its limit is not 0.
        why: String,
    },
    /// The host preflight refused (ADR-042, D9): every check that does not
    /// hold and has no override set.
    Host(Vec<HostGap>),
    /// The shim breaks a rule of [`LinuxSandboxConfig::shim`] (ADR-050).
    Shim {
        /// The path.
        path: PathBuf,
        /// The rule.
        reason: &'static str,
    },
    /// A directory above the shim breaks the ancestor rule of a store root
    /// (ADR-021 D2, ADR-050 D4): someone other than root or the runner
    /// could rename another file into the shim's place after the check.
    ShimAncestor {
        /// The deepest directory that breaks it.
        path: PathBuf,
        /// The rule.
        reason: &'static str,
    },
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Root { path, reason } => {
                write!(f, "the sandbox root {}: {reason}", path.display())
            }
            OpenError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            OpenError::RunnerSwap { why } => write!(
                f,
                "the runner's own cgroup must not swap, because the copied-in workspace is \
                 charged to it: {why}. Set MemorySwapMax=0 for the runner's service, or accept \
                 that workspace pages may reach the disk with the override \
                 HostOverrides::allow_runner_swap"
            ),
            OpenError::Host(gaps) => f.write_str(&crate::preflight::render(gaps)),
            OpenError::Shim { path, reason } => {
                write!(f, "the shim {}: {reason}", path.display())
            }
            OpenError::ShimAncestor { path, reason } => write!(
                f,
                "the shim's directory {} fails the store roots' ancestor rule, so another \
                 user could rename a file into the shim's place: {reason}",
                path.display()
            ),
        }
    }
}

impl StdError for OpenError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            OpenError::Io { source, .. } => Some(source),
            OpenError::Root { .. }
            | OpenError::RunnerSwap { .. }
            | OpenError::Host(_)
            | OpenError::Shim { .. }
            | OpenError::ShimAncestor { .. } => None,
        }
    }
}

/// Why a program that root or the runner must be the only ones to change is
/// refused.
#[derive(Debug)]
pub enum ProgramError {
    /// The file breaks a rule.
    File {
        /// The program.
        path: PathBuf,
        /// The rule.
        reason: &'static str,
    },
    /// A directory above it breaks the ancestor rule of a store root
    /// (ADR-021 D2).
    Ancestor {
        /// The deepest directory that breaks it.
        path: PathBuf,
        /// The rule.
        reason: &'static str,
    },
    /// The file system failed.
    Io {
        /// Where.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
}

impl fmt::Display for ProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProgramError::File { path, reason } => write!(f, "{}: {reason}", path.display()),
            ProgramError::Ancestor { path, reason } => write!(
                f,
                "its directory {} fails the store roots' ancestor rule, so another user could \
                 rename a file into its place: {reason}",
                path.display()
            ),
            ProgramError::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl StdError for ProgramError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            ProgramError::Io { source, .. } => Some(source),
            ProgramError::File { .. } | ProgramError::Ancestor { .. } => None,
        }
    }
}

impl From<boneli_private_dir::Error> for OpenError {
    fn from(e: boneli_private_dir::Error) -> OpenError {
        match e {
            boneli_private_dir::Error::Rule { path, reason } => OpenError::Root { path, reason },
            boneli_private_dir::Error::Io { path, source } => OpenError::Io { path, source },
        }
    }
}

/// The text rule of the root: UTF-8, and no byte the overlay options would
/// split or unescape, because the containers' top layers lie beneath it.
fn text_rule(path: &Path) -> Result<(), &'static str> {
    let Some(text) = path.to_str() else {
        return Err("must be UTF-8");
    };
    if text.contains([',', ':', '\\']) {
        return Err("must not hold ',', ':' or '\\', which overlay options cannot carry");
    }
    Ok(())
}

/// Creates the adapter's root under ADR-024's rules. The path must also be
/// the resolved one: the runner's children open what lies beneath it
/// without following any symlink (ADR-007, D7), and an error there would
/// name a step of a pod instead of the configuration.
pub(crate) fn create_root(root: &Path) -> Result<PathBuf, OpenError> {
    if let Some(parent) = root.parent()
        && root.is_absolute()
        && parent.canonicalize().is_ok_and(|real| real != parent)
    {
        return Err(OpenError::Root {
            path: root.to_path_buf(),
            reason: "its parent must be a resolved path without any symlink",
        });
    }
    Ok(boneli_private_dir::create_new_root(root, &text_rule)?)
}

/// The owner and mode rule of the shim (ADR-050), for a file owned by
/// `owner` with `mode` and a runner of uid `runner`: owned by root or the
/// runner, so no other user can replace what every container executes;
/// writable by its owner at most; and executable by the runner through
/// the owner bit when the runner owns it, else the others bit (the
/// preflight refuses a runner with supplementary groups unless overridden,
/// ADR-042 D9, so the group bit is not counted on).
pub(crate) fn shim_owner_and_mode(owner: u32, mode: u32, runner: u32) -> Result<(), &'static str> {
    if owner != 0 && owner != runner {
        return Err("must be owned by root or the runner's user");
    }
    if mode & 0o022 != 0 {
        return Err("must not be writable by group or others");
    }
    let execute = if owner == runner { 0o100 } else { 0o001 };
    if mode & execute == 0 {
        return Err("must be executable by the runner");
    }
    Ok(())
}

/// Checks the shim of a configuration (ADR-050) for a runner of uid
/// `runner` as [`check_program`] does. A bind keeps `noexec`, so every exec
/// of a shim on such a mount would fail in every pod.
pub(crate) fn check_shim(path: &Path, runner: u32) -> Result<(), OpenError> {
    check_shim_on(path, runner, boneli_sys::fs::mounted_noexec)
}

fn check_shim_on(
    path: &Path,
    runner: u32,
    noexec: impl Fn(&Path) -> boneli_sys::Result<bool>,
) -> Result<(), OpenError> {
    check_program_on(path, runner, noexec).map_err(|e| match e {
        ProgramError::File { path, reason } => OpenError::Shim { path, reason },
        ProgramError::Ancestor { path, reason } => OpenError::ShimAncestor { path, reason },
        ProgramError::Io { path, source } => OpenError::Io { path, source },
    })
}

/// Checks a program of the operator's configuration that this process
/// trusts in place, the rules of the shim (ADR-050, D4) for any other such
/// program, as `boneli-cli`'s egress (ADR-093, D8): an absolute path that
/// is its own resolved path, so no symlink in it, of a regular file that
/// root or this process's user owns, that nobody else can write and this
/// user can execute, in directories that pass the store roots' ancestor
/// rule (no one else can rename a file into its place), on a mount that is
/// not `noexec`.
///
/// It looks once. Afterwards root and this user can still change the file;
/// nobody else can.
pub fn check_program(path: &Path) -> Result<(), ProgramError> {
    let me = Path::new("/proc/self");
    let runner = fs::metadata(me).map_err(|source| ProgramError::Io {
        path: me.to_path_buf(),
        source,
    })?;
    check_program_on(path, runner.uid(), boneli_sys::fs::mounted_noexec)
}

/// [`check_program`] for the user `runner`, with `noexec` asking for the
/// mount flag, so a test can stand in for a `noexec` mount that an
/// unprivileged test cannot make.
fn check_program_on(
    path: &Path,
    runner: u32,
    noexec: impl Fn(&Path) -> boneli_sys::Result<bool>,
) -> Result<(), ProgramError> {
    let refuse = |reason: &'static str| ProgramError::File {
        path: path.to_path_buf(),
        reason,
    };
    if !path.is_absolute() {
        return Err(refuse("must be an absolute path"));
    }
    match path.canonicalize() {
        Ok(real) if real == path => {}
        Ok(_) => return Err(refuse("must be its resolved path, without any symlink")),
        Err(_) => return Err(refuse("does not exist or cannot be resolved")),
    }
    let meta = fs::symlink_metadata(path).map_err(|source| ProgramError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(refuse("must be a regular file"));
    }
    shim_owner_and_mode(meta.uid(), meta.mode(), runner).map_err(refuse)?;
    let parent = path
        .parent()
        .ok_or_else(|| refuse("must be a regular file"))?;
    boneli_private_dir::check_ancestor_dirs(parent).map_err(|e| match e {
        boneli_private_dir::Error::Rule { path, reason } => ProgramError::Ancestor { path, reason },
        boneli_private_dir::Error::Io { path, source } => ProgramError::Io { path, source },
    })?;
    match noexec(path) {
        Ok(false) => Ok(()),
        Ok(true) => Err(refuse("is on a mount with noexec, so it could not run")),
        Err(boneli_sys::Error::Sys { errno, .. }) => Err(ProgramError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from_raw_os_error(errno),
        }),
        Err(e) => Err(ProgramError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(e.to_string()),
        }),
    }
}

/// The runner's effective uid: the owner of `/proc/self`, as
/// `boneli-private-dir` reads it (ADR-021, D1).
pub(crate) fn runner_uid() -> Result<u32, OpenError> {
    let me = Path::new("/proc/self");
    fs::metadata(me)
        .map(|m| m.uid())
        .map_err(|source| OpenError::Io {
            path: me.to_path_buf(),
            source,
        })
}

/// The directory of this process's own cgroup, from a `/proc/self/cgroup`
/// text (its `0::` line) under the cgroup mount `mount`.
fn own_cgroup(text: &str, mount: &Path) -> Result<PathBuf, String> {
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 line in /proc/self/cgroup")?;
    let relative = Path::new(path.strip_prefix('/').ok_or("a relative cgroup path")?);
    if relative
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "the cgroup path {path:?} lies outside this process's cgroup namespace"
        ));
    }
    Ok(mount.join(relative))
}

/// The directory of the runner's own cgroup.
pub(crate) fn runner_cgroup() -> Result<PathBuf, String> {
    let text = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
    own_cgroup(&text, Path::new("/sys/fs/cgroup"))
}

/// Sets the swap limit of the cgroup at `dir` to 0 and reads it back; the
/// read decides. A limit that cannot be written but reads 0 already is
/// what is asked for (a service with `MemorySwapMax=0` whose cgroup is
/// not the runner's to write).
pub(crate) fn swap_off(dir: &Path) -> Result<(), String> {
    let file = dir.join(OsStr::from_bytes(b"memory.swap.max"));
    let written = fs::File::options()
        .write(true)
        .open(&file)
        .and_then(|mut f| f.write_all(b"0"));
    let found = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
    if found.trim_end() == "0" {
        return Ok(());
    }
    Err(match written {
        Ok(()) => format!(
            "{} reads {:?} after a write of 0",
            file.display(),
            found.trim_end()
        ),
        Err(e) => format!(
            "{} reads {:?}, and writing 0 to it failed: {e}",
            file.display(),
            found.trim_end()
        ),
    })
}

/// The runner's swap limit at 0, or the override that lets the adapter run
/// without (ADR-042, D4).
pub(crate) fn require_no_swap(
    cgroup: Result<PathBuf, String>,
    host: HostOverrides,
) -> Result<Option<Overridden>, OpenError> {
    match cgroup.and_then(|dir| swap_off(&dir)) {
        Ok(()) => Ok(None),
        Err(why) if host.allow_runner_swap => Ok(Some(Overridden::RunnerSwap { why })),
        Err(why) => Err(OpenError::RunnerSwap { why }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A directory next to the test binary, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let exe = std::env::current_exe().expect("current_exe");
            let dir = exe
                .parent()
                .expect("its directory")
                .canonicalize()
                .expect("resolve it")
                .join(format!("bslc-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).expect("mkdir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn root_refuses_unresolved_paths() {
        let scratch = Scratch::new("root");
        let dir = &scratch.0;
        symlink(dir, dir.join("link")).expect("symlink");
        fs::create_dir(dir.join("there")).expect("mkdir");
        let open = dir.join("open");
        fs::create_dir(&open).expect("mkdir");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).expect("chmod");
        for bad in [
            PathBuf::from("relative"),
            PathBuf::from("~/sandbox"),
            dir.join("a/../b"),
            dir.join("./b/."),
            dir.join("link/root"),
            dir.join("missing/root"),
            dir.join("there"),
            dir.join("link"),
            open.join("root"),
            dir.join("a,b"),
            dir.join("a:b"),
            dir.join("a\\b"),
            PathBuf::from("/"),
        ] {
            let got = create_root(&bad);
            assert!(got.is_err(), "{} was accepted", bad.display());
        }
        let left: Vec<_> = fs::read_dir(dir).expect("list").collect();
        assert_eq!(left.len(), 3, "nothing was created: {left:?}");
        let root = create_root(&dir.join("root")).expect("a new root");
        assert_eq!(root, dir.join("root"));
        let mode = fs::metadata(&root).expect("stat").permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);
        // Once only.
        assert!(create_root(&root).is_err());
    }

    #[test]
    fn own_cgroup_forms() {
        let mount = Path::new("/sys/fs/cgroup");
        let of = |text: &str| own_cgroup(text, mount);
        assert_eq!(of("0::/a/leaf\n"), Ok(mount.join("a/leaf")));
        assert_eq!(of("1:name=systemd:/x\n0::/a b\n"), Ok(mount.join("a b")));
        assert_eq!(of("0::/\n"), Ok(mount.join("")));
        for bad in [
            "",
            "1:cpu:/x\n",
            "0::relative\n",
            "0::/../up\n",
            "0::/a/../b\n",
        ] {
            assert!(of(bad).is_err(), "{bad:?}");
        }
    }

    /// What counts is that the limit reads 0, not that a write of it
    /// succeeded.
    #[test]
    fn runner_swap_is_read_back() {
        let scratch = Scratch::new("swap");
        let file = scratch.0.join("memory.swap.max");
        // No such file: no memory controller, or no cgroup.
        let why = swap_off(&scratch.0).expect_err("refused");
        assert!(why.contains("memory.swap.max"), "{why}");
        // A write that has no effect.
        symlink("/dev/null", &file).expect("symlink");
        let why = swap_off(&scratch.0).expect_err("refused");
        assert!(why.contains("after a write of 0"), "{why}");
        fs::remove_file(&file).expect("remove");
        // One that cannot be written: refused as long as it swaps, and what
        // is asked for where the service's limit is 0 already.
        let read_only = |content: &str| {
            let _ = fs::remove_file(&file);
            fs::write(&file, content).expect("write");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).expect("chmod");
        };
        for swaps in ["max\n", "4096\n", "", "00\n", "0 max\n"] {
            read_only(swaps);
            let why = swap_off(&scratch.0).expect_err(swaps);
            assert!(why.contains("failed"), "{why}");
        }
        read_only("0\n");
        assert_eq!(swap_off(&scratch.0), Ok(()));
        // As the kernel answers.
        fs::remove_file(&file).expect("remove");
        fs::write(&file, "").expect("write");
        assert_eq!(swap_off(&scratch.0), Ok(()));
    }

    #[test]
    fn swap_override_is_reported() {
        let none = || Err(String::from("no cgroup v2"));
        let refused = require_no_swap(none(), HostOverrides::default());
        assert!(matches!(refused, Err(OpenError::RunnerSwap { .. })));
        let over = HostOverrides {
            allow_runner_swap: true,
            ..HostOverrides::default()
        };
        let reported = require_no_swap(none(), over).expect("the override");
        assert_eq!(
            reported,
            Some(Overridden::RunnerSwap {
                why: String::from("no cgroup v2")
            })
        );
        // An override that was not needed is not reported.
        let scratch = Scratch::new("swap-over");
        fs::write(scratch.0.join("memory.swap.max"), "").expect("write");
        assert_eq!(
            require_no_swap(Ok(scratch.0.clone()), over).expect("at 0"),
            None
        );
    }

    /// The path rules of the shim (ADR-050): an absolute, resolved path of
    /// a regular file; the owner and mode rules are
    /// `shim_owner_and_mode`'s, since a test cannot `chown`.
    #[test]
    fn shim_path_rules() {
        let scratch = Scratch::new("shim");
        let dir = &scratch.0;
        let me = runner_uid().expect("the runner's uid");
        let shim = dir.join("shim");
        fs::write(&shim, "#!/bin/sh\n").expect("write");
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::create_dir(dir.join("real")).expect("mkdir");
        fs::copy(&shim, dir.join("real/shim")).expect("copy");
        symlink(dir.join("real"), dir.join("link")).expect("symlink");
        symlink(&shim, dir.join("last")).expect("symlink");
        fs::create_dir(dir.join("dir")).expect("mkdir");
        fs::set_permissions(dir.join("dir"), fs::Permissions::from_mode(0o755)).expect("chmod");
        let refused = [
            (PathBuf::from("shim"), "absolute"),
            (PathBuf::from("~/shim"), "absolute"),
            (dir.join("last"), "resolved"),
            (dir.join("link/shim"), "resolved"),
            (dir.join("real/../shim"), "resolved"),
            (dir.join("dir"), "regular file"),
            (dir.join("missing"), "does not exist"),
        ];
        for (path, rule) in refused {
            match check_shim(&path, me) {
                Err(e @ OpenError::Shim { .. }) => {
                    let text = e.to_string();
                    assert!(text.contains(rule), "{}: {text}", path.display());
                }
                other => panic!("{} was not refused: {other:?}", path.display()),
            }
        }
        check_shim(&shim, me).expect("the runner's own 0755 file");
        check_shim(&dir.join("real/shim"), me).expect("a resolved path");
        // The mode as it is on disk decides.
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o775)).expect("chmod");
        assert!(matches!(check_shim(&shim, me), Err(OpenError::Shim { .. })));
        // Another runner, for whom the file is neither root's nor its own.
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(matches!(
            check_shim(&shim, me.wrapping_add(1)),
            Err(OpenError::Shim { .. })
        ));
    }

    /// The rename-over attack of review run 1: a runner-owned 0755 shim in
    /// a directory others may write, without the sticky bit, would pass
    /// every file rule, and another user could then rename their own file
    /// over it; every later pod would bind theirs. The directory is
    /// refused, so the check never passes there. A sticky directory lets
    /// only the shim's owner rename it, and passes.
    #[test]
    fn shim_in_a_shared_directory_is_refused() {
        let scratch = Scratch::new("shim-ancestor");
        let me = runner_uid().expect("the runner's uid");
        for mode in [0o777, 0o775, 0o757, 0o770] {
            let open = scratch.0.join(format!("open-{mode:o}"));
            fs::create_dir(&open).expect("mkdir");
            fs::set_permissions(&open, fs::Permissions::from_mode(mode)).expect("chmod");
            let shim = open.join("shim");
            fs::write(&shim, "#!/bin/sh\n").expect("write");
            fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
            match check_shim(&shim, me) {
                Err(e @ OpenError::ShimAncestor { .. }) => {
                    let OpenError::ShimAncestor { path, .. } = &e else {
                        unreachable!()
                    };
                    assert_eq!(path, &open, "{mode:o}: the deepest offender");
                    assert!(e.to_string().contains("rename"), "{e}");
                }
                other => panic!("{mode:o}: {other:?}"),
            }
            // The attack: a file of the attacker's choice renamed into the
            // shim's place. Nothing re-checks after `new`, so the rule on
            // the directory is what stops it.
            let planted = open.join("planted");
            fs::write(&planted, "#!/bin/sh\nexit 7\n").expect("write");
            fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::rename(&planted, &shim).expect("rename over the shim");
            assert!(
                matches!(check_shim(&shim, me), Err(OpenError::ShimAncestor { .. })),
                "{mode:o}"
            );
            // A deeper, private directory does not hide the shared one.
            let deep = open.join("private");
            fs::create_dir(&deep).expect("mkdir");
            fs::set_permissions(&deep, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::copy(&shim, deep.join("shim")).expect("copy");
            match check_shim(&deep.join("shim"), me) {
                Err(OpenError::ShimAncestor { path, .. }) => assert_eq!(path, open),
                other => panic!("{mode:o} deep: {other:?}"),
            }
        }
        let sticky = scratch.0.join("sticky");
        fs::create_dir(&sticky).expect("mkdir");
        fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777)).expect("chmod");
        let shim = sticky.join("shim");
        fs::write(&shim, "#!/bin/sh\n").expect("write");
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
        check_shim(&shim, me).expect("a sticky directory");
    }

    /// A shim on a `noexec` mount is refused at `new`: the bind keeps the
    /// flag and every exec would fail with EACCES in every pod. An
    /// unprivileged test cannot mount one, so the mount question is stood
    /// in for here; `boneli_sys::fs::mounted_noexec` itself is tested
    /// against `/proc` in boneli-sys (`noexec_mounts_are_seen`).
    #[test]
    fn shim_on_a_noexec_mount_is_refused() {
        let scratch = Scratch::new("shim-noexec");
        let me = runner_uid().expect("the runner's uid");
        let shim = scratch.0.join("shim");
        fs::write(&shim, "#!/bin/sh\n").expect("write");
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
        let asked = std::cell::Cell::new(None);
        match check_shim_on(&shim, me, |p| {
            asked.set(Some(p.to_path_buf()));
            Ok(true)
        }) {
            Err(e @ OpenError::Shim { .. }) => assert!(e.to_string().contains("noexec"), "{e}"),
            other => panic!("noexec: {other:?}"),
        }
        assert_eq!(
            asked.take(),
            Some(shim.clone()),
            "asked about the shim itself"
        );
        check_shim_on(&shim, me, |_| Ok(false)).expect("an exec mount");
        match check_shim_on(&shim, me, |_| {
            Err(boneli_sys::Error::Sys {
                call: "statvfs",
                errno: 13,
            })
        }) {
            Err(OpenError::Io { source, .. }) => assert_eq!(source.raw_os_error(), Some(13)),
            other => panic!("statvfs failed: {other:?}"),
        }
        // The real question on the scratch, which is not noexec.
        check_shim(&shim, me).expect("the target directory");
    }

    #[test]
    fn shim_owner_and_mode() {
        const RUNNER: u32 = 1000;
        let accepted = [
            (0, 0o755),
            (0, 0o555),
            (0, 0o711),
            (RUNNER, 0o755),
            (RUNNER, 0o500),
        ];
        for (owner, mode) in accepted {
            assert_eq!(
                super::shim_owner_and_mode(owner, 0o100_000 | mode, RUNNER),
                Ok(()),
                "{owner} {mode:o}"
            );
        }
        let refused = [
            (1001, 0o755, "owned"),
            (65534, 0o555, "owned"),
            (0, 0o644, "executable"),
            (0, 0o750, "executable"),
            (RUNNER, 0o644, "executable"),
            (RUNNER, 0o455, "executable"),
            (0, 0o775, "writable"),
            (0, 0o757, "writable"),
            (RUNNER, 0o777, "writable"),
        ];
        for (owner, mode, rule) in refused {
            let why = super::shim_owner_and_mode(owner, 0o100_000 | mode, RUNNER)
                .expect_err(&format!("{owner} {mode:o}"));
            assert!(why.contains(rule), "{owner} {mode:o}: {why}");
        }
    }
}
