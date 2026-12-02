//! What a [`LinuxSandbox`](crate::LinuxSandbox) is built from, and the
//! checks `new` makes of its host.

use std::error::Error as StdError;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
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
}

impl fmt::Debug for LinuxSandboxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxSandboxConfig")
            .field("parent", &self.parent)
            .field("root", &self.root)
            .field("host", &self.host)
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
        }
    }
}

impl StdError for OpenError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            OpenError::Io { source, .. } => Some(source),
            OpenError::Root { .. } | OpenError::RunnerSwap { .. } | OpenError::Host(_) => None,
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
}
