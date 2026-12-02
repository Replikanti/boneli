//! The sandbox's root, mounts, hostname and loopback (ADR-007, D7).
//!
//! The parent validates a [`Root`] and turns it into a list of operations
//! whose every byte is prepared before the clone ([`plan`]); the cloned
//! child runs them with raw syscalls on that memory ([`run`]), allocating
//! nothing (ADR-007, D4).

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::child::{Failure, Fault, Step, fail, inject};
use crate::error::{Error, Result, errno};
use crate::ffi;

/// Mount options must fit one page with their terminating NUL: the kernel
/// copies them with `copy_mount_options`, one page, and 4096 is the
/// x86_64 page and the smallest arm64 page (ADR-007, D7).
pub const OPTIONS_MAX: usize = 4096;

/// The size of the minimal `/dev` tmpfs: it holds only empty files,
/// symlinks and two directories (ADR-007, D7).
const DEV_TMPFS_DATA: &CStr = c"size=65536,mode=0755";

/// The device nodes of the minimal `/dev`: the OCI default devices without
/// `/dev/console`, each bound from the host's node of the same name.
const DEVICES: [(&CStr, &CStr); 6] = [
    (c"null", c"/dev/null"),
    (c"zero", c"/dev/zero"),
    (c"full", c"/dev/full"),
    (c"random", c"/dev/random"),
    (c"urandom", c"/dev/urandom"),
    (c"tty", c"/dev/tty"),
];

/// The symlinks of the minimal `/dev`: name, then target.
const DEV_LINKS: [(&CStr, &CStr); 5] = [
    (c"ptmx", c"pts/ptmx"),
    (c"fd", c"/proc/self/fd"),
    (c"stdin", c"/proc/self/fd/0"),
    (c"stdout", c"/proc/self/fd/1"),
    (c"stderr", c"/proc/self/fd/2"),
];

/// The entries of the minimal `/dev`, sorted: the devices, `pts`, `shm`
/// and the symlinks (13).
pub const DEV_ENTRIES: [&str; 13] = [
    "fd", "full", "null", "ptmx", "pts", "random", "shm", "stderr", "stdin", "stdout", "tty",
    "urandom", "zero",
];

/// An absolute path inside the sandbox: no `.` or `..` component, no empty
/// component (`//` or a trailing `/`), no NUL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InsidePath(String);

impl InsidePath {
    /// A path that can be a mount target or a working directory. `/` is
    /// refused here, because a mount onto it would replace the root; use
    /// [`InsidePath::root`] for a working directory of `/`.
    pub fn new(path: &str) -> Result<InsidePath> {
        let bad = |reason| Error::InvalidInsidePath {
            path: path.to_string(),
            reason,
        };
        if path.contains('\0') {
            return Err(bad("contains a NUL byte"));
        }
        let Some(rest) = path.strip_prefix('/') else {
            return Err(bad("is not absolute"));
        };
        if rest.is_empty() {
            return Err(bad("is the root, which is not a mount target"));
        }
        for component in rest.split('/') {
            match component {
                "" => return Err(bad("has an empty component (// or a trailing /)")),
                "." | ".." => return Err(bad("has a . or .. component")),
                _ => {}
            }
        }
        Ok(InsidePath(path.to_string()))
    }

    /// `/`, as a working directory.
    pub fn root() -> InsidePath {
        InsidePath("/".to_string())
    }

    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Whether `self` is a proper ancestor of `other`.
    fn is_ancestor_of(&self, other: &InsidePath) -> bool {
        other.0.len() > self.0.len()
            && other.0.starts_with(&self.0)
            && other.0.as_bytes()[self.0.len()] == b'/'
    }

    /// The path without its leading `/`, for `openat2` beneath the root.
    pub(crate) fn relative(&self) -> &str {
        &self.0[1..]
    }
}

/// The sandbox's hostname: 1-64 bytes (`HOST_NAME_MAX`) of `[A-Za-z0-9.-]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hostname(String);

impl Hostname {
    /// Checks the form.
    pub fn new(name: &str) -> Result<Hostname> {
        let ok = (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if ok {
            Ok(Hostname(name.to_string()))
        } else {
            Err(Error::InvalidHostname(name.to_string()))
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One mount of the sandbox, on a target that must exist in the root (the
/// image or the top layer provides mount points).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mount {
    /// A host file or directory, not recursive. The target must be of the
    /// same kind (a directory onto a directory, anything else onto a
    /// non-directory, such as a broker's socket onto an empty file).
    /// `nosuid,nodev`, plus `ro` unless writable; flags the source carries
    /// stay.
    Bind {
        /// The host path, resolved without following any symlink.
        source: PathBuf,
        /// Where it appears.
        target: InsidePath,
        /// Whether the sandbox may write through it.
        ///
        /// Bind a directory writable only if the sandbox may change every
        /// file in it, whoever owns it. On kernels before 6.11 with the BPF
        /// LSM active (Debian 12's among them) a sandboxed process can set
        /// and remove `security.*` attributes on files of any owner and
        /// mode there, except `ima` and `evm`, and can remove but not set
        /// `capability`: the kernel skips the capability check and compares
        /// no owner (ADR-045, D7). This crate does not check it.
        writable: bool,
    },
    /// A tmpfs, `nosuid,nodev`.
    Tmpfs {
        /// Where it appears.
        target: InsidePath,
        /// Its size limit; no default, zero (unlimited for the kernel) is
        /// refused.
        size_bytes: u64,
        /// Its inode limit (`nr_inodes`), or `None` for the kernel's
        /// default, half the host's RAM pages. Zero (unlimited for the
        /// kernel) is refused. A pod's workspace sets it, so a tree of
        /// empty files cannot exhaust the host's inodes (ADR-042, D3 and
        /// D4).
        inodes: Option<u64>,
        /// The mode of its root, at most `0o7777`.
        mode: u32,
    },
    /// A writable overlay of one host directory, `nosuid,nodev`; writes go
    /// to `upper`.
    ///
    /// Its unmount at the exit of the sandbox's last process syncs the whole
    /// file system of `upper`, other cgroups' dirty data included, and the
    /// exiting process closes its descriptors only after that (measured on
    /// Linux 7.2, #165). Whoever waits for the end of a pipe the sandbox
    /// holds, or for the sandbox's end, waits for that sync. No sandbox has
    /// an `io.max` (ADR-046), but other writers on the same file system can
    /// still make it long: 15 s beside two writers under `io.max` before
    /// ADR-046, 0.3 to 0.4 s beside 0.6 to 1 GiB of another process's dirty
    /// data without one (both measured, #165).
    Overlay {
        /// The read-only lower directory.
        lower: PathBuf,
        /// The upper directory, which receives every write.
        upper: PathBuf,
        /// Overlay's work directory, on the same filesystem as `upper`.
        work: PathBuf,
        /// Where it appears.
        target: InsidePath,
    },
    /// A procfs of the sandbox's PID namespace, `nosuid,nodev,noexec`, with
    /// `keys` and `key-users` covered by the host's `/dev/null` (ADR-007,
    /// D7).
    Proc {
        /// Where it appears, normally `/proc`.
        target: InsidePath,
    },
    /// The minimal `/dev`: a read-only tmpfs with `null`, `zero`, `full`,
    /// `random`, `urandom` and `tty` bound read-only from the
    /// host (they open for writing all the same; their attributes and times
    /// cannot change, ADR-045 D7), a private `devpts`, the `ptmx`, `fd` and
    /// stdio symlinks, and a `shm` tmpfs.
    Dev {
        /// Where it appears, normally `/dev`.
        target: InsidePath,
        /// The size limit of `shm`; no default, zero is refused.
        shm_size_bytes: u64,
    },
    /// The sandbox's own cgroup (the root of its cgroup namespace),
    /// always read-only, `nosuid,nodev,noexec`: its files belong to the
    /// host user the inside id maps to, so a writable view would let the
    /// sandbox raise its own limits (ADR-007, D8).
    Cgroup2 {
        /// Where it appears, normally `/sys/fs/cgroup`.
        target: InsidePath,
    },
}

impl Mount {
    /// The mount's target.
    pub fn target(&self) -> &InsidePath {
        match self {
            Mount::Bind { target, .. }
            | Mount::Tmpfs { target, .. }
            | Mount::Overlay { target, .. }
            | Mount::Proc { target }
            | Mount::Dev { target, .. }
            | Mount::Cgroup2 { target } => target,
        }
    }
}

/// The sandbox's file system and identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// Host directories, bottom first. One layer is bound read-only; more
    /// become a read-only overlay with `userxattr`.
    pub layers: Vec<PathBuf>,
    /// An empty host directory the root is mounted on before
    /// `pivot_root`; nothing appears there on the host, because the mount
    /// lives in the sandbox's mount namespace.
    pub staging: PathBuf,
    /// The mounts, in order. A mount may not hide an earlier one (a later
    /// mount of an ancestor of its target) or share its target.
    pub mounts: Vec<Mount>,
    /// The hostname in the new UTS namespace.
    pub hostname: Hostname,
    /// The working directory of the program.
    pub cwd: InsidePath,
}

/// One operation of the child, with every byte it needs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// `mount("/", MS_REC | MS_PRIVATE)`.
    MakePrivate,
    /// The one layer, bound read-only onto `staging`.
    RootBind { layer: CString, staging: CString },
    /// The layers as a read-only overlay onto `staging`. `layers` holds the
    /// absolute layer paths, top first. The child opens each without
    /// following any symlink, keeps the descriptors open across the mount,
    /// and names them in the options as `/proc/self/fd/<n>`, so the kernel
    /// mounts exactly the directories that were checked and a swap of the
    /// path for a symlink cannot redirect a layer (ADR-007, D7; 1b).
    RootOverlay {
        layers: Vec<CString>,
        staging: CString,
    },
    /// See [`Mount::Bind`].
    Bind {
        index: u32,
        source: CString,
        target: CString,
        attrs: u64,
    },
    /// See [`Mount::Tmpfs`].
    Tmpfs {
        index: u32,
        target: CString,
        data: CString,
    },
    /// See [`Mount::Overlay`]. The child opens `lower`, `upper` and `work`
    /// without following any symlink, keeps the descriptors open across the
    /// mount, and names them as `/proc/self/fd/<n>`, so a swap of a path for
    /// a symlink cannot redirect a directory (ADR-007, D7; 1b).
    Overlay {
        index: u32,
        target: CString,
        lower: CString,
        upper: CString,
        work: CString,
    },
    /// See [`Mount::Proc`].
    Proc { index: u32, target: CString },
    /// See [`Mount::Dev`].
    Dev {
        index: u32,
        target: CString,
        shm_data: CString,
    },
    /// See [`Mount::Cgroup2`].
    Cgroup2 { index: u32, target: CString },
    /// `pivot_root` onto the new root, then `cwd`.
    Pivot { cwd: CString },
    /// `sethostname`.
    Hostname { name: CString },
    /// `lo` up.
    Loopback,
    /// The calling process's current root as the base of the operations
    /// after it: an exec joined to an anchor that already pivoted
    /// ([`plan_joined`]). Filesystems are then mounted through the working
    /// directory, not `/proc/self/fd`, because the container's `/proc` is
    /// the anchor's and does not show the caller.
    CurrentRoot,
    /// `chdir` to the working directory, for an exec joined to an anchor.
    Cwd { cwd: CString },
}

fn c_string(bytes: &[u8], err: Error) -> Result<CString> {
    CString::new(bytes).map_err(|_| err)
}

/// A host path the child resolves: absolute, without a `..` component.
fn host_path(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)
}

/// Bytes overlay's option parser would split or unescape.
fn overlay_safe(path: &Path) -> bool {
    !path
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|b| matches!(b, b',' | b':' | b'\\'))
}

/// The longest a `/proc/self/fd/<n>` path can be: the prefix (14) plus the
/// ten decimal digits of an `i32`. The root overlay names each layer by
/// such a path (D7, 1b), so the worst-case option length, and the layer
/// count, follow from it.
pub(crate) const FD_PATH_MAX: usize = 14 + 10;

/// The worst-case length, with the terminating NUL, of the root overlay's
/// fd-path options for `n` lower layers:
/// `lowerdir=<fd>:...:<fd>,userxattr`. `lowerdir=` is 9, each layer is at
/// most [`FD_PATH_MAX`] with a `:` separator between them, `,userxattr` is
/// 10, and one NUL. The one-page gate ([`OPTIONS_MAX`]) over this caps the
/// layers at 163, which also bounds the descriptors the child holds open.
pub(crate) fn root_overlay_options_len(n: usize) -> usize {
    9 + n * FD_PATH_MAX + n.saturating_sub(1) + ",".len() + "userxattr".len() + 1
}

/// Checks the root overlay's options fit one page (`OPTIONS_MAX`, D7).
fn check_root_overlay(n: usize) -> Result<()> {
    let len = root_overlay_options_len(n);
    if len > OPTIONS_MAX {
        return Err(Error::MountOptionsTooLong { len });
    }
    Ok(())
}

fn validate_root(root: &Root) -> Result<()> {
    if root.layers.is_empty() {
        return Err(Error::InvalidRoot("no layers"));
    }
    for layer in &root.layers {
        if !host_path(layer) || layer.parent().is_none() {
            return Err(Error::InvalidRoot(
                "a layer is not an absolute path below / without '..'",
            ));
        }
        if root.layers.len() > 1 && !overlay_safe(layer) {
            return Err(Error::InvalidRoot(
                "a layer path holds ',', ':' or '\\', which overlay options cannot carry",
            ));
        }
    }
    if !host_path(&root.staging) {
        return Err(Error::InvalidRoot(
            "the staging directory is not an absolute path without '..'",
        ));
    }
    if root.cwd.as_str().contains('\0') {
        return Err(Error::InvalidRoot(
            "the working directory contains a NUL byte",
        ));
    }
    for (j, mount) in root.mounts.iter().enumerate() {
        let bad = |reason| Error::InvalidMount { index: j, reason };
        let target = mount.target();
        if target.is_root() {
            return Err(bad("targets /, which the root already is"));
        }
        for earlier in &root.mounts[..j] {
            if earlier.target() == target {
                return Err(bad("has the same target as an earlier mount"));
            }
            if target.is_ancestor_of(earlier.target()) {
                return Err(bad(
                    "mounts an ancestor of an earlier mount's target, which would hide it",
                ));
            }
        }
        match mount {
            Mount::Bind { source, .. } => {
                if !host_path(source) {
                    return Err(bad("the source is not an absolute path without '..'"));
                }
            }
            Mount::Tmpfs {
                size_bytes,
                inodes,
                mode,
                ..
            } => {
                if *size_bytes == 0 {
                    return Err(bad("tmpfs size 0 means unlimited; give a size"));
                }
                if *inodes == Some(0) {
                    return Err(bad(
                        "tmpfs nr_inodes 0 means unlimited; give a count or None",
                    ));
                }
                if *mode > 0o7777 {
                    return Err(bad("tmpfs mode above 0o7777"));
                }
            }
            Mount::Overlay {
                lower, upper, work, ..
            } => {
                for p in [lower, upper, work] {
                    if !host_path(p) || !overlay_safe(p) {
                        return Err(bad(
                            "an overlay directory is not an absolute path without '..', ',', ':' or '\\'",
                        ));
                    }
                    // The root overlay rejects non-UTF-8 layer paths, and
                    // `Op::Overlay`'s options are built from UTF-8, so a
                    // lossy render could mount a different path; reject it
                    // here too, so the two overlays behave the same
                    // (ADR-007, D7).
                    if p.to_str().is_none() {
                        return Err(bad("an overlay directory path is not UTF-8"));
                    }
                }
            }
            Mount::Proc { .. } | Mount::Cgroup2 { .. } => {}
            Mount::Dev { shm_size_bytes, .. } => {
                if *shm_size_bytes == 0 {
                    return Err(bad("shm size 0 means unlimited; give a size"));
                }
            }
        }
    }
    Ok(())
}

/// Whether a `statfs` `f_type` is hugetlbfs.
pub(crate) fn is_hugetlbfs(f_type: u64) -> bool {
    f_type == u64::from(ffi::HUGETLBFS_MAGIC)
}

/// Refuses a root whose host sources are on hugetlbfs: every bind source,
/// every root layer and every directory of a writable overlay
/// ([`Error::HugetlbfsSource`]). A file there maps huge pages without any
/// flag the seccomp rows see, past `memory.max` on a host without
/// `memory_hugetlb_accounting` (ADR-007, D2 and D7). Binds are not
/// recursive, so a source's own file system is the only one that enters
/// the tree. A path `statfs` cannot reach is left to the child, which
/// opens it without following symlinks and fails with its index.
pub(crate) fn refuse_hugetlbfs(root: &Root) -> Result<()> {
    let mut sources: Vec<&Path> = root.layers.iter().map(PathBuf::as_path).collect();
    for mount in &root.mounts {
        match mount {
            Mount::Bind { source, .. } => sources.push(source),
            Mount::Overlay {
                lower, upper, work, ..
            } => sources.extend([lower.as_path(), upper, work]),
            Mount::Tmpfs { .. }
            | Mount::Proc { .. }
            | Mount::Dev { .. }
            | Mount::Cgroup2 { .. } => {}
        }
    }
    for path in sources {
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            // plan() rejects the NUL with the mount's index.
            continue;
        };
        // SAFETY: an all-zero statfs is valid storage for statfs to fill.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: c is NUL-terminated and st is valid storage.
        if unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0 && is_hugetlbfs(st.f_type as u64) {
            return Err(Error::HugetlbfsSource {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// The options of a [`Mount::Tmpfs`]: `size`, `nr_inodes` when given, and
/// the mode of its root.
pub(crate) fn tmpfs_data(size_bytes: u64, inodes: Option<u64>, mode: u32) -> String {
    match inodes {
        Some(n) => format!("size={size_bytes},nr_inodes={n},mode={mode:04o}"),
        None => format!("size={size_bytes},mode={mode:04o}"),
    }
}

/// The operations of an anchor (ADR-042, D3) and the index of its fill
/// point: `lo` first when `loopback` (the pod's first anchor creates the
/// network namespace; a later one shares it), then the operations of
/// [`plan`] without its `lo`, so the root, the mounts, `pivot_root` and
/// the hostname. `fill_at` mounts of `root.mounts` come before the fill
/// point, the rest after it: the runner creates their mount points while
/// the anchor waits there. `fill_at` above the mount count is refused.
pub(crate) fn plan_anchor(root: &Root, fill_at: usize, loopback: bool) -> Result<(Vec<Op>, usize)> {
    if fill_at > root.mounts.len() {
        return Err(Error::InvalidAnchor(
            "the fill point lies past the last mount",
        ));
    }
    let mut ops = plan(root)?;
    // plan() ends with lo; an anchor brings it up before the root.
    ops.pop();
    // MakePrivate and the root come before the first mount.
    let mut split = 2 + fill_at;
    if loopback {
        ops.insert(0, Op::Loopback);
        split += 1;
    }
    Ok((ops, split))
}

/// The operations of an exec's second stage in a container whose anchor
/// already pivoted (ADR-042, D3): its root as the base, a new procfs over
/// each procfs mount of the anchor's root (with the covers of
/// [`PROC_MASKED`]), so the exec sees its own PID namespace and never the
/// anchor's, then the working directory.
pub(crate) fn plan_joined(root: &Root, cwd: &InsidePath) -> Result<Vec<Op>> {
    let mut ops = vec![Op::CurrentRoot];
    for (i, mount) in root.mounts.iter().enumerate() {
        if let Mount::Proc { target } = mount {
            let index = u32::try_from(i).map_err(|_| Error::InvalidMount {
                index: i,
                reason: "more than 2^32 mounts",
            })?;
            ops.push(Op::Proc {
                index,
                target: c_string(
                    target.relative().as_bytes(),
                    Error::InvalidMount {
                        index: i,
                        reason: "the target contains NUL",
                    },
                )?,
            });
        }
    }
    ops.push(Op::Cwd {
        cwd: c_string(
            cwd.as_str().as_bytes(),
            Error::InvalidRoot("the cwd contains NUL"),
        )?,
    });
    Ok(ops)
}

/// Validates the root and prepares the child's operations: make every
/// mount private, the root, the mounts in order, `pivot_root`, the
/// hostname, `lo`.
pub(crate) fn plan(root: &Root) -> Result<Vec<Op>> {
    validate_root(root)?;
    let path_bytes = |p: &Path| p.as_os_str().as_bytes().to_vec();
    let nul = |what| Error::InvalidRoot(what);
    let staging = c_string(
        &path_bytes(&root.staging),
        nul("the staging path contains NUL"),
    )?;
    let mut ops = vec![Op::MakePrivate];
    if let [layer] = root.layers.as_slice() {
        ops.push(Op::RootBind {
            layer: c_string(&path_bytes(layer), nul("a layer path contains NUL"))?,
            staging,
        });
    } else {
        check_root_overlay(root.layers.len())?;
        // lowerdir lists the top layer first; root.layers is bottom first.
        let mut layers = Vec::with_capacity(root.layers.len());
        for layer in root.layers.iter().rev() {
            layers.push(c_string(
                &path_bytes(layer),
                nul("a layer path contains NUL"),
            )?);
        }
        ops.push(Op::RootOverlay { layers, staging });
    }
    for (i, mount) in root.mounts.iter().enumerate() {
        let index = u32::try_from(i).map_err(|_| Error::InvalidMount {
            index: i,
            reason: "more than 2^32 mounts",
        })?;
        let mount_nul = |reason| Error::InvalidMount { index: i, reason };
        let target = c_string(
            mount.target().relative().as_bytes(),
            mount_nul("the target contains NUL"),
        )?;
        ops.push(match mount {
            Mount::Bind {
                source, writable, ..
            } => Op::Bind {
                index,
                source: c_string(&path_bytes(source), mount_nul("the source contains NUL"))?,
                target,
                attrs: ffi::MOUNT_ATTR_NOSUID
                    | ffi::MOUNT_ATTR_NODEV
                    | if *writable { 0 } else { ffi::MOUNT_ATTR_RDONLY },
            },
            Mount::Tmpfs {
                size_bytes,
                inodes,
                mode,
                ..
            } => Op::Tmpfs {
                index,
                target,
                data: c_string(
                    tmpfs_data(*size_bytes, *inodes, *mode).as_bytes(),
                    mount_nul("tmpfs data"),
                )?,
            },
            Mount::Overlay {
                lower, upper, work, ..
            } => Op::Overlay {
                index,
                target,
                lower: c_string(
                    &path_bytes(lower),
                    mount_nul("an overlay path contains NUL"),
                )?,
                upper: c_string(
                    &path_bytes(upper),
                    mount_nul("an overlay path contains NUL"),
                )?,
                work: c_string(&path_bytes(work), mount_nul("an overlay path contains NUL"))?,
            },
            Mount::Proc { .. } => Op::Proc { index, target },
            Mount::Cgroup2 { .. } => Op::Cgroup2 { index, target },
            Mount::Dev { shm_size_bytes, .. } => Op::Dev {
                index,
                target,
                shm_data: c_string(
                    format!("size={shm_size_bytes},mode=1777").as_bytes(),
                    mount_nul("shm data"),
                )?,
            },
        });
    }
    ops.push(Op::Pivot {
        cwd: c_string(root.cwd.as_str().as_bytes(), nul("the cwd contains NUL"))?,
    });
    ops.push(Op::Hostname {
        name: c_string(
            root.hostname.as_str().as_bytes(),
            nul("the hostname contains NUL"),
        )?,
    });
    ops.push(Op::Loopback);
    Ok(ops)
}

// ---------------------------------------------------------------------------
// The child side. Everything below runs in the cloned child: raw syscalls
// on memory prepared before the clone, no allocation, no lock (ADR-007, D4).

/// The length of a `/proc/self/fd/<n>` buffer: 14 bytes of prefix, at most
/// 10 digits, the NUL, rounded up.
pub(crate) const FD_PATH_LEN: usize = 32;

/// Writes `/proc/self/fd/<fd>` with its NUL into `buf` and returns the
/// bytes up to and including the NUL. Negative descriptors never reach
/// here; they render as 0.
pub(crate) fn fd_path(fd: c_int, buf: &mut [u8; FD_PATH_LEN]) -> &[u8] {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut digits = [0u8; 10];
    let mut n = fd.max(0) as u32;
    let mut count = 0;
    loop {
        digits[count] = b'0' + (n % 10) as u8;
        count += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut at = PREFIX.len();
    for i in (0..count).rev() {
        buf[at] = digits[i];
        at += 1;
    }
    buf[at] = 0;
    &buf[..=at]
}

/// A descriptor the child owns; closed on drop (no allocation).
struct Fd(c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor was opened by this child and is closed once.
        unsafe { libc::close(self.0) };
    }
}

/// The most overlay directories the child holds open while it mounts an
/// overlay. The root overlay's layer count is capped at 163 by the
/// one-page option gate ([`check_root_overlay`]), and a writable overlay
/// uses three (`lower`, `upper`, `work`); 163 covers both.
const OVERLAY_FD_CAP: usize = 163;

/// Descriptors the child opens symlink-free and keeps open across one
/// overlay mount, so the kernel resolves `/proc/self/fd/<n>` to exactly the
/// directory that was checked, not a path it would re-resolve with
/// `LOOKUP_FOLLOW` (ADR-007, D7; review 1b). Fixed capacity, closed on
/// drop; the child allocates nothing.
struct OpenDirs {
    fds: [c_int; OVERLAY_FD_CAP],
    len: usize,
}

impl OpenDirs {
    fn new() -> OpenDirs {
        OpenDirs {
            fds: [-1; OVERLAY_FD_CAP],
            len: 0,
        }
    }

    /// Opens `path` without following any symlink (ELOOP on a symlink) and
    /// keeps the descriptor; returns its number. `EMFILE` if the fixed
    /// capacity is exceeded, which the parent's gate prevents.
    fn open(&mut self, path: &CStr) -> std::result::Result<c_int, i32> {
        if self.len >= self.fds.len() {
            return Err(libc::EMFILE);
        }
        let fd = open_host(path)?;
        let raw = fd.0;
        // The descriptor is now owned by this set, closed in its Drop.
        std::mem::forget(fd);
        self.fds[self.len] = raw;
        self.len += 1;
        Ok(raw)
    }

    /// The open descriptors, in the order they were opened.
    fn fds(&self) -> &[c_int] {
        &self.fds[..self.len]
    }
}

impl Drop for OpenDirs {
    fn drop(&mut self) {
        for &fd in &self.fds[..self.len] {
            // SAFETY: each fd was opened by this child and is closed once.
            unsafe { libc::close(fd) };
        }
    }
}

/// A bounded byte writer over a stack buffer, for building overlay options
/// in the child without allocating.
struct OptionBuf {
    buf: [u8; OPTIONS_MAX],
    at: usize,
}

impl OptionBuf {
    fn new() -> OptionBuf {
        OptionBuf {
            buf: [0; OPTIONS_MAX],
            at: 0,
        }
    }

    fn put(&mut self, bytes: &[u8]) -> std::result::Result<(), i32> {
        let end = self.at.checked_add(bytes.len()).ok_or(libc::ENAMETOOLONG)?;
        if end > self.buf.len() {
            return Err(libc::ENAMETOOLONG);
        }
        self.buf[self.at..end].copy_from_slice(bytes);
        self.at = end;
        Ok(())
    }

    /// Appends `/proc/self/fd/<fd>` (without its NUL).
    fn put_fd(&mut self, fd: c_int) -> std::result::Result<(), i32> {
        let mut path = [0u8; FD_PATH_LEN];
        let with_nul = fd_path(fd, &mut path);
        self.put(&with_nul[..with_nul.len() - 1])
    }

    /// Appends the terminating NUL; call once, last.
    fn finish(&mut self) -> std::result::Result<(), i32> {
        self.put(&[0])
    }

    /// The options as a `CStr` (valid only after [`OptionBuf::finish`]).
    fn as_c_str(&self) -> std::result::Result<&CStr, i32> {
        CStr::from_bytes_with_nul(&self.buf[..self.at]).map_err(|_| libc::EINVAL)
    }
}

/// The options of the read-only root overlay, `lowerdir=<fd>:...,userxattr`,
/// over the open layer descriptors (top first). `userxattr` because an
/// unprivileged layer unpacker can write only `user.*` xattrs (#7).
fn root_overlay_options(fds: &[c_int]) -> std::result::Result<OptionBuf, i32> {
    let mut o = OptionBuf::new();
    o.put(b"lowerdir=")?;
    for (i, &fd) in fds.iter().enumerate() {
        if i > 0 {
            o.put(b":")?;
        }
        o.put_fd(fd)?;
    }
    o.put(b",userxattr")?;
    o.finish()?;
    Ok(o)
}

/// The options of a writable overlay mount over the open `lower`, `upper`
/// and `work` descriptors.
fn writable_overlay_options(
    lower: c_int,
    upper: c_int,
    work: c_int,
) -> std::result::Result<OptionBuf, i32> {
    let mut o = OptionBuf::new();
    o.put(b"lowerdir=")?;
    o.put_fd(lower)?;
    o.put(b",upperdir=")?;
    o.put_fd(upper)?;
    o.put(b",workdir=")?;
    o.put_fd(work)?;
    o.put(b",userxattr")?;
    o.finish()?;
    Ok(o)
}

fn openat2(dirfd: c_int, path: &CStr, flags: c_int, resolve: u64) -> std::result::Result<Fd, i32> {
    let how = ffi::OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: path is NUL-terminated and how is a valid open_how of the
    // size passed, both for the call's duration.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            path.as_ptr(),
            &how as *const ffi::OpenHow,
            std::mem::size_of::<ffi::OpenHow>(),
        )
    };
    if fd < 0 {
        Err(errno())
    } else {
        Ok(Fd(fd as c_int))
    }
}

/// A host path as an `O_PATH` descriptor, without following any symlink,
/// so a swapped component cannot redirect it.
fn open_host(path: &CStr) -> std::result::Result<Fd, i32> {
    openat2(
        libc::AT_FDCWD,
        path,
        libc::O_PATH,
        libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    )
}

/// A path beneath `root`, resolved as if `root` were `/` and without
/// following any symlink, also in the last component (the CVE-2021-30465
/// class: a target swapped for a symlink). `O_NOFOLLOW` is left out on
/// purpose: with it, openat2 returns a descriptor of a trailing symlink
/// itself instead of failing (measured, ADR-007 D7).
fn open_beneath(root: c_int, rel: &CStr) -> std::result::Result<Fd, i32> {
    openat2(
        root,
        rel,
        libc::O_PATH,
        libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    )
}

fn is_dir(fd: &Fd) -> std::result::Result<bool, i32> {
    // SAFETY: an all-zero stat is valid storage for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: st is valid storage; fstat accepts O_PATH descriptors.
    if unsafe { libc::fstat(fd.0, &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFDIR)
}

/// A detached, non-recursive copy of the mount at `source`.
fn clone_tree(source: &Fd) -> std::result::Result<Fd, i32> {
    // SAFETY: the empty path is NUL-terminated; AT_EMPTY_PATH makes the call
    // act on the descriptor itself.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source.0,
            c"".as_ptr(),
            ffi::OPEN_TREE_CLONE | ffi::OPEN_TREE_CLOEXEC | libc::AT_EMPTY_PATH as u32,
        )
    };
    if fd < 0 {
        Err(errno())
    } else {
        Ok(Fd(fd as c_int))
    }
}

/// Adds mount flags (never clears one, so flags the kernel locked stay).
fn add_attrs(mount: &Fd, attrs: u64) -> std::result::Result<(), i32> {
    let attr = ffi::MountAttr {
        attr_set: attrs,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: attr is a valid mount_attr of the size passed; the empty
    // path with AT_EMPTY_PATH names the descriptor's mount.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            mount.0,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as u32,
            &attr as *const ffi::MountAttr,
            ffi::MOUNT_ATTR_SIZE_VER0,
        )
    };
    if rc < 0 { Err(errno()) } else { Ok(()) }
}

/// Attaches a detached tree onto the target descriptor.
fn move_tree(tree: &Fd, target: &Fd) -> std::result::Result<(), i32> {
    // SAFETY: both paths are empty NUL-terminated strings, so the call acts
    // on the two descriptors.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.0,
            c"".as_ptr(),
            target.0,
            c"".as_ptr(),
            ffi::MOVE_MOUNT_F_EMPTY_PATH | ffi::MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    if rc < 0 { Err(errno()) } else { Ok(()) }
}

/// Binds `source` onto `target` with `attrs` added.
fn bind(source: &Fd, target: &Fd, attrs: u64) -> std::result::Result<(), i32> {
    let tree = clone_tree(source)?;
    add_attrs(&tree, attrs)?;
    move_tree(&tree, target)
}

/// A new filesystem mounted onto the target descriptor through its
/// `/proc/self/fd` path.
fn mount_on(
    target: &Fd,
    source: &CStr,
    fstype: &CStr,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> std::result::Result<(), i32> {
    let mut buf = [0u8; FD_PATH_LEN];
    let path = fd_path(target.0, &mut buf);
    let data = data.map_or(std::ptr::null(), |d| d.as_ptr().cast::<libc::c_void>());
    // SAFETY: every string is NUL-terminated (path by fd_path) and lives for
    // the call's duration; data is null or a NUL-terminated string.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            path.as_ptr().cast::<c_char>(),
            fstype.as_ptr(),
            flags,
            data,
        )
    };
    if rc < 0 { Err(errno()) } else { Ok(()) }
}

/// A new filesystem mounted onto the target descriptor through the
/// working directory: `fchdir` to the target, then `mount` onto `.`. For
/// an exec joined to an anchor ([`Op::CurrentRoot`]), whose `/proc` does
/// not show it, so `/proc/self/fd` resolves to nothing. The working
/// directory is set again by [`Op::Cwd`].
fn mount_via_cwd(
    target: &Fd,
    source: &CStr,
    fstype: &CStr,
    flags: libc::c_ulong,
) -> std::result::Result<(), i32> {
    // SAFETY: fchdir takes a descriptor; O_PATH directories are accepted.
    if unsafe { libc::fchdir(target.0) } < 0 {
        return Err(errno());
    }
    // SAFETY: every string is NUL-terminated and lives for the call's
    // duration; no data is passed.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            c".".as_ptr(),
            fstype.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if rc < 0 { Err(errno()) } else { Ok(()) }
}

fn step<T>(r: std::result::Result<T, i32>, step: Step, index: u32) -> Result2<T> {
    r.map_err(|e| fail(step, index, e))
}

type Result2<T> = std::result::Result<T, Failure>;

const ROOT_ATTRS: u64 = ffi::MOUNT_ATTR_RDONLY | ffi::MOUNT_ATTR_NOSUID | ffi::MOUNT_ATTR_NODEV;

/// Opens a mount target beneath the new root.
fn target(root: &Fd, rel: &CStr, index: u32, fault: Fault) -> Result2<Fd> {
    inject(fault, Step::MountTarget)?;
    step(open_beneath(root.0, rel), Step::MountTarget, index)
}

fn dev(root: &Fd, index: u32, rel: &CStr, shm_data: &CStr, fault: Fault) -> Result2<()> {
    let at = target(root, rel, index, fault)?;
    inject(fault, Step::Dev)?;
    step(
        mount_on(
            &at,
            c"tmpfs",
            c"tmpfs",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some(DEV_TMPFS_DATA),
        ),
        Step::Dev,
        index,
    )?;
    // The target again: now the root of the new tmpfs.
    let dir = step(open_beneath(root.0, rel), Step::Dev, index)?;
    for (name, host) in DEVICES {
        // SAFETY: name is NUL-terminated; the descriptor is closed at once.
        let fd = unsafe {
            libc::openat(
                dir.0,
                name.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o666 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(fail(Step::Dev, index, errno()));
        }
        drop(Fd(fd));
        let source = step(open_host(host), Step::Dev, index)?;
        let node = step(
            openat2(
                dir.0,
                name,
                libc::O_PATH,
                libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
            ),
            Step::Dev,
            index,
        )?;
        // Device nodes need dev; nothing in /dev executes. Read-only keeps
        // the attributes and times of the host's nodes (ADR-045, D7) and
        // not their use: a read-only mount refuses write opens of regular
        // files, never of devices.
        step(
            bind(
                &source,
                &node,
                ffi::MOUNT_ATTR_RDONLY | ffi::MOUNT_ATTR_NOSUID | ffi::MOUNT_ATTR_NOEXEC,
            ),
            Step::Dev,
            index,
        )?;
    }
    for (name, mode) in [(c"pts", 0o755), (c"shm", 0o1777)] {
        // SAFETY: name is NUL-terminated; dir is an open directory.
        if unsafe { libc::mkdirat(dir.0, name.as_ptr(), mode) } < 0 {
            return Err(fail(Step::Dev, index, errno()));
        }
    }
    let pts = step(
        openat2(
            dir.0,
            c"pts",
            libc::O_PATH,
            libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
        ),
        Step::Dev,
        index,
    )?;
    step(
        mount_on(
            &pts,
            c"devpts",
            c"devpts",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some(c"newinstance,ptmxmode=0666,mode=0620"),
        ),
        Step::Dev,
        index,
    )?;
    let shm = step(
        openat2(
            dir.0,
            c"shm",
            libc::O_PATH,
            libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
        ),
        Step::Dev,
        index,
    )?;
    step(
        mount_on(
            &shm,
            c"tmpfs",
            c"tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some(shm_data),
        ),
        Step::Dev,
        index,
    )?;
    for (name, to) in DEV_LINKS {
        // SAFETY: both strings are NUL-terminated; dir is an open directory.
        if unsafe { libc::symlinkat(to.as_ptr(), dir.0, name.as_ptr()) } < 0 {
            return Err(fail(Step::Dev, index, errno()));
        }
    }
    // Filled: read-only from here on (devpts and shm on it stay writable).
    step(add_attrs(&dir, ffi::MOUNT_ATTR_RDONLY), Step::Dev, index)
}

/// The files of a new procfs that the host's `/dev/null` covers, read-only:
/// `/proc/keys` and `/proc/key-users` list the keys and the key quota of
/// every user the sandbox's user namespace maps, so the runner's, because
/// the keyring is not namespaced (ADR-007, D2 and D7).
const PROC_MASKED: [&CStr; 2] = [c"keys", c"key-users"];

/// Binds the host's `/dev/null` over each of [`PROC_MASKED`] in the procfs
/// just mounted at `rel`, as the devices of [`dev`] are bound.
fn mask_proc(root: &Fd, rel: &CStr, index: u32) -> Result2<()> {
    // The target again: now the root of the new procfs.
    let dir = step(open_beneath(root.0, rel), Step::Proc, index)?;
    let null = step(open_host(c"/dev/null"), Step::Proc, index)?;
    for name in PROC_MASKED {
        let file = step(
            openat2(
                dir.0,
                name,
                libc::O_PATH,
                libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
            ),
            Step::Proc,
            index,
        )?;
        step(
            bind(
                &null,
                &file,
                ffi::MOUNT_ATTR_RDONLY | ffi::MOUNT_ATTR_NOSUID | ffi::MOUNT_ATTR_NOEXEC,
            ),
            Step::Proc,
            index,
        )?;
    }
    Ok(())
}

fn pivot(root: &Fd, cwd: &CStr, fault: Fault) -> Result2<()> {
    inject(fault, Step::Pivot)?;
    let check = |rc: c_int, item: u32| {
        if rc < 0 {
            Err(fail(Step::Pivot, item, errno()))
        } else {
            Ok(())
        }
    };
    // SAFETY: fchdir takes a descriptor; O_PATH directories are accepted.
    check(unsafe { libc::fchdir(root.0) }, 0)?;
    // pivot_root(".", ".") stacks the old root on the new one; detaching
    // "." then removes the old root and every host mount under it.
    // SAFETY: both paths are NUL-terminated.
    let rc = unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) };
    check(rc as c_int, 1)?;
    // SAFETY: the path is NUL-terminated.
    check(unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) }, 2)?;
    // SAFETY: the path is NUL-terminated.
    check(unsafe { libc::chdir(c"/".as_ptr()) }, 3)?;
    // SAFETY: cwd is NUL-terminated and prepared before the clone.
    check(unsafe { libc::chdir(cwd.as_ptr()) }, 4)
}

fn loopback(fault: Fault) -> Result2<()> {
    inject(fault, Step::Loopback)?;
    // SAFETY: socket takes plain integers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(fail(Step::Loopback, 0, errno()));
    }
    let sock = Fd(fd);
    // SAFETY: an all-zero ifreq is valid storage for the ioctls below.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as c_char;
    ifr.ifr_name[1] = b'o' as c_char;
    // SAFETY: ifr is a valid ifreq naming "lo" for the call's duration.
    if unsafe { libc::ioctl(sock.0, libc::SIOCGIFFLAGS as _, &mut ifr) } < 0 {
        return Err(fail(Step::Loopback, 1, errno()));
    }
    // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
    let flags = unsafe { ifr.ifr_ifru.ifru_flags };
    ifr.ifr_ifru.ifru_flags = flags | libc::IFF_UP as libc::c_short;
    // SAFETY: as above; SIOCSIFFLAGS reads the flags member.
    if unsafe { libc::ioctl(sock.0, libc::SIOCSIFFLAGS as _, &mut ifr) } < 0 {
        return Err(fail(Step::Loopback, 2, errno()));
    }
    Ok(())
}

/// What the operations carry from one run to the next: an anchor runs its
/// operations in two parts, before and after its fill point (ADR-042, D3).
pub(crate) struct State {
    /// The new root (or, after [`Op::CurrentRoot`], the current one).
    root: Option<Fd>,
    /// Whether procfs mounts go through the working directory
    /// ([`Op::CurrentRoot`]).
    via_cwd: bool,
}

impl State {
    /// Before the first operation.
    pub(crate) fn new() -> State {
        State {
            root: None,
            via_cwd: false,
        }
    }
}

/// Runs the operations in order. Runs in the cloned child.
pub(crate) fn run(ops: &[Op], fault: Fault) -> Result2<()> {
    run_with(ops, fault, &mut State::new())
}

/// [`run`] with the state of an earlier part. Runs in the cloned child.
pub(crate) fn run_with(ops: &[Op], fault: Fault, state: &mut State) -> Result2<()> {
    let State { root, via_cwd } = state;
    for op in ops {
        match op {
            Op::MakePrivate => {
                inject(fault, Step::MakePrivate)?;
                // SAFETY: the strings are NUL-terminated; no data is passed.
                let rc = unsafe {
                    libc::mount(
                        c"none".as_ptr(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    )
                };
                if rc < 0 {
                    return Err(fail(Step::MakePrivate, 0, errno()));
                }
            }
            Op::RootBind { layer, staging } => {
                inject(fault, Step::Root)?;
                let at = step(open_host(staging), Step::Root, 0)?;
                let layer = step(open_host(layer), Step::Root, 0)?;
                step(bind(&layer, &at, ROOT_ATTRS), Step::Root, 0)?;
                *root = Some(step(open_host(staging), Step::Root, 0)?);
            }
            Op::RootOverlay { layers, staging } => {
                inject(fault, Step::Root)?;
                let at = step(open_host(staging), Step::Root, 0)?;
                // overlayfs would resolve a path argument with LOOKUP_FOLLOW.
                // Open every layer (top first) without following any symlink
                // and keep the descriptors open across the mount, then name
                // them as /proc/self/fd/<n>, so the kernel mounts exactly the
                // directories that were checked and a swap of a layer path
                // for a symlink cannot redirect it (review 1b).
                let mut dirs = OpenDirs::new();
                for layer in layers {
                    step(dirs.open(layer), Step::Root, 0)?;
                }
                let options = step(root_overlay_options(dirs.fds()), Step::Root, 0)?;
                let data = step(options.as_c_str(), Step::Root, 0)?;
                step(
                    mount_on(
                        &at,
                        c"overlay",
                        c"overlay",
                        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                        Some(data),
                    ),
                    Step::Root,
                    0,
                )?;
                // The kernel has pinned the layers; the descriptors may go.
                drop(dirs);
                *root = Some(step(open_host(staging), Step::Root, 0)?);
            }
            Op::CurrentRoot => {
                inject(fault, Step::Root)?;
                *root = Some(step(open_host(c"/"), Step::Root, 1)?);
                *via_cwd = true;
            }
            Op::Cwd { cwd } => {
                // SAFETY: cwd is NUL-terminated and prepared before the clone.
                if unsafe { libc::chdir(cwd.as_ptr()) } < 0 {
                    return Err(fail(Step::Pivot, 4, errno()));
                }
            }
            // An anchor brings lo up before its root (ADR-042, D3).
            Op::Loopback => loopback(fault)?,
            op => {
                let Some(new_root) = root.as_ref() else {
                    // plan() always puts the root first.
                    return Err(fail(Step::Root, 0, libc::EINVAL));
                };
                match op {
                    Op::Bind {
                        index,
                        source,
                        target: rel,
                        attrs,
                    } => {
                        let at = target(new_root, rel, *index, fault)?;
                        inject(fault, Step::Bind)?;
                        let source = step(open_host(source), Step::Bind, *index)?;
                        match (
                            step(is_dir(&source), Step::Bind, *index)?,
                            step(is_dir(&at), Step::Bind, *index)?,
                        ) {
                            (true, false) => return Err(fail(Step::Bind, *index, libc::ENOTDIR)),
                            (false, true) => return Err(fail(Step::Bind, *index, libc::EISDIR)),
                            _ => {}
                        }
                        step(bind(&source, &at, *attrs), Step::Bind, *index)?;
                    }
                    Op::Tmpfs {
                        index,
                        target: rel,
                        data,
                    } => {
                        let at = target(new_root, rel, *index, fault)?;
                        inject(fault, Step::Tmpfs)?;
                        step(
                            mount_on(
                                &at,
                                c"tmpfs",
                                c"tmpfs",
                                libc::MS_NOSUID | libc::MS_NODEV,
                                Some(data),
                            ),
                            Step::Tmpfs,
                            *index,
                        )?;
                    }
                    Op::Overlay {
                        index,
                        target: rel,
                        lower,
                        upper,
                        work,
                    } => {
                        let at = target(new_root, rel, *index, fault)?;
                        inject(fault, Step::Overlay)?;
                        // overlayfs would resolve lower, upper and work with
                        // LOOKUP_FOLLOW. Open each without following any
                        // symlink, keep the descriptors across the mount, and
                        // name them as /proc/self/fd/<n>, so a swap of a path
                        // for a symlink cannot redirect a directory (1b).
                        let mut dirs = OpenDirs::new();
                        let i = *index;
                        let lfd = step(dirs.open(lower), Step::Overlay, i)?;
                        let ufd = step(dirs.open(upper), Step::Overlay, i)?;
                        let wfd = step(dirs.open(work), Step::Overlay, i)?;
                        let options =
                            step(writable_overlay_options(lfd, ufd, wfd), Step::Overlay, i)?;
                        let data = step(options.as_c_str(), Step::Overlay, i)?;
                        step(
                            mount_on(
                                &at,
                                c"overlay",
                                c"overlay",
                                libc::MS_NOSUID | libc::MS_NODEV,
                                Some(data),
                            ),
                            Step::Overlay,
                            i,
                        )?;
                        drop(dirs);
                    }
                    Op::Proc { index, target: rel } => {
                        // Before pivot_root: a new procfs needs a fully
                        // visible one in the mount namespace.
                        let at = target(new_root, rel, *index, fault)?;
                        inject(fault, Step::Proc)?;
                        let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
                        let mounted = if *via_cwd {
                            mount_via_cwd(&at, c"proc", c"proc", flags)
                        } else {
                            mount_on(&at, c"proc", c"proc", flags, None)
                        };
                        step(mounted, Step::Proc, *index)?;
                        mask_proc(new_root, rel, *index)?;
                    }
                    Op::Dev {
                        index,
                        target: rel,
                        shm_data,
                    } => dev(new_root, *index, rel, shm_data, fault)?,
                    Op::Cgroup2 { index, target: rel } => {
                        // The cgroup namespace (Step::CgroupNs) roots this
                        // mount at the sandbox's own cgroup. Read-only: its
                        // files belong to the host user the inside id maps
                        // to (ADR-007, D8).
                        let at = target(new_root, rel, *index, fault)?;
                        inject(fault, Step::Cgroup2)?;
                        step(
                            mount_on(
                                &at,
                                c"cgroup2",
                                c"cgroup2",
                                libc::MS_RDONLY
                                    | libc::MS_NOSUID
                                    | libc::MS_NODEV
                                    | libc::MS_NOEXEC,
                                None,
                            ),
                            Step::Cgroup2,
                            *index,
                        )?;
                    }
                    Op::Pivot { cwd } => pivot(new_root, cwd, fault)?,
                    Op::Hostname { name } => {
                        inject(fault, Step::Hostname)?;
                        let bytes = name.to_bytes();
                        // SAFETY: bytes is valid for its length.
                        let rc = unsafe {
                            libc::syscall(libc::SYS_sethostname, bytes.as_ptr(), bytes.len())
                        };
                        if rc < 0 {
                            return Err(fail(Step::Hostname, 0, errno()));
                        }
                    }
                    Op::MakePrivate
                    | Op::Loopback
                    | Op::RootBind { .. }
                    | Op::RootOverlay { .. }
                    | Op::CurrentRoot
                    | Op::Cwd { .. } => {}
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hugetlbfs_magic_detected() {
        // HUGETLBFS_MAGIC, include/uapi/linux/magic.h.
        assert!(is_hugetlbfs(0x9584_58f6));
        // tmpfs, ext4, overlayfs, cgroup2, btrfs, and the magic with a bit
        // above the low word.
        for other in [
            0x0102_1994u64,
            0xEF53,
            0x794C_7630,
            0x6367_7270,
            0x9123_683E,
            0x1_9584_58f6,
        ] {
            assert!(!is_hugetlbfs(other), "{other:#x}");
        }
    }

    fn p(s: &str) -> InsidePath {
        InsidePath::new(s).expect("valid inside path")
    }

    fn root_with(layers: &[&str], mounts: Vec<Mount>) -> Root {
        Root {
            layers: layers.iter().map(PathBuf::from).collect(),
            staging: PathBuf::from("/s/staging"),
            mounts,
            hostname: Hostname::new("sandbox").expect("valid hostname"),
            cwd: InsidePath::root(),
        }
    }

    fn proc_at(t: &str) -> Mount {
        Mount::Proc { target: p(t) }
    }

    #[test]
    fn inside_path_forms() {
        for ok in [
            "/a",
            "/a/b",
            "/workspace",
            "/run/boneli/egress.sock",
            "/a..b/.c",
        ] {
            assert_eq!(p(ok).as_str(), ok);
        }
        for bad in [
            "workspace",
            "/a/../b",
            "/a/./b",
            "/a//b",
            "/a/",
            "/",
            "/a\0b",
            "",
            "/..",
            "/.",
        ] {
            assert!(
                matches!(InsidePath::new(bad), Err(Error::InvalidInsidePath { .. })),
                "{bad:?}"
            );
        }
        assert_eq!(InsidePath::root().as_str(), "/");
    }

    #[test]
    fn mount_order_rules() {
        let ok = root_with(&["/l/a"], vec![proc_at("/a"), proc_at("/a/b")]);
        assert!(plan(&ok).is_ok());
        let hidden = root_with(&["/l/a"], vec![proc_at("/a/b"), proc_at("/a")]);
        assert!(matches!(
            plan(&hidden),
            Err(Error::InvalidMount { index: 1, .. })
        ));
        let dup = root_with(&["/l/a"], vec![proc_at("/a"), proc_at("/b"), proc_at("/a")]);
        assert!(matches!(
            plan(&dup),
            Err(Error::InvalidMount { index: 2, .. })
        ));
        // A sibling with a common prefix is not an ancestor.
        let sibling = root_with(&["/l/a"], vec![proc_at("/ab/c"), proc_at("/a")]);
        assert!(plan(&sibling).is_ok());
        let root_target = root_with(
            &["/l/a"],
            vec![Mount::Proc {
                target: InsidePath::root(),
            }],
        );
        assert!(matches!(
            plan(&root_target),
            Err(Error::InvalidMount { index: 0, .. })
        ));
    }

    #[test]
    fn hostname_forms() {
        assert!(Hostname::new("").is_err());
        assert!(Hostname::new(&"a".repeat(64)).is_ok());
        assert!(Hostname::new(&"a".repeat(65)).is_err());
        assert!(Hostname::new("boneli-sandbox.local").is_ok());
        for bad in ["\u{430}pi", "a\u{200b}b", "a b", "a\u{a0}b", "a_b", "a\0b"] {
            assert!(
                matches!(Hostname::new(bad), Err(Error::InvalidHostname(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn zero_sizes_rejected() {
        let tmpfs = |size_bytes, mode| Mount::Tmpfs {
            target: p("/tmp"),
            size_bytes,
            inodes: None,
            mode,
        };
        assert!(plan(&root_with(&["/l/a"], vec![tmpfs(1, 0o1777)])).is_ok());
        // nr_inodes=0 is unlimited for the kernel, like size=0.
        let counted = |inodes| Mount::Tmpfs {
            target: p("/tmp"),
            size_bytes: 1,
            inodes,
            mode: 0o700,
        };
        assert!(plan(&root_with(&["/l/a"], vec![counted(Some(1))])).is_ok());
        assert!(matches!(
            plan(&root_with(&["/l/a"], vec![counted(Some(0))])),
            Err(Error::InvalidMount { index: 0, .. })
        ));
        assert!(matches!(
            plan(&root_with(&["/l/a"], vec![tmpfs(0, 0o1777)])),
            Err(Error::InvalidMount { index: 0, .. })
        ));
        assert!(matches!(
            plan(&root_with(&["/l/a"], vec![tmpfs(1, 0o10000)])),
            Err(Error::InvalidMount { index: 0, .. })
        ));
        let dev = |shm_size_bytes| Mount::Dev {
            target: p("/dev"),
            shm_size_bytes,
        };
        assert!(plan(&root_with(&["/l/a"], vec![dev(1)])).is_ok());
        assert!(matches!(
            plan(&root_with(&["/l/a"], vec![dev(0)])),
            Err(Error::InvalidMount { index: 0, .. })
        ));
    }

    #[test]
    fn host_paths_rejected() {
        for layers in [&[][..], &["l/a"][..], &["/"][..], &["/l/../a"][..]] {
            assert!(
                matches!(plan(&root_with(layers, vec![])), Err(Error::InvalidRoot(_))),
                "{layers:?}"
            );
        }
        // Overlay option syntax, only where the layers become options.
        assert!(plan(&root_with(&["/l/a,b"], vec![])).is_ok());
        for bad in ["/l/a,b", "/l/a:b", "/l/a\\b"] {
            assert!(
                matches!(
                    plan(&root_with(&["/l/x", bad], vec![])),
                    Err(Error::InvalidRoot(_))
                ),
                "{bad}"
            );
        }
        let bind = Mount::Bind {
            source: PathBuf::from("rel"),
            target: p("/a"),
            writable: false,
        };
        assert!(matches!(
            plan(&root_with(&["/l/a"], vec![bind])),
            Err(Error::InvalidMount { index: 0, .. })
        ));
        let overlay = Mount::Overlay {
            lower: PathBuf::from("/o/l"),
            upper: PathBuf::from("/o/u:x"),
            work: PathBuf::from("/o/w"),
            target: p("/a"),
        };
        assert!(matches!(
            plan(&root_with(&["/l/a"], vec![overlay])),
            Err(Error::InvalidMount { index: 0, .. })
        ));
    }

    #[test]
    fn overlay_non_utf8_path_rejected() {
        use std::os::unix::ffi::OsStrExt;
        // A non-UTF-8 overlay directory is rejected, like a non-UTF-8 root
        // layer, so plan() never renders it lossily and mounts a different
        // path (ADR-007, D7). Every one of the three directories.
        let bad = PathBuf::from(std::ffi::OsStr::from_bytes(b"/o/l\xff"));
        for overlay in [
            Mount::Overlay {
                lower: bad.clone(),
                upper: PathBuf::from("/o/u"),
                work: PathBuf::from("/o/w"),
                target: p("/a"),
            },
            Mount::Overlay {
                lower: PathBuf::from("/o/l"),
                upper: bad.clone(),
                work: PathBuf::from("/o/w"),
                target: p("/a"),
            },
            Mount::Overlay {
                lower: PathBuf::from("/o/l"),
                upper: PathBuf::from("/o/u"),
                work: bad.clone(),
                target: p("/a"),
            },
        ] {
            assert!(
                matches!(
                    plan(&root_with(&["/l/a"], vec![overlay])),
                    Err(Error::InvalidMount { index: 0, .. })
                ),
                "a non-UTF-8 overlay path must be rejected"
            );
        }
        // A UTF-8 overlay path still goes through, and its options hold the
        // path exactly (no U+FFFD).
        let ok = Mount::Overlay {
            lower: PathBuf::from("/o/l"),
            upper: PathBuf::from("/o/u"),
            work: PathBuf::from("/o/w"),
            target: p("/a"),
        };
        // The overlay still plans: the mount names the opened descriptors,
        // not the path, so a non-UTF-8 path could never be rendered lossily
        // anyway. The validation above is input hygiene, kept for both
        // overlays alike.
        plan(&root_with(&["/l/a"], vec![ok])).expect("valid overlay");
    }

    #[test]
    fn root_layers_top_first() {
        // lowerdir lists the top layer first; root.layers is bottom first.
        let ops = plan(&root_with(&["/l/bottom", "/l/mid", "/l/top"], vec![])).expect("plan");
        match &ops[1] {
            Op::RootOverlay { layers, .. } => {
                let names: Vec<&str> = layers.iter().map(|c| c.to_str().expect("utf-8")).collect();
                assert_eq!(names, ["/l/top", "/l/mid", "/l/bottom"]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn overlay_option_page_limit() {
        // The options are `lowerdir=/proc/self/fd/<n>:...,userxattr`, built
        // in the child from the open descriptors. The gate is the worst
        // case (each fd path at its longest), which caps the layers at 163
        // for one page. plan() does not open anything, so dummy paths do.
        let layers = |n: usize| -> Vec<&'static str> { vec!["/l/x"; n] };
        assert_eq!(root_overlay_options_len(163), 4094);
        assert_eq!(root_overlay_options_len(164), 4119);
        assert!(
            plan(&root_with(&layers(163), vec![])).is_ok(),
            "163 layers fit"
        );
        assert!(matches!(
            plan(&root_with(&layers(164), vec![])),
            Err(Error::MountOptionsTooLong { len: 4119 })
        ));
    }

    #[test]
    fn mount_step_order() {
        let root = root_with(
            &["/l/a", "/l/b"],
            vec![
                Mount::Bind {
                    source: PathBuf::from("/usr"),
                    target: p("/usr"),
                    writable: false,
                },
                proc_at("/proc"),
                Mount::Dev {
                    target: p("/dev"),
                    shm_size_bytes: 1 << 20,
                },
                Mount::Cgroup2 {
                    target: p("/sys/fs/cgroup"),
                },
            ],
        );
        let ops = plan(&root).expect("plan");
        assert_eq!(ops[0], Op::MakePrivate, "every mount private first");
        assert!(matches!(ops[1], Op::RootOverlay { .. }), "then the root");
        let pivot = ops
            .iter()
            .position(|o| matches!(o, Op::Pivot { .. }))
            .expect("a pivot");
        let proc = ops
            .iter()
            .position(|o| matches!(o, Op::Proc { .. }))
            .expect("a proc");
        assert!(proc < pivot, "proc before pivot_root");
        assert!(
            ops[2..pivot].iter().all(|o| matches!(
                o,
                Op::Bind { .. } | Op::Proc { .. } | Op::Dev { .. } | Op::Cgroup2 { .. }
            )),
            "only the spec's mounts between the root and the pivot"
        );
        assert!(matches!(ops[pivot + 1], Op::Hostname { .. }));
        assert_eq!(ops[pivot + 2], Op::Loopback);
        assert_eq!(ops.len(), pivot + 3);
        match &ops[2] {
            Op::Bind { attrs, target, .. } => {
                assert_eq!(target.as_bytes(), b"usr", "relative to the new root");
                assert_eq!(
                    *attrs,
                    ffi::MOUNT_ATTR_RDONLY | ffi::MOUNT_ATTR_NOSUID | ffi::MOUNT_ATTR_NODEV
                );
            }
            other => panic!("{other:?}"),
        }
        let single = plan(&root_with(&["/l/a"], vec![])).expect("plan");
        assert!(
            matches!(single[1], Op::RootBind { .. }),
            "one layer is a bind"
        );
    }

    #[test]
    fn tmpfs_options() {
        assert_eq!(tmpfs_data(4096, None, 0o1777), "size=4096,mode=1777");
        assert_eq!(
            tmpfs_data(536_870_912, Some(12), 0o700),
            "size=536870912,nr_inodes=12,mode=0700"
        );
        let root = root_with(
            &["/l/a"],
            vec![Mount::Tmpfs {
                target: p("/workspace"),
                size_bytes: 1 << 20,
                inodes: Some(200_002),
                mode: 0o700,
            }],
        );
        let ops = plan(&root).expect("plan");
        match &ops[2] {
            Op::Tmpfs { data, .. } => {
                assert_eq!(data.to_bytes(), b"size=1048576,nr_inodes=200002,mode=0700");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn anchor_operations_split_at_the_fill_point() {
        let mounts = vec![
            proc_at("/proc"),
            Mount::Tmpfs {
                target: p("/workspace"),
                size_bytes: 1 << 20,
                inodes: Some(16),
                mode: 0o700,
            },
            Mount::Bind {
                source: PathBuf::from("/layers/1"),
                target: p("/workspace/node_modules"),
                writable: false,
            },
        ];
        let root = root_with(&["/l/a"], mounts);
        // The first anchor: lo before everything, so the families are known
        // at the fill point; two mounts before it, the bind after it.
        let (ops, split) = plan_anchor(&root, 2, true).expect("plan");
        assert_eq!(ops[0], Op::Loopback);
        assert_eq!(ops[1], Op::MakePrivate);
        assert!(matches!(ops[2], Op::RootBind { .. }));
        assert!(matches!(ops[3], Op::Proc { index: 0, .. }));
        assert!(matches!(ops[4], Op::Tmpfs { index: 1, .. }));
        assert_eq!(split, 5);
        assert!(matches!(ops[5], Op::Bind { index: 2, .. }));
        assert!(matches!(ops[6], Op::Pivot { .. }));
        assert!(matches!(ops[7], Op::Hostname { .. }));
        assert_eq!(ops.len(), 8, "no lo after the hostname");
        // A later anchor shares the network namespace: no lo at all.
        let (ops, split) = plan_anchor(&root, 0, false).expect("plan");
        assert!(!ops.contains(&Op::Loopback));
        assert_eq!(split, 2, "right after the root");
        let (_, split) = plan_anchor(&root, 3, false).expect("plan");
        assert!(matches!(
            plan_anchor(&root, 3, false).expect("plan").0[split],
            Op::Pivot { .. }
        ));
        assert!(matches!(
            plan_anchor(&root, 4, true),
            Err(Error::InvalidAnchor(_))
        ));
    }

    /// Whatever its container's root mounts, an exec joined to it mounts
    /// procfs alone, so it has no bind or overlay of its own (ADR-042, D4).
    #[test]
    fn joined_operations_mount_procfs_alone() {
        let root = root_with(
            &["/l/a"],
            vec![
                Mount::Bind {
                    source: PathBuf::from("/host"),
                    target: p("/bound"),
                    writable: true,
                },
                Mount::Overlay {
                    lower: PathBuf::from("/l"),
                    upper: PathBuf::from("/u"),
                    work: PathBuf::from("/w"),
                    target: p("/over"),
                },
                Mount::Tmpfs {
                    target: p("/tmp"),
                    size_bytes: 1 << 20,
                    inodes: None,
                    mode: 0o1777,
                },
                proc_at("/proc"),
                Mount::Dev {
                    target: p("/dev"),
                    shm_size_bytes: 1 << 20,
                },
                Mount::Cgroup2 {
                    target: p("/sys/fs/cgroup"),
                },
            ],
        );
        let ops = plan_joined(&root, &p("/workspace")).expect("plan");
        assert!(
            matches!(
                &ops[..],
                [Op::CurrentRoot, Op::Proc { index: 3, .. }, Op::Cwd { .. }]
            ),
            "{ops:?}"
        );
    }

    #[test]
    fn joined_operations_cover_every_procfs() {
        let root = root_with(
            &["/l/a"],
            vec![
                Mount::Dev {
                    target: p("/dev"),
                    shm_size_bytes: 1 << 20,
                },
                proc_at("/proc"),
                proc_at("/other/proc"),
            ],
        );
        let ops = plan_joined(&root, &p("/workspace")).expect("plan");
        assert_eq!(ops[0], Op::CurrentRoot);
        match (&ops[1], &ops[2]) {
            (
                Op::Proc {
                    index: 1,
                    target: a,
                },
                Op::Proc {
                    index: 2,
                    target: b,
                },
            ) => {
                assert_eq!(a.to_bytes(), b"proc");
                assert_eq!(b.to_bytes(), b"other/proc");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            ops[3],
            Op::Cwd {
                cwd: c"/workspace".to_owned()
            }
        );
        assert_eq!(ops.len(), 4, "nothing but the procfs mounts and the cwd");
    }

    #[test]
    fn fd_path_formatting() {
        for n in [0, 9, 10, 255, 1000, i32::MAX] {
            let mut buf = [0u8; FD_PATH_LEN];
            assert_eq!(
                fd_path(n, &mut buf),
                format!("/proc/self/fd/{n}\0").as_bytes(),
                "{n}"
            );
        }
    }

    #[test]
    fn dev_entries_match_the_steps() {
        let mut names: Vec<&str> = DEVICES
            .iter()
            .chain(DEV_LINKS.iter())
            .map(|(n, _)| n.to_str().expect("ascii"))
            .collect();
        names.extend(["pts", "shm"]);
        names.sort_unstable();
        assert_eq!(names, DEV_ENTRIES);
    }
}
