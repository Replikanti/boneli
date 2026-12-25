//! cgroups v2 (ADR-007, D8).
//!
//! A sandbox runs in a cgroup of its own under a delegated parent, with a
//! memory, swap, task and CPU limit that are all written and read back
//! before any process enters; `spawn` then places the child there at the
//! clone (`CLONE_INTO_CGROUP`). The parent and every sandbox cgroup are
//! opened once, and every file is reached relative to those descriptors
//! (`openat`, `mkdirat`, `unlinkat`), so no path is checked and then used
//! by name (ADR-007, D8).
//!
//! No sandbox runs under an `io.max` limit, its own or one further up: what
//! it queues under one holds file system locks, and through them every
//! `fsync` of the host, for size / rate (ADR-046).
//!
//! Every sandbox cgroup runs a statistics keeper (`crate::keeper`) from the
//! end of [`Cgroup::create`] until it is killed: a thread that reads the
//! sandbox's own `memory.stat` every [`crate::STATS_KEEPER_PERIOD`], which
//! keeps its memory statistics fresh enough for dirty throttling to slow a
//! buffered writer before `memory.max` OOM-kills it (ADR-007, D8, #54).

use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::error::{Error, Result, errno};
use crate::keeper::{KeeperReport, StatsKeeper};

/// The controllers every sandbox cgroup is limited by, in the order a
/// missing one is reported.
pub(crate) const CONTROLLERS: [&str; 4] = ["cpu", "io", "memory", "pids"];

/// The child cgroup `Parent::vacate_and_delegate` moves processes into.
const LEAF: &CStr = c"leaf";

/// How long `vacate_and_delegate` retries while the cgroup is busy (EBUSY,
/// the no-internal-process rule). 71 waits measured on CI took at most
/// 2.9 ms (median 0.8 ms); a starved host can freeze the exiting thread for
/// tens of milliseconds, and a cgroup that stays busy gets its error this
/// much later (ADR-046, D7).
const VACATE_BOUND: Duration = Duration::from_secs(1);

/// The pause between two of those attempts: about the median wait.
const VACATE_PAUSE: Duration = Duration::from_millis(1);

/// Hang bound of `destroy`'s wait for an empty cgroup after `cgroup.kill`:
/// the kill is synchronous in the kernel and exits take milliseconds.
const KILL_BOUND: Duration = Duration::from_secs(10);

/// The file [`Cgroup::oom_kills`] reads.
const MEMORY_EVENTS: &str = "memory.events";
/// The count of the forks this cgroup's own `pids.max` refused, where the
/// kernel keeps it apart from a limit above (ADR-087, D2).
const PIDS_EVENTS_LOCAL: &str = "pids.events.local";

/// The kernel's bounds of `cpu.max` in microseconds (`tg_set_cfs_bandwidth`:
/// quota and period at least 1 ms, period at most 1 s; measured).
const CPU_MIN_US: u64 = 1000;
const CPU_PERIOD_MAX_US: u64 = 1_000_000;

/// The page size of this host; the kernel rounds memory limits down to it,
/// and arm64 pages may be 4, 16 or 64 KiB.
pub(crate) fn page_size() -> u64 {
    // SAFETY: sysconf takes a plain name and has no memory arguments.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n > 0 { n as u64 } else { 4096 }
}

/// `cpu.max`: `quota_us` of CPU time per `period_us`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuMax {
    /// At least 1000 µs.
    pub quota_us: u64,
    /// 1000 to 1,000,000 µs.
    pub period_us: u64,
}

/// The limits of a sandbox's cgroup. No `Default`: the caller (#8) sizes
/// every one, and a sandbox never runs without all of them. There is no
/// block IO limit, and none belongs here (ADR-046, D1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// `memory.max` in bytes, at least one page; the kernel rounds it down
    /// to a page.
    pub memory_max: u64,
    /// `memory.swap.max` in bytes (0: no swap), rounded down to a page.
    pub memory_swap_max: u64,
    /// `pids.max`, the tasks (threads included), at least 1.
    pub pids_max: u64,
    /// `cpu.max`.
    pub cpu: CpuMax,
}

impl Limits {
    /// Checks the bounds: memory at least one page of this host, at least
    /// one task (0 is accepted by the kernel but leaves the sandbox unable
    /// to start), the CPU quota at least 1000 µs and the period 1000 to
    /// 1,000,000 µs (the kernel's bounds, measured).
    pub fn validate(&self) -> Result<()> {
        if self.memory_max < page_size() {
            return Err(Error::InvalidLimits("memory_max is below one page"));
        }
        if self.pids_max == 0 {
            return Err(Error::InvalidLimits("pids_max 0 admits no process"));
        }
        if self.cpu.quota_us < CPU_MIN_US {
            return Err(Error::InvalidLimits(
                "the cpu quota is below the kernel's 1000 us",
            ));
        }
        if !(CPU_MIN_US..=CPU_PERIOD_MAX_US).contains(&self.cpu.period_us) {
            return Err(Error::InvalidLimits(
                "the cpu period is outside the kernel's 1000-1000000 us",
            ));
        }
        Ok(())
    }
}

pub(crate) fn render_number(n: u64) -> String {
    n.to_string()
}

pub(crate) fn render_cpu(cpu: &CpuMax) -> String {
    format!("{} {}", cpu.quota_us, cpu.period_us)
}

/// What a memory limit of `bytes` reads back as: rounded down to a page.
pub(crate) fn memory_read_back(bytes: u64, page: u64) -> u64 {
    bytes / page * page
}

/// A cgroup name: 1-255 bytes (`NAME_MAX`) of `[A-Za-z0-9_-]`. Every
/// interface file of cgroupfs has a `.` in its name, so such a name can
/// never collide with one, nor be `.` or `..`.
pub(crate) fn check_name(name: &str) -> Result<()> {
    let ok = (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidCgroupName(name.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Descriptor-relative file access.

fn c_name(name: &str) -> CString {
    // Names here are this module's constants or checked names, without NUL.
    CString::new(name).unwrap_or_default()
}

/// Opens a cgroup directory by path once, without following any symlink.
fn open_dir_path(path: &Path) -> Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Nul("the cgroup path"))?;
    let how = crate::ffi::OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: c is NUL-terminated and how is a valid open_how of the size
    // passed, both for the call's duration.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c.as_ptr(),
            &how as *const crate::ffi::OpenHow,
            std::mem::size_of::<crate::ffi::OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(Error::last("openat2(cgroup directory)"));
    }
    // SAFETY: openat2 returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Opens the directory `name` beneath `dir`, not following a symlink.
fn open_dir_at(dir: &OwnedFd, name: &CStr) -> Result<OwnedFd> {
    // SAFETY: name is NUL-terminated; dir is an open directory.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(Error::last("openat(cgroup directory)"));
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Fails unless `dir` is on a cgroup v2 file system.
fn check_cgroup2(dir: &OwnedFd, path: &Path) -> Result<()> {
    // SAFETY: an all-zero statfs is valid storage for fstatfs to fill.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: st is valid storage; dir is an open descriptor.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), &mut st) } < 0 {
        return Err(Error::last("fstatfs"));
    }
    if st.f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64 {
        return Err(Error::NotCgroup2(path.to_path_buf()));
    }
    Ok(())
}

pub(crate) fn open_file(dir: &OwnedFd, file: &'static str, flags: c_int) -> Result<OwnedFd> {
    let name = c_name(file);
    // SAFETY: name is NUL-terminated; dir is an open directory.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(Error::CgroupFile {
            file,
            errno: errno(),
        });
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Writes `data` to a file of `dir` in one `write`, as cgroupfs expects.
fn write_file(dir: &OwnedFd, file: &'static str, data: &[u8]) -> Result<()> {
    let fd = open_file(dir, file, libc::O_WRONLY)?;
    // SAFETY: data is valid for its length; fd was just opened.
    let n = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
    if n < 0 {
        return Err(Error::CgroupFile {
            file,
            errno: errno(),
        });
    }
    if n as usize != data.len() {
        return Err(Error::CgroupFile {
            file,
            errno: libc::EIO,
        });
    }
    Ok(())
}

/// Reads a whole file from offset 0 of an open descriptor.
fn read_fd(fd: &OwnedFd, file: &'static str) -> Result<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: buf is valid writable memory of the length passed.
        let n = unsafe {
            libc::pread(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                out.len() as libc::off_t,
            )
        };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(Error::CgroupFile {
                file,
                errno: errno(),
            });
        }
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    String::from_utf8(out).map_err(|_| Error::CgroupFile {
        file,
        errno: libc::EILSEQ,
    })
}

/// The one count `key` of a `memory.events` text: a line of the key, one
/// space and 1 to 20 decimal digits (a `u64`'s at most) that fit a `u64`.
/// `None` for anything else: no such line, two, a sign, a blank, more
/// digits.
pub(crate) fn parse_event(text: &str, key: &str) -> Option<u64> {
    let mut lines = text
        .split('\n')
        .filter(|l| l.split_ascii_whitespace().next() == Some(key));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return None;
    };
    let digits = line.strip_prefix(key)?.strip_prefix(' ')?;
    let plain = (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| digits.parse().ok()).flatten()
}

/// The `oom` count of a `memory.events` text, what
/// [`Cgroup::memory_oom_events`] reads: never `max`, which counts charges
/// that met the limit and were reclaimed (ADR-087, D2).
pub(crate) fn parse_oom_events(text: &str) -> Option<u64> {
    parse_event(text, "oom")
}

/// Both OOM counts of a `memory.events` text; `None` unless each is there
/// exactly once and well formed.
pub(crate) fn parse_oom_kills(text: &str) -> Option<OomKills> {
    Some(OomKills {
        processes: parse_event(text, "oom_kill")?,
        groups: parse_event(text, "oom_group_kill")?,
    })
}

fn read_file(dir: &OwnedFd, file: &'static str) -> Result<String> {
    let fd = open_file(dir, file, libc::O_RDONLY)?;
    read_fd(&fd, file)
}

/// Fails with `ControllerMissing` for the first of the four controllers
/// that `file` (`cgroup.subtree_control` or `cgroup.controllers`) lacks.
fn check_controllers(dir: &OwnedFd, file: &'static str) -> Result<()> {
    let text = read_file(dir, file)?;
    let have: Vec<&str> = text.split_whitespace().collect();
    match CONTROLLERS.into_iter().find(|c| !have.contains(c)) {
        Some(missing) => Err(Error::ControllerMissing(missing)),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// No io.max above a sandbox (ADR-046, D2).

/// The file that limits a cgroup's block IO.
const IO_MAX: &str = "io.max";

/// The first limit an `io.max` text holds; every line that is not blank is
/// one, whatever it says, since the kernel prints no line for a device
/// without a limit.
fn first_io_limit(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| !l.is_empty())
}

/// Which directory a level of the walk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LevelId {
    /// On a cgroup v2 file system.
    cgroup2: bool,
    /// The mount it was reached through.
    mount: u64,
    /// Its inode.
    ino: u64,
    /// The kernel says that it is the root of that mount.
    mount_root: bool,
}

/// One directory of the walk from a cgroup to the root of its mount.
trait IoLevel: Sized {
    fn id(&self) -> Result<LevelId>;
    /// The text of its `io.max`; `None` if it has none.
    fn io_max(&self) -> Result<Option<String>>;
    /// Its `..`.
    fn up(&self) -> Result<Self>;
    /// Whether it has an entry with inode `ino`.
    fn holds(&self, ino: u64) -> Result<bool>;
    /// Whether it has a `cgroup.events`, which every cgroup has but the
    /// root of the hierarchy.
    fn has_events(&self) -> Result<bool>;
}

/// The `STATX_ATTR_MOUNT_ROOT` of a statx answer, only where the kernel and
/// the file system say that they report it.
fn mount_root(attributes: u64, reported: u64) -> bool {
    attributes & reported & libc::STATX_ATTR_MOUNT_ROOT as u64 != 0
}

impl IoLevel for OwnedFd {
    fn id(&self) -> Result<LevelId> {
        // SAFETY: an all-zero statfs is valid storage for fstatfs to fill.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: fs is valid storage; self is an open descriptor.
        if unsafe { libc::fstatfs(self.as_raw_fd(), &mut fs) } < 0 {
            return Err(Error::last("fstatfs"));
        }
        // SAFETY: an all-zero statx is valid storage for statx to fill.
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        let want = libc::STATX_INO | libc::STATX_MNT_ID;
        // SAFETY: the path is NUL-terminated, stx is valid storage and self
        // is an open descriptor.
        let rc = unsafe {
            libc::statx(
                self.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                want,
                &mut stx,
            )
        };
        if rc < 0 {
            return Err(Error::last("statx"));
        }
        if stx.stx_mask & want != want {
            return Err(Error::Sys {
                call: "statx(STATX_MNT_ID)",
                errno: libc::ENOSYS,
            });
        }
        Ok(LevelId {
            cgroup2: fs.f_type as u64 == libc::CGROUP2_SUPER_MAGIC as u64,
            mount: stx.stx_mnt_id,
            ino: stx.stx_ino,
            mount_root: mount_root(stx.stx_attributes, stx.stx_attributes_mask),
        })
    }

    fn io_max(&self) -> Result<Option<String>> {
        match read_file(self, IO_MAX) {
            Ok(text) => Ok(Some(text)),
            // The root of the hierarchy has no io.max, and neither has a
            // cgroup its parent enables no io controller for.
            Err(Error::CgroupFile {
                errno: libc::ENOENT,
                ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn up(&self) -> Result<OwnedFd> {
        // O_PATH: the walk needs to pass the directory, not to list it, so
        // one that is search-only, or the directory the mount sits in,
        // refuses nobody.
        // SAFETY: the name is NUL-terminated; self is an open directory.
        let fd = unsafe {
            libc::openat(
                self.as_raw_fd(),
                c"..".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(Error::last("openat(..)"));
        }
        // SAFETY: openat returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn holds(&self, ino: u64) -> Result<bool> {
        use std::os::unix::fs::DirEntryExt;
        // Through the descriptor's link: an O_PATH one cannot be listed.
        // thread-self, not self: a thread may have a table of its own
        // (`unshare(CLONE_FILES)`), and `/proc/self` names the leader's.
        let list = std::fs::read_dir(format!("/proc/thread-self/fd/{}", self.as_raw_fd()));
        let failed = |e: std::io::Error| Error::Sys {
            call: "list the directory above a mount",
            errno: e.raw_os_error().unwrap_or(libc::EIO),
        };
        for entry in list.map_err(failed)? {
            // The entry's own inode, not that of what is mounted on it.
            if entry.map_err(failed)?.ino() == ino {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn has_events(&self) -> Result<bool> {
        match open_file(self, "cgroup.events", libc::O_PATH) {
            Ok(_) => Ok(true),
            Err(Error::CgroupFile {
                errno: libc::ENOENT,
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Whether `here` is the last level: its `..` leaves cgroup2 (the root of
/// the mount), or is itself (the root of the file system tree the process
/// sees). The mount counts, not the inode alone: a cgroup bind-mounted
/// below itself is its own `..` by inode, and the walk must go on there.
fn is_top(here: LevelId, up: LevelId) -> bool {
    !up.cgroup2 || here == up
}

/// Whether a mountinfo root field is that of a cgroup above the reader's
/// cgroup namespace: `/..`, `/../..`, as the host's mount shows inside one.
fn above_namespace(root: &[u8]) -> bool {
    root.strip_prefix(b"/")
        .is_some_and(|r| r.split(|&b| b == b'/').all(|c| c == b".."))
}

/// The path `levels` above `path`, for a message: without the last
/// components where the path has only plain ones, else with `..`.
fn path_above(path: &Path, levels: usize) -> PathBuf {
    use std::path::Component;
    let plain = path
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    match path.ancestors().nth(levels) {
        Some(above) if plain && !above.as_os_str().is_empty() => above.to_path_buf(),
        _ => {
            let mut above = path.to_path_buf();
            above.extend(std::iter::repeat_n("..", levels));
            above
        }
    }
}

/// [`check_no_io_limit`] over any levels.
fn walk_io_limits<L: IoLevel>(start: L, path: &Path, mounts: &[MountEntry]) -> Result<()> {
    let unknown = |levels: usize| {
        move |e: Error| Error::IoLimitUnknown {
            path: path_above(path, levels),
            error: Box::new(e),
        }
    };
    let partial = |levels: usize, mount: u64| {
        let root = mounts.iter().find(|m| m.mount_id == mount);
        Error::PartialCgroupMount {
            path: path_above(path, levels),
            root: root.map_or_else(
                || "(not in mountinfo)".to_string(),
                |m| String::from_utf8_lossy(&m.root).into_owned(),
            ),
        }
    };
    let (mut id, mut here, mut levels) = (start.id().map_err(unknown(0))?, start, 0);
    loop {
        let text = here.io_max().map_err(unknown(levels))?;
        if let Some(line) = text.as_deref().and_then(first_io_limit) {
            return Err(Error::AncestorIoLimit {
                path: path_above(path, levels),
                line: line.to_string(),
            });
        }
        let up = here.up().map_err(unknown(levels))?;
        let up_id = up.id().map_err(unknown(levels))?;
        // Over the edge of a mount that sits on cgroup2, the directory there
        // is the ancestor only if it really holds this cgroup (a bind onto
        // itself), or is this cgroup again. Else the mount ends there, as
        // one whose `..` leaves cgroup2 does.
        let ends = is_top(id, up_id)
            || (up_id.mount != id.mount
                && up_id.ino != id.ino
                && !up.holds(id.ino).map_err(unknown(levels))?);
        if ends {
            // Short of its mount's root, something mounted over an ancestor
            // since the cgroup was opened hides the rest.
            if !id.mount_root {
                return Err(unknown(levels)(Error::Sys {
                    call: "reaching the root of the cgroup's mount",
                    errno: libc::EXDEV,
                }));
            }
            // Nothing may be left out above it: the root of the namespace,
            // or the real root of the hierarchy, which the mount of a host
            // is inside one. Any other root is a part of the hierarchy.
            let root = mounts.iter().find(|m| m.mount_id == id.mount);
            let whole = match root.map(|m| m.root.as_slice()) {
                Some(b"/") => true,
                Some(r) if above_namespace(r) => !here.has_events().map_err(unknown(levels))?,
                _ => false,
            };
            return if whole {
                Ok(())
            } else {
                Err(partial(levels, id.mount))
            };
        }
        (id, here, levels) = (up_id, up, levels + 1);
    }
}

/// Fails with [`Error::AncestorIoLimit`] if the cgroup `dir` (opened at
/// `path`) or one above it, up to the root of its mount, has an `io.max`
/// limit: a sandbox below it is held by that limit as by one of its own
/// (ADR-046, D2). Every level is needed, so an `io.max` that cannot be read
/// and a `..` that cannot be passed fail with [`Error::IoLimitUnknown`],
/// never as no limit, and a mount that shows only a part of the hierarchy
/// with [`Error::PartialCgroupMount`]. The walk goes through `..` of held
/// descriptors, so no directory is checked under one name and used under
/// another; where a later mount covers an ancestor, the walk ends short of
/// its mount's root and fails.
fn check_no_io_limit(dir: &OwnedFd, path: &Path, mountinfo: &[u8]) -> Result<()> {
    let start = dir.try_clone().map_err(|e| Error::Sys {
        call: "fcntl(F_DUPFD_CLOEXEC)",
        errno: e.raw_os_error().unwrap_or(libc::EIO),
    })?;
    walk_io_limits(start, path, &parse_mountinfo(mountinfo))
}

// ---------------------------------------------------------------------------
// The parent.

/// The file that enables controllers for a cgroup's children.
const SUBTREE_CONTROL: &str = "cgroup.subtree_control";

/// Runs `attempt` until it is no longer refused with EBUSY on
/// `cgroup.subtree_control`, pausing [`VACATE_PAUSE`] between two attempts;
/// the first one that is refused at or past [`VACATE_BOUND`] is the result.
fn while_busy(
    mut attempt: impl FnMut() -> Result<()>,
    elapsed: impl Fn() -> Duration,
    mut pause: impl FnMut(Duration),
) -> Result<()> {
    loop {
        match attempt() {
            Err(Error::CgroupFile {
                file: SUBTREE_CONTROL,
                errno: libc::EBUSY,
            }) if elapsed() < VACATE_BOUND => pause(VACATE_PAUSE),
            result => return result,
        }
    }
}

/// A delegated cgroup v2 directory that has the cpu, io, memory and pids
/// controllers enabled for its children; sandbox cgroups are created in
/// it. Held open: everything below goes through this descriptor.
#[derive(Debug)]
pub struct Parent {
    dir: OwnedFd,
    path: PathBuf,
}

impl Parent {
    /// Opens `path` (resolved without following any symlink, so callers
    /// pass a canonical path) and checks that it is on cgroup v2 and that
    /// its `cgroup.subtree_control` holds cpu, io, memory and pids, else
    /// [`Error::ControllerMissing`]: no sandbox runs without a limit. A
    /// cgroup that is, or sits below, one with an `io.max` limit is refused
    /// with [`Error::AncestorIoLimit`], and one whose ancestors cannot all
    /// be checked with [`Error::IoLimitUnknown`] or
    /// [`Error::PartialCgroupMount`] (ADR-046, D2).
    pub fn open(path: &Path) -> Result<Parent> {
        Parent::open_checked(path, &read_mountinfo()?)
    }

    /// [`Parent::open`] against this mountinfo text.
    pub(crate) fn open_checked(path: &Path, mountinfo: &[u8]) -> Result<Parent> {
        check_nsdelegate(mountinfo)?;
        let dir = open_dir_path(path)?;
        check_cgroup2(&dir, path)?;
        check_no_io_limit(&dir, path, mountinfo)?;
        check_controllers(&dir, SUBTREE_CONTROL)?;
        Ok(Parent {
            dir,
            path: path.to_path_buf(),
        })
    }

    /// Makes the delegated cgroup `path` a parent: moves every process of
    /// its `cgroup.procs` into `path/leaf` (created if missing), then
    /// enables the four controllers for its children, which the kernel
    /// allows only in a cgroup without processes (the no-internal-process
    /// rule). The write fails with EBUSY while a task is left there: one
    /// forked into `path` between the moves and the write, or a thread of a
    /// moved process that is exiting, which the kernel leaves behind and
    /// counts until its exit is done. The moves and the write are repeated
    /// every millisecond for up to 1 s, then that EBUSY is returned.
    /// Like [`Parent::open`] it refuses a cgroup under an `io.max` limit,
    /// before anything is moved.
    ///
    /// A production runner calls this once, in its own `Delegate=yes`
    /// service; the test harness only with `BONELI_SYS_TEST_CGROUP=self`,
    /// so a terminal's cgroup is never reorganized.
    pub fn vacate_and_delegate(path: &Path) -> Result<Parent> {
        Parent::vacate_checked(path, &read_mountinfo()?)
    }

    /// [`Parent::vacate_and_delegate`] against this mountinfo text; the
    /// checks come before anything is moved.
    pub(crate) fn vacate_checked(path: &Path, mountinfo: &[u8]) -> Result<Parent> {
        check_nsdelegate(mountinfo)?;
        let dir = open_dir_path(path)?;
        check_cgroup2(&dir, path)?;
        check_no_io_limit(&dir, path, mountinfo)?;
        check_controllers(&dir, "cgroup.controllers")?;
        // SAFETY: LEAF is NUL-terminated; dir is an open directory.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), LEAF.as_ptr(), 0o755) } < 0
            && errno() != libc::EEXIST
        {
            return Err(Error::last("mkdirat(leaf)"));
        }
        let leaf = open_dir_at(&dir, LEAF)?;
        check_cgroup2(&leaf, &path.join("leaf"))?;
        let control = CONTROLLERS.map(|c| format!("+{c}")).join(" ");
        let start = Instant::now();
        while_busy(
            || {
                for pid in read_file(&dir, "cgroup.procs")?.split_whitespace() {
                    match write_file(&leaf, "cgroup.procs", pid.as_bytes()) {
                        Ok(()) => {}
                        // The process exited since the read.
                        Err(Error::CgroupFile {
                            errno: libc::ESRCH, ..
                        }) => {}
                        Err(e) => return Err(e),
                    }
                }
                write_file(&dir, SUBTREE_CONTROL, control.as_bytes())
            },
            || start.elapsed(),
            std::thread::sleep,
        )?;
        check_controllers(&dir, SUBTREE_CONTROL)?;
        Ok(Parent {
            dir,
            path: path.to_path_buf(),
        })
    }

    /// The path it was opened at (for messages; nothing is opened by it
    /// again).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory's descriptor, for the unit tests' private descriptor
    /// tables (`test_guard::on_private_table`), which keep it open.
    #[cfg(test)]
    pub(crate) fn dir_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.dir)
    }
}

// ---------------------------------------------------------------------------
// A sandbox's cgroup.

/// A sandbox's cgroup, with every limit in place. `spawn` places its child
/// here at the clone. Dropping it without [`Cgroup::destroy`] kills what
/// runs in it and removes it, ignoring errors.
#[derive(Debug)]
pub struct Cgroup {
    dir: OwnedFd,
    parent: OwnedFd,
    name: CString,
    path: PathBuf,
    /// The CPU period, for lifting the quota at the kill.
    cpu_period_us: u64,
    /// `cgroup.kill` (write) and `cgroup.events` (read), opened by
    /// `create` once the limits are in place and before any task can
    /// enter. Teardown uses these descriptors, so a workload that changes
    /// the files' modes through a cgroup2 mount of its own cannot stop the
    /// kill: permission is checked at open, not at each write (measured,
    /// review round 3 of PR 3). `None` only while `create` is still writing
    /// the limits, when no task can have entered yet.
    kill: Option<OwnedFd>,
    events: Option<OwnedFd>,
    /// `cgroup.freeze` (write), opened with the two above and for the same
    /// reason: a workload cannot keep [`Cgroup::freeze`] from thawing it.
    freeze: Option<OwnedFd>,
    /// `memory.events` (read), opened with the others and for the same
    /// reason: a workload cannot take it from [`Cgroup::oom_kills`] by the
    /// file's mode.
    memory_events: Option<OwnedFd>,
    /// Whether the hierarchy counts this cgroup's own `pids.max` refusals
    /// apart ([`pids_counted_apart`], read at `create`): only then does
    /// [`Cgroup::pids_max_hits`] open `pids.events.local`. No descriptor
    /// is held for it, so a pod keeps ADR-042 D10's budget.
    pids_local: bool,
    live: bool,
    /// The sandbox's statistics keeper, started as the last step of
    /// `create` and stopped once the sandbox is killed (ADR-007, D8).
    /// `None` only in `unplaced()` and while `create` runs.
    keeper: Option<StatsKeeper>,
}

/// What the OOM killer killed in a cgroup ([`Cgroup::oom_kills`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OomKills {
    /// The processes (`oom_kill`), those of a group kill included.
    pub processes: u64,
    /// The times it killed the cgroup as a group (`oom_group_kill`).
    pub groups: u64,
}

/// The cgroups a [`Cgroup`] drop could not remove, for the runner (#8) to
/// report; #33's sweep removes leftovers after a crash.
static LEAKED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// The paths of the sandbox cgroups that [`Cgroup::destroy`] or a drop
/// could not remove, in this process so far. `destroy` also returned the
/// error with the path; a drop reported it on stderr (ADR-007, D8).
pub fn leaked_cgroups() -> Vec<PathBuf> {
    LEAKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Takes `path` off [`leaked_cgroups`] once it is gone after all: a caller
/// that kept what a failed [`Cgroup::destroy`] left removes the directory
/// later (ADR-042, D8). A path that still exists, or cannot be looked at,
/// stays listed; true if it was listed and is taken off. The path is looked
/// at under the list's lock, so a leak of the same path recorded meanwhile
/// is judged by the state after it.
pub fn forget_removed_cgroup(path: &Path) -> bool {
    let mut leaked = LEAKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let gone = matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    );
    let before = leaked.len();
    if gone {
        leaked.retain(|p| p != path);
    }
    leaked.len() < before
}

impl Cgroup {
    /// Creates the cgroup `name` under `parent` and writes every limit,
    /// then reads each back (memory rounded down to a page) before any
    /// process can enter: `memory.oom.group` 1, `memory.swap.max`,
    /// `memory.max`, `pids.max`, `cpu.max`, and `cgroup.max.descendants` and
    /// `cgroup.max.depth` 0. `io.max` is not written and must read empty
    /// (ADR-046, D1). Before the directory is made, the parent is checked
    /// again for an `io.max` limit on it or above it, which may have been
    /// set since it was opened ([`Error::AncestorIoLimit`], ADR-046, D2).
    /// `memory.oom.group` is always 1, because a partial OOM kill leaves a
    /// half-dead pod whose test results mislead; the sandbox may create no
    /// cgroup below its own, because one would keep `destroy` from removing
    /// it (ADR-007, D8). On any error the directory is removed again.
    ///
    /// Its last step starts the sandbox's statistics keeper, the thread
    /// `memcg-keeper`, which reads the cgroup's own `memory.stat` once
    /// before `create` returns and then every [`crate::STATS_KEEPER_PERIOD`]
    /// (ADR-007, D8): a file that cannot be read fails with
    /// [`Error::CgroupFile`], one that reads as empty with
    /// [`Error::StatsKeeper`], and then the directory is removed as on any
    /// other error. No sandbox runs without it.
    pub fn create(parent: &Parent, name: &str, limits: &Limits) -> Result<Cgroup> {
        limits.validate()?;
        check_name(name)?;
        let mountinfo = read_mountinfo()?;
        check_no_io_limit(&parent.dir, &parent.path, &mountinfo)?;
        let cname = c_name(name);
        // SAFETY: cname is NUL-terminated; the parent is an open directory.
        if unsafe { libc::mkdirat(parent.dir.as_raw_fd(), cname.as_ptr(), 0o755) } < 0 {
            return Err(Error::last("mkdirat(cgroup)"));
        }
        let parent_fd = match parent.dir.try_clone() {
            Ok(fd) => fd,
            Err(e) => {
                // SAFETY: cname is NUL-terminated; removes what was just made.
                unsafe {
                    libc::unlinkat(parent.dir.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR)
                };
                return Err(Error::Sys {
                    call: "fcntl(F_DUPFD_CLOEXEC)",
                    errno: e.raw_os_error().unwrap_or(libc::EIO),
                });
            }
        };
        let dir = match open_dir_at(&parent.dir, &cname) {
            Ok(fd) => fd,
            Err(e) => {
                // SAFETY: as above.
                unsafe {
                    libc::unlinkat(parent.dir.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR)
                };
                return Err(e);
            }
        };
        // From here on, dropping `cg` removes the directory.
        let cg = Cgroup {
            dir,
            parent: parent_fd,
            name: cname,
            path: parent.path.join(name),
            cpu_period_us: limits.cpu.period_us,
            kill: None,
            events: None,
            freeze: None,
            memory_events: None,
            pids_local: false,
            live: true,
            keeper: None,
        };
        let mut cg = cg;
        check_cgroup2(&cg.dir, &cg.path)?;
        cg.write_limits(limits)?;
        cg.check_limits(limits)?;
        cg.kill = Some(open_file(&cg.dir, "cgroup.kill", libc::O_WRONLY)?);
        cg.events = Some(open_file(&cg.dir, "cgroup.events", libc::O_RDONLY)?);
        cg.freeze = Some(open_file(&cg.dir, "cgroup.freeze", libc::O_WRONLY)?);
        cg.memory_events = Some(open_file(&cg.dir, MEMORY_EVENTS, libc::O_RDONLY)?);
        cg.pids_local = pids_counted_apart(&mountinfo);
        // Last, so that a failure drops `cg` and removes the directory.
        cg.keeper = Some(StatsKeeper::start(&cg.dir)?);
        Ok(cg)
    }

    fn write_limits(&self, l: &Limits) -> Result<()> {
        write_file(&self.dir, "cgroup.max.descendants", b"0")?;
        write_file(&self.dir, "cgroup.max.depth", b"0")?;
        write_file(&self.dir, "memory.oom.group", b"1")?;
        write_file(
            &self.dir,
            "memory.swap.max",
            render_number(l.memory_swap_max).as_bytes(),
        )?;
        write_file(
            &self.dir,
            "memory.max",
            render_number(l.memory_max).as_bytes(),
        )?;
        write_file(&self.dir, "pids.max", render_number(l.pids_max).as_bytes())?;
        write_file(&self.dir, "cpu.max", render_cpu(&l.cpu).as_bytes())
    }

    fn check_limits(&self, l: &Limits) -> Result<()> {
        let page = page_size();
        let expect = |file: &'static str, want: String| -> Result<()> {
            let found = read_file(&self.dir, file)?;
            if found.trim_end() == want {
                Ok(())
            } else {
                Err(Error::CgroupReadBack {
                    file,
                    expected: want,
                    found: found.trim_end().to_string(),
                })
            }
        };
        expect("cgroup.max.descendants", "0".to_string())?;
        expect("cgroup.max.depth", "0".to_string())?;
        expect("memory.oom.group", "1".to_string())?;
        expect(
            "memory.swap.max",
            render_number(memory_read_back(l.memory_swap_max, page)),
        )?;
        expect(
            "memory.max",
            render_number(memory_read_back(l.memory_max, page)),
        )?;
        expect("pids.max", render_number(l.pids_max))?;
        expect("cpu.max", render_cpu(&l.cpu))?;
        // No limit on block IO (ADR-046, D1).
        expect(IO_MAX, String::new())
    }

    /// The cgroup's directory descriptor, which `clone3` takes.
    pub(crate) fn dir_fd(&self) -> RawFd {
        self.dir.as_raw_fd()
    }

    /// The path it was created at (for messages and reading statistics).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What the sandbox's statistics keeper did so far: its reads, late
    /// ticks, largest gap, longest read, the thread's CPU time and, once a
    /// read failed, that read's `errno` (ADR-007, D8). All zero for a value
    /// without a keeper.
    pub fn stats_keeper(&self) -> KeeperReport {
        self.keeper
            .as_ref()
            .map_or_else(KeeperReport::default, StatsKeeper::report)
    }

    /// Kills every process in the cgroup (`cgroup.kill`) and nothing else:
    /// the limits, the statistics keeper and the directory stay, and it
    /// does not wait for the exits, so a caller that must not block on the
    /// teardown can cut a running command off and then call
    /// [`Cgroup::destroy`] (ADR-042, D5). Through the descriptor `create`
    /// held open, so a workload cannot keep it from landing; frozen
    /// processes die too. Killing an empty cgroup is no error.
    pub fn kill(&self) -> Result<()> {
        self.write_kill()
    }

    /// What the OOM killer has killed in this cgroup so far
    /// (`memory.events`). Both counts go up only; a caller compares them
    /// with what it read before, and any difference is an OOM kill
    /// (ADR-042, D8). The processes count too, not the group kills alone:
    /// `memory.oom.group` is 1 from `create` on, but a workload with a
    /// writable cgroup2 mount of its own could set it to 0, and then a kill
    /// takes one process and counts no group (review run 1 of part 5). Such
    /// a workload can neither lower the counts, which the kernel keeps in a
    /// read-only file, nor keep this from reading them by the file's mode,
    /// because `create` holds the descriptor open. A file without exactly
    /// one well-formed line of each count is [`Error::CgroupFile`] with
    /// `EBADMSG`, never 0: a count that cannot be read is no evidence that
    /// nothing was killed.
    ///
    /// The kills count whichever limit they came from, this cgroup's own,
    /// one above it or the host's memory. A caller that asks whose limit it
    /// was reads these first and [`Cgroup::memory_oom_events`] after them:
    /// the kernel counts `oom` before the kill, so a kill at this cgroup's
    /// limit then has its `oom` already (ADR-132).
    pub fn oom_kills(&self) -> Result<OomKills> {
        let text = match &self.memory_events {
            Some(fd) => read_fd(fd, MEMORY_EVENTS)?,
            None => read_file(&self.dir, MEMORY_EVENTS)?,
        };
        parse_oom_kills(&text).ok_or(Error::CgroupFile {
            file: MEMORY_EVENTS,
            errno: libc::EBADMSG,
        })
    }

    /// How often this cgroup's own `pids.max` refused a fork
    /// (`pids.events.local` `max`), or `None` where the kernel cannot tell
    /// it from a limit above: a kernel without the file, which counts every
    /// refused fork of the cgroup's tasks whichever limit refused it, and a
    /// hierarchy mounted with `pids_localevents`, which restores that count
    /// (measured, ADR-087 D2). The count goes up only: a caller whose
    /// `clone3` failed with `EAGAIN` compares it with what it read before.
    /// Opened for each read beneath the cgroup's directory descriptor
    /// (`openat`) and closed again, so a pod holds no descriptor more than
    /// ADR-042 D10 counts (QA of #317). A workload that takes the file's
    /// mode away makes the read fail, and a count that cannot be read
    /// shows no limit: the failure stays the host's (fail closed, ADR-087
    /// D2).
    pub fn pids_max_hits(&self) -> Result<Option<u64>> {
        read_pids_max_hits(&self.dir, self.pids_local)
    }

    /// How often an allocation in this cgroup or a descendant found its
    /// `memory.max` reached and reclaim could not make room
    /// (`memory.events` `oom`; an ancestor's limit counts in the ancestor,
    /// measured). `max`, which counts every charge that met the limit, also
    /// rises while page cache fills the limit and reclaim succeeds (672
    /// and 673 times in two reads of a 200 MiB file under 32 MiB, measured
    /// on 7.3.6; 768 on 6.1), so it is not read. The count goes up only: a caller whose
    /// call failed with `ENOMEM` compares it with what it read before
    /// (ADR-087). Read as [`Cgroup::oom_kills`] is, and after it by a caller
    /// that asks whose limit killed: 0 beside a kill is a kill from above
    /// this cgroup (ADR-132).
    pub fn memory_oom_events(&self) -> Result<u64> {
        let text = match &self.memory_events {
            Some(fd) => read_fd(fd, MEMORY_EVENTS)?,
            None => read_file(&self.dir, MEMORY_EVENTS)?,
        };
        parse_oom_events(&text).ok_or(Error::CgroupFile {
            file: MEMORY_EVENTS,
            errno: libc::EBADMSG,
        })
    }

    /// [`Cgroup::pids_max_hits`] for a caller whose start just failed: the
    /// mount options are read again first, and the count is kept only
    /// where the hierarchy counted the cgroup's own refusals apart both at
    /// `create` and now (review run 3 of #317, finding 5). A remount with
    /// `pids_localevents` while the pod lives makes `pids.events.local`
    /// count every refused fork into the cgroup, a limit above it
    /// included, so such a count shows no limit of the cgroup's own.
    /// `mountinfo` is this process's, read by the caller right before
    /// ([`Cgroup::mountinfo`]).
    pub fn pids_max_hits_rechecked(&self, mountinfo: &[u8]) -> Result<Option<u64>> {
        read_pids_max_hits(&self.dir, still_counted_apart(self.pids_local, mountinfo))
    }

    /// This process's `/proc/self/mountinfo`, as
    /// [`Cgroup::pids_max_hits_rechecked`] takes it.
    pub fn mountinfo() -> Result<Vec<u8>> {
        read_mountinfo()
    }

    /// How many periods this cgroup's own `cpu.max` throttled it so far
    /// (`cpu.stat` `nr_throttled`): a count that goes up only, so a caller
    /// compares it before and after a command to learn whether the
    /// cgroup's own CPU limit held its tasks back meanwhile (ADR-087, D6).
    /// A limit above the cgroup counts in the cgroup that has it. Opened
    /// beneath the cgroup's directory for each read and closed, so no
    /// descriptor is held (ADR-042, D10).
    pub fn cpu_throttled(&self) -> Result<u64> {
        let text = read_file(&self.dir, CPU_STAT)?;
        parse_throttled(&text).ok_or(Error::CgroupFile {
            file: CPU_STAT,
            errno: libc::EBADMSG,
        })
    }

    /// Kills every process in the cgroup (`cgroup.kill`), lifts the CPU
    /// limit so that killed tasks are not held back while they exit, waits
    /// until the cgroup is empty (`populated 0` in `cgroup.events`, at most
    /// 10 s), and removes it.
    /// A killed child that was not reaped yet does not keep it populated
    /// (measured); its [`crate::Child`] still reaps it.
    ///
    /// The kill goes through the `cgroup.kill` descriptor `create` held
    /// open, so the workload cannot block it by changing the file's mode.
    /// The statistics keeper is stopped and joined right after a
    /// successful kill (ADR-007, D8), and on a drop otherwise.
    /// The CPU limit is lifted only after the kill succeeded; if it failed,
    /// it stays, there is no wait (nothing would empty the cgroup), and
    /// the removal is still tried. A failed lift never skips the wait or
    /// the removal. Any failure is returned as
    /// [`Error::CgroupTeardown`] with the path, whether the directory is
    /// gone and every error in order; a cgroup left behind is also
    /// recorded for [`leaked_cgroups`] (ADR-007, D8).
    pub fn destroy(mut self) -> Result<()> {
        self.live = false;
        let result = self.kill_and_remove();
        if let Err(Error::CgroupTeardown { removed: false, .. }) = &result {
            record_leak(&self.path);
        }
        result
    }

    /// The teardown of [`Cgroup::destroy`] and the drop: every step is
    /// attempted, every error is collected.
    fn kill_and_remove(&self) -> Result<()> {
        let mut errors = Vec::new();
        match self.write_kill() {
            Ok(()) => {
                // Killed: no task returns to user space, so none can use the
                // CPU it gets now; what is left is in the kernel. Only now
                // is the CPU limit lifted. Nothing in the cgroup dirties pages any more either, so its keeper stops
                // first, before the lift, the wait and the removal; after a
                // failed kill it runs on until the drop (ADR-007, D8).
                if let Some(k) = &self.keeper {
                    k.stop();
                }
                if let Err(e) = self.lift_cpu_max() {
                    errors.push(e);
                }
                if let Err(e) = self.wait_unpopulated() {
                    errors.push(e);
                }
            }
            Err(e) => {
                // Not killed: the limits stay, so a workload that survives
                // keeps running inside them, and there is no wait, because
                // nothing will empty the cgroup (review round 3 of PR 3).
                errors.push(e);
            }
        }
        // Tried in every case: a cgroup that is empty is removed, and one
        // that is not fails with EBUSY and is reported as left behind.
        // SAFETY: the name is NUL-terminated; the parent is an open directory.
        let rc = unsafe {
            libc::unlinkat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
        let removed = if rc == 0 {
            true
        } else {
            let e = Error::last("unlinkat(cgroup)");
            // Gone already counts as removed.
            let gone = matches!(
                e,
                Error::Sys {
                    errno: libc::ENOENT,
                    ..
                }
            );
            errors.push(e);
            gone
        };
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Error::CgroupTeardown {
                path: self.path.clone(),
                removed,
                errors,
            })
        }
    }

    /// Writes `1` to `cgroup.kill` through the descriptor `create` held
    /// open, or, while `create` has not opened it yet (no task can have
    /// entered), through a fresh one.
    fn write_kill(&self) -> Result<()> {
        let Some(fd) = &self.kill else {
            return write_file(&self.dir, "cgroup.kill", b"1");
        };
        // SAFETY: the byte is valid for its length; fd is open for writing.
        let n = unsafe { libc::pwrite(fd.as_raw_fd(), b"1".as_ptr().cast(), 1, 0) };
        if n == 1 {
            Ok(())
        } else {
            Err(Error::CgroupFile {
                file: "cgroup.kill",
                errno: if n < 0 { errno() } else { libc::EIO },
            })
        }
    }

    /// Waits until `cgroup.events` says `populated 0`, at most
    /// [`KILL_BOUND`].
    fn wait_unpopulated(&self) -> Result<()> {
        self.wait_events(
            "populated 0",
            KILL_BOUND,
            Error::CgroupKillTimeout(KILL_BOUND),
        )
    }

    /// Waits until `cgroup.events` holds the line `line`, at most `bound`,
    /// else fails with `timeout`; through the held descriptor (or a fresh
    /// one while `create` has not opened it yet).
    fn wait_events(&self, line: &str, bound: Duration, timeout: Error) -> Result<()> {
        let fresh;
        let events = match &self.events {
            Some(fd) => fd,
            None => {
                fresh = open_file(&self.dir, "cgroup.events", libc::O_RDONLY)?;
                &fresh
            }
        };
        let deadline = Instant::now() + bound;
        loop {
            let text = read_fd(events, "cgroup.events")?;
            if text.lines().any(|l| l.trim() == line) {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timeout);
            }
            // cgroup.events signals a change with POLLPRI; the 100 ms cap
            // re-reads it even if a notification was missed.
            let mut pfd = libc::pollfd {
                fd: events.as_raw_fd(),
                events: libc::POLLPRI,
                revents: 0,
            };
            let ms = left.as_millis().clamp(1, 100) as c_int;
            // SAFETY: pfd is one valid pollfd for the call's duration.
            unsafe { libc::poll(&mut pfd, 1, ms) };
        }
    }

    /// Lifts the CPU quota, the one limit that can hold back a killed task.
    fn lift_cpu_max(&self) -> Result<()> {
        let cpu = format!("max {}", self.cpu_period_us);
        write_file(&self.dir, "cpu.max", cpu.as_bytes())
    }

    /// Freezes every process of the cgroup (ADR-042, D5): writes `1` to
    /// `cgroup.freeze` and waits until `cgroup.events` says `frozen 1`, at
    /// most `bound`. The returned [`Frozen`] thaws the cgroup when it is
    /// dropped or [`Frozen::thaw`]ed, on every path, an unwinding panic
    /// included. If the cgroup is not frozen within `bound`, it is thawed
    /// again and the call fails with [`Error::CgroupFreezeTimeout`]; if the
    /// write fails, nothing was frozen. Both files are reached through the
    /// descriptors `create` held open, so a workload that changes their
    /// modes through a cgroup2 mount of its own cannot keep a freeze or a
    /// thaw from landing. A zero `bound` fails with
    /// [`Error::CgroupFreezeTimeout`] before anything is written.
    ///
    /// While frozen, no process of the cgroup runs user code, so a tree it
    /// wrote cannot change while the runner reads it. A task that is
    /// killed (`cgroup.kill`, the OOM group kill) still dies.
    pub fn freeze(&self, bound: Duration) -> Result<Frozen<'_>> {
        self.freeze_until(bound, "frozen 1")
    }

    /// [`Cgroup::freeze`], done once `cgroup.events` holds the line `done`;
    /// the unit tests pass a line that never comes, for the timeout path.
    fn freeze_until(&self, bound: Duration, done: &str) -> Result<Frozen<'_>> {
        if bound.is_zero() {
            return Err(Error::CgroupFreezeTimeout(bound));
        }
        self.write_freeze(b"1")?;
        // From here on, every return thaws.
        let frozen = Frozen {
            cgroup: self,
            thawed: false,
        };
        self.wait_events(done, bound, Error::CgroupFreezeTimeout(bound))?;
        Ok(frozen)
    }

    /// Writes `value` to `cgroup.freeze` through the descriptor `create`
    /// held open.
    fn write_freeze(&self, value: &[u8]) -> Result<()> {
        let Some(fd) = &self.freeze else {
            return write_file(&self.dir, "cgroup.freeze", value);
        };
        // SAFETY: value is valid for its length; fd is open for writing.
        let n = unsafe { libc::pwrite(fd.as_raw_fd(), value.as_ptr().cast(), value.len(), 0) };
        if n >= 0 && n as usize == value.len() {
            Ok(())
        } else {
            Err(Error::CgroupFile {
                file: "cgroup.freeze",
                errno: if n < 0 { errno() } else { libc::EIO },
            })
        }
    }

    /// Makes the sandbox's statistics keeper fail as a read of `memory.stat`
    /// with `errno` would: it records the errno in
    /// [`KeeperReport::failed`] and stops (ADR-007, D8). For the adapter's
    /// tests of its fail-closed outcome (ADR-042, D8); built only for this
    /// crate's tests and, through the `test-seam` feature, which only
    /// `[dev-dependencies]` enable, for other crates' tests.
    #[cfg(any(test, feature = "test-seam"))]
    pub fn fail_stats_keeper(&self, errno: c_int) {
        if let Some(k) = &self.keeper {
            k.fail(errno);
        }
    }

    /// A value that never was a cgroup, for the unit tests that fail before
    /// the clone; nothing is removed on drop.
    #[cfg(test)]
    pub(crate) fn unplaced() -> Cgroup {
        let dir = open_dir_path(Path::new("/")).expect("open /");
        let parent = dir.try_clone().expect("dup");
        Cgroup {
            dir,
            parent,
            name: c"unplaced".to_owned(),
            path: PathBuf::from("/"),
            cpu_period_us: 100_000,
            kill: None,
            events: None,
            freeze: None,
            memory_events: None,
            pids_local: false,
            live: false,
            keeper: None,
        }
    }
}

impl Drop for Cgroup {
    /// Kills and removes the cgroup like [`Cgroup::destroy`]. A drop cannot
    /// return the error, and a panic here would abort a process that is
    /// already unwinding, so a failure is written to stderr (the runner's
    /// journal; the crate has no logger) and recorded for
    /// [`leaked_cgroups`] (ADR-007, D8).
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        if let Err(e) = self.kill_and_remove() {
            let mut err = std::io::stderr();
            let _ = std::io::Write::write_fmt(&mut err, format_args!("boneli-sys: {e}\n"));
            if let Error::CgroupTeardown { removed: false, .. } = e {
                record_leak(&self.path);
            }
        }
    }
}

/// A frozen cgroup ([`Cgroup::freeze`]); thawed when dropped.
#[derive(Debug)]
#[must_use = "dropping it thaws the cgroup at once"]
pub struct Frozen<'a> {
    cgroup: &'a Cgroup,
    thawed: bool,
}

impl Frozen<'_> {
    /// Thaws the cgroup: writes `0` to `cgroup.freeze`. The processes run
    /// again; nothing waits for `frozen 0`, since nothing the runner does
    /// next needs them running. A failed write is returned.
    pub fn thaw(mut self) -> Result<()> {
        self.thawed = true;
        self.cgroup.write_freeze(b"0")
    }
}

impl Drop for Frozen<'_> {
    /// Thaws like [`Frozen::thaw`]. A drop cannot return the error, so a
    /// failure is written to stderr, as a failed [`Cgroup`] teardown is;
    /// the pod then stays frozen until it is destroyed, which kills it.
    fn drop(&mut self) {
        if self.thawed {
            return;
        }
        if let Err(e) = self.cgroup.write_freeze(b"0") {
            let mut err = std::io::stderr();
            let _ = std::io::Write::write_fmt(
                &mut err,
                format_args!("boneli-sys: thawing {}: {e}\n", self.cgroup.path.display()),
            );
        }
    }
}

/// Records a sandbox cgroup that was left behind, for [`leaked_cgroups`].
fn record_leak(path: &Path) {
    LEAKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(path.to_path_buf());
}

// ---------------------------------------------------------------------------
// The cgroup2 mount.

/// One line of `/proc/self/mountinfo`, the fields used here.
#[derive(Debug, PartialEq, Eq)]
struct MountEntry {
    mount_id: u64,
    root: Vec<u8>,
    mount_point: Vec<u8>,
    fstype: Vec<u8>,
    super_options: Vec<u8>,
}

/// Decodes the kernel's `\ooo` escapes of mountinfo (space `\040`, tab
/// `\011`, newline `\012`, backslash `\134`); anything else stays as it is.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' && i + 3 < field.len() {
            let d = &field[i + 1..i + 4];
            // At most \377: three octal digits, the first 0-3.
            if d[0] <= b'3' && d.iter().all(|c| (b'0'..=b'7').contains(c)) {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
                continue;
            }
        }
        out.push(field[i]);
        i += 1;
    }
    out
}

/// The lines of a mountinfo text, as bytes: mount paths may hold any byte
/// but NUL, so the text need not be UTF-8. Malformed lines are skipped.
fn parse_mountinfo(text: &[u8]) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.split(|&b| b == b'\n') {
        let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        // The optional fields end with "-", after the six fixed ones.
        let Some(dash) = fields
            .iter()
            .skip(6)
            .position(|f| *f == b"-")
            .map(|p| p + 6)
        else {
            continue;
        };
        let id = fields
            .first()
            .and_then(|f| std::str::from_utf8(f).ok())
            .and_then(|f| f.parse().ok());
        let (Some(id), Some(root), Some(point), Some(fstype)) =
            (id, fields.get(3), fields.get(4), fields.get(dash + 1))
        else {
            continue;
        };
        out.push(MountEntry {
            mount_id: id,
            root: unescape(root),
            mount_point: unescape(point),
            fstype: unescape(fstype),
            super_options: fields
                .get(dash + 3)
                .map(|o| unescape(o))
                .unwrap_or_default(),
        });
    }
    out
}

/// This process's `/proc/self/mountinfo`.
fn read_mountinfo() -> Result<Vec<u8>> {
    std::fs::read("/proc/self/mountinfo").map_err(|e| Error::Sys {
        call: "read /proc/self/mountinfo",
        errno: e.raw_os_error().unwrap_or(libc::EIO),
    })
}

/// Fails with [`Error::NsdelegateMissing`] unless the cgroup2 hierarchy is
/// mounted with `nsdelegate`: the library refuses to hand out a parent on
/// such a host itself, whether or not the caller ran
/// [`crate::Features::require`] (review of PR 3).
fn check_nsdelegate(mountinfo: &[u8]) -> Result<()> {
    cgroup2_nsdelegate(mountinfo).map_err(Error::NsdelegateMissing)
}

/// `Ok(())` when the last cgroup2 mount at `/sys/fs/cgroup` in a mountinfo
/// text has `nsdelegate` among its super options, else `Err` with the
/// options found (or why there are none). The last line wins because a
/// later mount on the same point hides the earlier ones.
pub(crate) fn cgroup2_nsdelegate(mountinfo: &[u8]) -> std::result::Result<(), String> {
    let entries = parse_mountinfo(mountinfo);
    let Some(entry) = entries
        .iter()
        .rev()
        .find(|e| e.mount_point == b"/sys/fs/cgroup")
    else {
        return Err("no mount at /sys/fs/cgroup in mountinfo".to_string());
    };
    let options = String::from_utf8_lossy(&entry.super_options).into_owned();
    if entry.fstype != b"cgroup2" {
        return Err(format!(
            "/sys/fs/cgroup is {}",
            String::from_utf8_lossy(&entry.fstype)
        ));
    }
    if entry
        .super_options
        .split(|&b| b == b',')
        .any(|o| o == b"nsdelegate")
    {
        Ok(())
    } else {
        Err(options)
    }
}

/// The `max` count of the cgroup `dir`'s `pids.events.local`, opened and
/// closed for this read, where the hierarchy counts the cgroup's own
/// `pids.max` refusals apart (`counted_apart`, [`pids_counted_apart`]) and
/// the kernel has the file; `None` where either does not, so
/// [`Cgroup::pids_max_hits`] cannot tell (ADR-087, D2). Any other failure
/// of the open or the read, or a malformed file, is an error.
pub(crate) fn read_pids_max_hits(dir: &OwnedFd, counted_apart: bool) -> Result<Option<u64>> {
    if !counted_apart {
        return Ok(None);
    }
    let text = match read_file(dir, PIDS_EVENTS_LOCAL) {
        Ok(text) => text,
        Err(Error::CgroupFile {
            errno: libc::ENOENT,
            ..
        }) => return Ok(None),
        Err(e) => return Err(e),
    };
    parse_event(&text, "max")
        .map(Some)
        .ok_or(Error::CgroupFile {
            file: PIDS_EVENTS_LOCAL,
            errno: libc::EBADMSG,
        })
}

/// The file whose `nr_throttled` [`Cgroup::cpu_throttled`] reads.
const CPU_STAT: &str = "cpu.stat";

/// The `nr_throttled` count of a `cpu.stat` text, by [`parse_event`]'s
/// rule.
pub(crate) fn parse_throttled(text: &str) -> Option<u64> {
    parse_event(text, "nr_throttled")
}

/// Whether a cgroup whose hierarchy counted its own `pids.max` refusals
/// apart at `create` (`at_create`) still does under `mountinfo`, read
/// again after a failed start ([`Cgroup::pids_max_hits_rechecked`]).
pub(crate) fn still_counted_apart(at_create: bool, mountinfo: &[u8]) -> bool {
    at_create && pids_counted_apart(mountinfo)
}

/// Whether the cgroup2 hierarchy counts a cgroup's own `pids.max`
/// refusals apart in `pids.events.local`: not where it is mounted with
/// `pids_localevents`, and not where mountinfo shows no cgroup2 mount at
/// `/sys/fs/cgroup` (the last one wins, as for `nsdelegate`). Whether the
/// kernel has the file at all is the open's to find.
pub(crate) fn pids_counted_apart(mountinfo: &[u8]) -> bool {
    parse_mountinfo(mountinfo)
        .iter()
        .rev()
        .find(|e| e.mount_point == b"/sys/fs/cgroup")
        .is_some_and(|e| {
            e.fstype == b"cgroup2"
                && !e
                    .super_options
                    .split(|&b| b == b',')
                    .any(|o| o == b"pids_localevents")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu(quota_us: u64, period_us: u64) -> CpuMax {
        CpuMax {
            quota_us,
            period_us,
        }
    }

    fn base() -> Limits {
        Limits {
            memory_max: 64 << 20,
            memory_swap_max: 0,
            pids_max: 16,
            cpu: cpu(100_000, 100_000),
        }
    }

    /// Every part of [`Limits`], without `..`: a new field, an IO limit
    /// above all (ADR-046, D1), fails to compile here.
    #[test]
    fn limits_have_exactly_four_parts() {
        let Limits {
            memory_max,
            memory_swap_max,
            pids_max,
            cpu: CpuMax {
                quota_us,
                period_us,
            },
        } = base();
        assert_eq!((memory_max, memory_swap_max, pids_max), (64 << 20, 0, 16));
        assert_eq!((quota_us, period_us), (100_000, 100_000));
    }

    #[test]
    fn io_limit_line_forms() {
        let line = "8:0 rbps=max wbps=1048576 riops=max wiops=max";
        for none in ["", "\n", "  \n\t\n"] {
            assert_eq!(first_io_limit(none), None, "{none:?}");
        }
        for text in [
            line.to_string(),
            format!("{line}\n"),
            format!("\n \n{line}\n"),
            format!("{line}\n259:0 rbps=1 wbps=max riops=max wiops=max\n"),
        ] {
            assert_eq!(first_io_limit(&text), Some(line), "{text:?}");
        }
        // Any line counts, whatever it says.
        for one in [
            "8:0 rbps=1 wbps=max riops=max wiops=max",
            "8:0 rbps=max wbps=max riops=1 wiops=max",
            "8:0 rbps=max wbps=max riops=max wiops=1",
            "8:0 rbps=max wbps=max riops=max wiops=max",
            "8:0 ",
            "?",
        ] {
            assert_eq!(first_io_limit(&format!("{one}\n")), Some(one.trim()));
        }
    }

    /// A hierarchy for the walk, level 0 first; the `..` of the last level
    /// is itself, and more than 100 steps are a loop. A directory holds the
    /// level below it unless `stranger` names it; the `..` of `stuck` cannot
    /// be opened.
    struct FakeTree {
        levels: Vec<(LevelId, std::result::Result<Option<&'static str>, i32>)>,
        steps: std::cell::Cell<usize>,
        stranger: Option<usize>,
        stuck: Option<usize>,
        events: Result<bool>,
    }

    struct FakeLevel<'a> {
        tree: &'a FakeTree,
        at: usize,
    }

    impl IoLevel for FakeLevel<'_> {
        fn id(&self) -> Result<LevelId> {
            Ok(self.tree.levels[self.at].0)
        }
        fn io_max(&self) -> Result<Option<String>> {
            match self.tree.levels[self.at].1 {
                Ok(text) => Ok(text.map(str::to_string)),
                Err(errno) => Err(Error::CgroupFile {
                    file: IO_MAX,
                    errno,
                }),
            }
        }
        fn up(&self) -> Result<Self> {
            let steps = self.tree.steps.get() + 1;
            assert!(steps <= 100, "the walk does not end");
            self.tree.steps.set(steps);
            if self.tree.stuck == Some(self.at) {
                return Err(Error::Sys {
                    call: "openat(..)",
                    errno: libc::EACCES,
                });
            }
            Ok(FakeLevel {
                tree: self.tree,
                at: (self.at + 1).min(self.tree.levels.len() - 1),
            })
        }
        fn holds(&self, ino: u64) -> Result<bool> {
            let below = self.tree.levels[self.at - 1].0;
            Ok(below.ino == ino && self.tree.stranger != Some(self.at))
        }
        fn has_events(&self) -> Result<bool> {
            match &self.tree.events {
                Ok(events) => Ok(*events),
                Err(_) => Err(Error::CgroupFile {
                    file: "cgroup.events",
                    errno: libc::EACCES,
                }),
            }
        }
    }

    fn level(cgroup2: bool, mount: u64, ino: u64) -> LevelId {
        LevelId {
            cgroup2,
            mount,
            ino,
            mount_root: true,
        }
    }

    type FakeLevels = [(LevelId, std::result::Result<Option<&'static str>, i32>)];

    fn mount(mount_id: u64, root: &str) -> MountEntry {
        MountEntry {
            mount_id,
            root: root.as_bytes().to_vec(),
            mount_point: Vec::new(),
            fstype: b"cgroup2".to_vec(),
            super_options: Vec::new(),
        }
    }

    /// Walks the fake tree from level 0, opened at `/cg/a/b`; the result
    /// and how many `..` it took.
    fn walk_on(
        levels: &FakeLevels,
        stranger: Option<usize>,
        mounts: &[MountEntry],
    ) -> (Result<()>, usize) {
        walk_with(levels, stranger, mounts, Ok(false))
    }

    /// [`walk_on`] with what [`IoLevel::has_events`] says.
    fn walk_with(
        levels: &FakeLevels,
        stranger: Option<usize>,
        mounts: &[MountEntry],
        events: Result<bool>,
    ) -> (Result<()>, usize) {
        let tree = FakeTree {
            levels: levels.to_vec(),
            steps: std::cell::Cell::new(0),
            stranger,
            stuck: None,
            events,
        };
        let start = FakeLevel { tree: &tree, at: 0 };
        let result = walk_io_limits(start, Path::new("/cg/a/b"), mounts);
        (result, tree.steps.get())
    }

    /// [`walk_on`] a host whose mount 30 is the whole hierarchy.
    fn walk(levels: &FakeLevels) -> (Result<()>, usize) {
        walk_on(levels, None, &[mount(29, "/x"), mount(30, "/")])
    }

    #[test]
    fn above_namespace_forms() {
        for above in ["/..", "/../..", "/../../.."] {
            assert!(above_namespace(above.as_bytes()), "{above}");
        }
        for part in [
            "",
            "/",
            "..",
            "/a",
            "/..a",
            "/a/..",
            "/../a",
            "/...",
            "/../",
            "//",
            "/. .",
            "/a//deleted",
            "/..//deleted",
        ] {
            assert!(!above_namespace(part.as_bytes()), "{part:?}");
        }
    }

    #[test]
    fn mount_root_attribute_forms() {
        let root = libc::STATX_ATTR_MOUNT_ROOT as u64;
        assert!(mount_root(root, root));
        assert!(mount_root(u64::MAX, u64::MAX));
        assert!(!mount_root(0, root));
        // Not reported: no answer, whatever the bit says.
        assert!(!mount_root(root, 0));
        assert!(!mount_root(root, !root));
        assert!(!mount_root(!root, root));
    }

    /// A walk that leaves cgroup2, or meets a stranger, short of its mount's
    /// root was led there by a mount over an ancestor: never the end.
    #[test]
    fn io_limit_walk_covered() {
        let cg = |m, ino, mount_root| {
            let id = LevelId {
                mount_root,
                ..level(true, m, ino)
            };
            (id, Ok(Some("")))
        };
        let outside = (level(false, 29, 9), Ok(None));
        let mounts = [mount(30, "/"), mount(31, "/")];
        let covered = [
            [cg(30, 3, false), cg(30, 2, false), outside],
            [cg(30, 3, false), cg(30, 2, false), cg(31, 7, true)],
        ];
        for levels in &covered {
            match walk_on(levels, Some(2), &mounts).0 {
                Err(Error::IoLimitUnknown { path, error }) => {
                    assert_eq!(path, Path::new("/cg/a"));
                    assert!(
                        matches!(
                            *error,
                            Error::Sys {
                                errno: libc::EXDEV,
                                ..
                            }
                        ),
                        "{error:?}"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
        // Levels below the end need not be roots.
        let whole = [cg(30, 3, false), cg(30, 2, true), outside];
        assert!(walk_on(&whole, None, &mounts).0.is_ok());
    }

    /// A `..` that cannot be opened is an error with its level, never the
    /// end of the walk.
    #[test]
    fn io_limit_walk_stuck() {
        let cg = |ino| (level(true, 30, ino), Ok(Some("")));
        for at in 0..2 {
            let tree = FakeTree {
                levels: vec![cg(3), cg(2), cg(1), (level(false, 29, 9), Ok(None))],
                steps: std::cell::Cell::new(0),
                stranger: None,
                stuck: Some(at),
                events: Ok(false),
            };
            let start = FakeLevel { tree: &tree, at: 0 };
            match walk_io_limits(start, Path::new("/cg/a/b"), &[mount(30, "/")]) {
                Err(Error::IoLimitUnknown { path, error }) => {
                    assert_eq!(path, Path::new(["/cg/a/b", "/cg/a"][at]));
                    assert!(
                        matches!(
                            *error,
                            Error::Sys {
                                call: "openat(..)",
                                ..
                            }
                        ),
                        "{error:?}"
                    );
                }
                other => panic!("level {at}: {other:?}"),
            }
        }
    }

    /// The end of the walk must be a mount of the whole hierarchy, and an
    /// edge between two mounts must be one of the hierarchy too.
    #[test]
    fn io_limit_walk_mounts() {
        let cg = |m, ino| (level(true, m, ino), Ok(Some("")));
        let outside = (level(false, 29, 9), Ok(None));
        let partial = |r: Result<()>, at: &str, want: &str| match r {
            Err(Error::PartialCgroupMount { path, root }) => {
                assert_eq!(path, Path::new(at));
                assert_eq!(root, want);
            }
            other => panic!("{at} {want}: {other:?}"),
        };
        let levels = [cg(31, 3), cg(31, 2), outside];
        for root in ["/", "/..", "/../.."] {
            let r = walk_on(&levels, None, &[mount(31, root)]).0;
            assert!(r.is_ok(), "{root}: {r:?}");
        }
        for root in ["/top", "/../other"] {
            partial(walk_on(&levels, None, &[mount(31, root)]).0, "/cg/a", root);
            // Also where `..` is itself.
            let r = walk_on(&levels[..2], None, &[mount(31, root)]).0;
            partial(r, "/cg/a", root);
        }
        // Above the namespace only the root of the hierarchy is whole; the
        // root of the namespace is, whatever it is in the hierarchy.
        let events = |root, e| walk_with(&levels, None, &[mount(31, root)], e).0;
        partial(events("/..", Ok(true)), "/cg/a", "/..");
        partial(events("/../..", Ok(true)), "/cg/a", "/../..");
        assert!(events("/", Ok(true)).is_ok());
        for root in ["/..", "/../.."] {
            let r = events(root, Err(Error::NotCgroup2(PathBuf::new())));
            assert!(
                matches!(&r, Err(Error::IoLimitUnknown { path, .. }) if path == Path::new("/cg/a")),
                "{r:?}"
            );
        }
        // The mount of the last level counts, and it must be known.
        partial(
            walk_on(&levels, None, &[mount(30, "/")]).0,
            "/cg/a",
            "(not in mountinfo)",
        );
        // A bind of a cgroup onto itself, as ReadWritePaths= makes: its
        // `..` holds it, and the mount below is the one that counts.
        let mounts = [mount(30, "/"), mount(31, "/top/sub")];
        let nested = [cg(31, 3), cg(30, 2), cg(30, 1), outside];
        let r = walk_on(&nested, None, &mounts).0;
        assert!(r.is_ok(), "{r:?}");
        // On a directory that does not hold it: not its ancestor.
        partial(walk_on(&nested, Some(1), &mounts).0, "/cg/a/b", "/top/sub");
        // A mount of the whole hierarchy on some cgroup ends there.
        let whole = [mount(30, "/"), mount(31, "/")];
        let (r, steps) = walk_on(&nested, Some(1), &whole);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(steps, 1);
        // But one whose `..` holds it is followed, whatever its root says.
        let mut limited = nested;
        limited[1].1 = Ok(Some("8:0 rbps=1 wbps=max riops=max wiops=max\n"));
        let r = walk_on(&limited, None, &whole).0;
        assert!(matches!(r, Err(Error::AncestorIoLimit { .. })), "{r:?}");
        // Below itself: the same cgroup again.
        let below = [cg(31, 2), cg(30, 2), cg(30, 1), outside];
        let r = walk_on(&below, Some(1), &mounts).0;
        assert!(r.is_ok(), "{r:?}");
        // Within one mount nothing is asked.
        let plain = [cg(30, 2), cg(30, 1), outside];
        let r = walk_on(&plain, Some(1), &mounts).0;
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn io_limit_walk_forms() {
        let cg = |ino| level(true, 30, ino);
        let outside = (level(false, 29, 9), Err(libc::EACCES));
        let limit = "8:0 rbps=1 wbps=max riops=max wiops=max\n";
        // The root of the mount: `..` is another file system, whose files
        // are not read.
        let clean = [
            (cg(3), Ok(Some(""))),
            (cg(2), Ok(Some("\n"))),
            (cg(1), Ok(None)),
            outside,
        ];
        let (result, steps) = walk(&clean);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(steps, 3);
        // cgroup2 as the root of everything: `..` is itself.
        let (result, steps) = walk(&clean[..3]);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(steps, 3);
        let (result, steps) = walk(&clean[2..3]);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(steps, 1);
        // A level without io.max does not end the walk, and each level's
        // limit is found and named.
        for (at, path) in ["/cg/a/b", "/cg/a", "/cg"].into_iter().enumerate() {
            let mut levels = [
                (cg(3), Ok(None)),
                (cg(2), Ok(None)),
                (cg(1), Ok(None)),
                outside,
            ];
            levels[at].1 = Ok(Some(limit));
            match walk(&levels).0 {
                Err(Error::AncestorIoLimit { path: p, line }) => {
                    assert_eq!(p, Path::new(path));
                    assert_eq!(line, limit.trim_end());
                }
                other => panic!("level {at}: {other:?}"),
            }
        }
        // The lowest limit is the one named.
        let both = [(cg(2), Ok(Some(limit))), (cg(1), Ok(Some(limit)))];
        match walk(&both).0 {
            Err(Error::AncestorIoLimit { path, .. }) => assert_eq!(path, Path::new("/cg/a/b")),
            other => panic!("{other:?}"),
        }
        // Unreadable is an error on every level, never no limit.
        for at in 0..2 {
            for errno in [libc::EACCES, libc::EIO, libc::ENODEV] {
                let mut levels = [(cg(2), Ok(None)), (cg(1), Ok(None))];
                levels[at].1 = Err(errno);
                match walk(&levels).0 {
                    Err(Error::IoLimitUnknown { path, error }) => {
                        assert_eq!(path, Path::new(["/cg/a/b", "/cg/a"][at]));
                        assert!(
                            matches!(*error, Error::CgroupFile { file: "io.max", errno: e } if e == errno),
                            "{error:?}"
                        );
                    }
                    other => panic!("level {at}, errno {errno}: {other:?}"),
                }
            }
        }
        // A cgroup bind-mounted below itself: the same inode through
        // another mount is not the top.
        let bound = [
            (level(true, 31, 2), Ok(Some(""))),
            (level(true, 30, 2), Ok(Some(""))),
            (cg(1), Ok(Some(limit))),
            outside,
        ];
        assert!(
            matches!(walk(&bound).0, Err(Error::AncestorIoLimit { .. })),
            "{:?}",
            walk(&bound).0
        );
    }

    #[test]
    fn io_limit_walk_top() {
        let here = level(true, 30, 2);
        assert!(is_top(here, here));
        assert!(is_top(here, level(false, 29, 1)));
        assert!(is_top(here, level(false, 30, 2)));
        assert!(!is_top(here, level(true, 30, 1)));
        assert!(!is_top(here, level(true, 31, 2)));
    }

    #[test]
    fn a_removed_leak_is_forgotten_and_a_present_one_kept() {
        let gone = PathBuf::from("/nonexistent/boneli-sys/forget-removed-cgroup");
        let here = PathBuf::from("/");
        // ENOTDIR, not ENOENT: it cannot be looked at, so it stays listed.
        let unknown = PathBuf::from("/dev/null/boneli-sys/forget-removed-cgroup");
        record_leak(&gone);
        record_leak(&here);
        record_leak(&unknown);
        assert!(
            !forget_removed_cgroup(&unknown),
            "a failed look is not gone"
        );
        assert!(leaked_cgroups().contains(&unknown));
        assert!(forget_removed_cgroup(&gone));
        assert!(!leaked_cgroups().contains(&gone));
        assert!(!forget_removed_cgroup(&gone), "listed once");
        assert!(!forget_removed_cgroup(&here), "it is still there");
        assert!(leaked_cgroups().contains(&here));
        LEAKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|p| *p != here && *p != unknown);
    }

    #[test]
    fn ancestor_io_limit_names_the_remedy() {
        let text = Error::AncestorIoLimit {
            path: PathBuf::from("/cg/a"),
            line: "8:0 rbps=1 wbps=max riops=max wiops=max".to_string(),
        }
        .to_string();
        for part in [
            "/cg/a",
            "8:0 rbps=1 wbps=max riops=max wiops=max",
            "IOReadBandwidthMax=",
            "IOWriteBandwidthMax=",
            "IOReadIOPSMax=",
            "IOWriteIOPSMax=",
        ] {
            assert!(text.contains(part), "{part:?} missing in {text}");
        }
    }

    #[test]
    fn unchecked_ancestors_say_where() {
        let text = Error::IoLimitUnknown {
            path: PathBuf::from("/cg/a"),
            error: Box::new(Error::CgroupFile {
                file: IO_MAX,
                errno: libc::EACCES,
            }),
        }
        .to_string();
        for part in ["/cg/a", "io.max", "Permission denied"] {
            assert!(text.contains(part), "{part:?} missing in {text}");
        }
        let text = Error::PartialCgroupMount {
            path: PathBuf::from("/elsewhere/cg"),
            root: "/top/sub".to_string(),
        }
        .to_string();
        for part in ["/elsewhere/cg", "/top/sub", "/sys/fs/cgroup"] {
            assert!(text.contains(part), "{part:?} missing in {text}");
        }
    }

    #[test]
    fn io_limit_paths() {
        for (path, levels, want) in [
            ("/cg/a/b", 0, "/cg/a/b"),
            ("/cg/a/b", 1, "/cg/a"),
            ("/cg/a/b", 3, "/"),
            ("/cg/a/b/", 1, "/cg/a"),
            // Not plain, or not deep enough: `..` as the walk takes it.
            ("/cg/a/b", 4, "/cg/a/b/../../../.."),
            ("a", 0, "a"),
            ("a", 1, "a/.."),
            ("/cg/a/..", 1, "/cg/a/../.."),
            (".", 1, "./.."),
        ] {
            let above = path_above(Path::new(path), levels);
            assert_eq!(above.as_os_str(), want, "{path} {levels}");
        }
    }

    #[test]
    #[ignore = "host: cgroup v2 at /sys/fs/cgroup"]
    fn io_limit_walk_stops_at_the_root() {
        // The root of the hierarchy has no io.max and its `..` is not on
        // cgroup2: accepted, and the walk ends.
        let root = Path::new("/sys/fs/cgroup");
        let dir = open_dir_path(root).expect("open the root");
        assert!(dir.io_max().expect("read io.max").is_none());
        let up = dir.up().expect("the root's ..");
        assert!(!up.id().expect("id").cgroup2);
        let mountinfo = read_mountinfo().expect("mountinfo");
        check_no_io_limit(&dir, root, &mountinfo).expect("the root has no limit");
        // From a cgroup below it, `..` is the root itself, so the walk
        // passes every level up to it.
        let sub = std::fs::read_dir(root)
            .expect("list the root")
            .filter_map(|e| e.ok())
            .find(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .expect("a cgroup below the root")
            .path();
        let sub = open_dir_path(&sub).expect("open a cgroup below the root");
        assert_eq!(
            sub.up().expect("..").id().expect("id"),
            dir.id().expect("id")
        );
    }

    /// Whether `cgroup.events` says `frozen 1`.
    fn is_frozen(cg: &Cgroup) -> bool {
        let events = read_file(&cg.dir, "cgroup.events").expect("read cgroup.events");
        events.lines().any(|l| l.trim() == "frozen 1")
    }

    /// Waits up to 5 s for `frozen 0` after a thaw, which nothing in the
    /// code under test waits for.
    fn thawed(cg: &Cgroup) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !is_frozen(cg) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// ADR-042 D5: every path out of a freeze thaws the cgroup: a drop, an
    /// explicit thaw, a timeout, a zero bound, a panic while frozen; an
    /// empty cgroup freezes too, and a frozen one is still destroyed.
    #[test]
    #[ignore = "host: cgroup v2 delegation"]
    fn freeze_thaws_on_every_path() {
        let _host = crate::test_guard::host_lock();
        let bound = Duration::from_secs(5);
        let empty = crate::test_guard::sandbox_cgroup("freeze-empty");
        drop(empty.freeze(bound).expect("an empty cgroup freezes"));
        assert!(thawed(&empty), "empty: thawed on drop");
        empty.destroy().expect("destroy");

        let cg = crate::test_guard::sandbox_cgroup("freeze");
        // What a workload with a cgroup2 mount of its own can do to its
        // cgroup's files: the freeze and the thaw still land, through the
        // descriptor `create` held open.
        std::fs::set_permissions(
            cg.path().join("cgroup.freeze"),
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .expect("chmod cgroup.freeze");
        let mut sleeper = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .expect("spawn sleep");
        write_file(&cg.dir, "cgroup.procs", sleeper.id().to_string().as_bytes())
            .expect("move sleep into the cgroup");

        let frozen = cg.freeze(bound).expect("freeze");
        assert!(is_frozen(&cg));
        drop(frozen);
        assert!(thawed(&cg), "thawed on drop");

        let frozen = cg.freeze(bound).expect("freeze");
        frozen.thaw().expect("thaw");
        assert!(thawed(&cg), "thawed by thaw()");

        match cg.freeze_until(Duration::from_millis(200), "frozen never") {
            Err(Error::CgroupFreezeTimeout(t)) => assert_eq!(t, Duration::from_millis(200)),
            other => panic!("{other:?}"),
        }
        assert!(thawed(&cg), "thawed after a timeout");

        assert!(matches!(
            cg.freeze(Duration::ZERO),
            Err(Error::CgroupFreezeTimeout(Duration::ZERO))
        ));
        assert!(!is_frozen(&cg), "nothing written");

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _frozen = cg.freeze(bound).expect("freeze");
            panic!("while frozen");
        }));
        assert!(unwound.is_err());
        assert!(thawed(&cg), "thawed by the unwinding drop");

        // Left frozen on purpose: the kill still ends the sleeper.
        std::mem::forget(cg.freeze(bound).expect("freeze"));
        cg.destroy().expect("a frozen cgroup is destroyed");
        let status = sleeper.wait().expect("reap sleep");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL)
        );
    }

    /// Each OOM count is one line, exactly (ADR-042, D8): anything else
    /// is no count, and so a failed check.
    #[test]
    fn parse_limit_event_forms() {
        let file = "low 0\nhigh 0\nmax 7\noom 1\noom_kill 2\noom_group_kill 0\n";
        assert_eq!(parse_event(file, "max"), Some(7));
        // `oom` is its own key, not a prefix of `oom_kill`.
        assert_eq!(parse_event(file, "oom"), Some(1));
        assert_eq!(parse_event("oom_kill 2\n", "oom"), None);
        assert_eq!(parse_event("low 0\nmax 7\nmax 8\n", "max"), None);
        assert_eq!(parse_event("low 0\nmaximum 7\n", "max"), None);
        // pids.events.local of 7.3.6 (measured).
        assert_eq!(parse_event("max 6\n", "max"), Some(6));
        // memory.events of a cgroup whose page cache filled its 32 MiB
        // limit and was reclaimed, on 7.3.6 (measured): no failure, so no
        // `oom`, however high `max`.
        let reclaimed = "low 0\nhigh 0\nmax 672\noom 0\noom_kill 0\noom_group_kill 0\n";
        assert_eq!(parse_oom_events(reclaimed), Some(0));
        assert_eq!(parse_oom_events(file), Some(1));
        assert_eq!(parse_oom_events("max 7\noom_kill 2\n"), None);
    }

    /// A failed start reads the mount options again (review run 3 of
    /// #317, finding 5): a remount with `pids_localevents` after `create`
    /// turns `pids.events.local` into a count of every refused fork, so
    /// the count is not kept, nor where `create` found it not counted
    /// apart.
    #[test]
    fn a_remount_after_create_is_seen() {
        let line = |options: &str| {
            format!("30 1 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 {options}\n")
        };
        let apart = line("rw,nsdelegate");
        let remounted = format!("{apart}{}", line("rw,nsdelegate,pids_localevents"));
        assert!(still_counted_apart(true, apart.as_bytes()));
        assert!(!still_counted_apart(true, remounted.as_bytes()));
        assert!(!still_counted_apart(false, apart.as_bytes()));
        let dir = std::env::temp_dir().join(format!("bsc-pids-remount-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        std::fs::write(dir.join("pids.events.local"), "max 7\n").expect("write the file");
        let fd = open_dir_path(&dir).expect("open the scratch directory");
        let read = |mountinfo: &str| {
            read_pids_max_hits(&fd, still_counted_apart(true, mountinfo.as_bytes())).expect("read")
        };
        assert_eq!(read(&apart), Some(7));
        assert_eq!(
            read(&remounted),
            None,
            "the file is there, but no longer the pod's own"
        );
        std::fs::remove_dir_all(&dir).expect("remove the scratch directory");
    }

    /// `cpu.stat`'s `nr_throttled`, from a text read on the dev host
    /// (7.3.6), and the forms that are refused.
    #[test]
    fn throttled_periods_are_read() {
        let text = "usage_usec 7772284492\nuser_usec 5809244192\nsystem_usec 1963040299\n\
                    nice_usec 0\ncore_sched.force_idle_usec 0\nnr_periods 0\nnr_throttled 0\n\
                    throttled_usec 0\nnr_bursts 0\nburst_usec 0\n";
        assert_eq!(parse_throttled(text), Some(0));
        assert_eq!(
            parse_throttled(&text.replace("nr_throttled 0", "nr_throttled 41")),
            Some(41)
        );
        assert_eq!(parse_throttled("usage_usec 1\nnr_periods 3\n"), None);
        assert_eq!(parse_throttled("nr_throttled 1\nnr_throttled 2\n"), None);
    }

    #[test]
    fn pids_counted_apart_reads_the_mount() {
        let line = |options: &str| {
            format!("30 1 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 {options}\n")
        };
        assert!(pids_counted_apart(
            line("rw,nsdelegate,memory_recursiveprot").as_bytes()
        ));
        assert!(!pids_counted_apart(
            line("rw,nsdelegate,pids_localevents").as_bytes()
        ));
        assert!(!pids_counted_apart(
            line("rw,pids_localevents,nsdelegate").as_bytes()
        ));
        assert!(pids_counted_apart(line("rw,pids_localeventsx").as_bytes()));
        assert!(!pids_counted_apart(b""));
        // The last mount at the point wins.
        let both = format!("{}{}", line("rw"), line("rw,pids_localevents"));
        // What a read gives: the count only where the mount counts apart
        // and the kernel has the file, opened anew for each read.
        let dir = std::env::temp_dir().join(format!("bsc-pids-local-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        let fd = open_dir_path(&dir).expect("open the scratch directory");
        let read = |mountinfo: &str| {
            read_pids_max_hits(&fd, pids_counted_apart(mountinfo.as_bytes())).expect("read")
        };
        let apart = line("rw,nsdelegate");
        assert_eq!(read(&apart), None, "no such file on this kernel");
        std::fs::write(dir.join("pids.events.local"), "max 3\n").expect("write the file");
        assert_eq!(read(&apart), Some(3));
        std::fs::write(dir.join("pids.events.local"), "max 4\n").expect("write the file");
        assert_eq!(read(&apart), Some(4), "read anew, not from a held file");
        assert_eq!(read(&line("rw,pids_localevents")), None);
        assert_eq!(read(&both), None);
        std::fs::write(dir.join("pids.events.local"), "maximum 4\n").expect("write the file");
        assert!(read_pids_max_hits(&fd, true).is_err(), "a malformed file");
        std::fs::remove_dir_all(&dir).expect("remove the scratch directory");
        assert!(!pids_counted_apart(both.as_bytes()));
        let both = format!("{}{}", line("rw,pids_localevents"), line("rw"));
        assert!(pids_counted_apart(both.as_bytes()));
        assert!(!pids_counted_apart(
            b"30 1 0:26 / /sys/fs/cgroup rw - tmpfs tmpfs rw\n"
        ));
    }

    #[test]
    fn parse_oom_group_kill_forms() {
        let file = |line: &str| format!("low 0\nhigh 0\nmax 7\noom 1\noom_kill 2\n{line}");
        for (line, want) in [
            ("oom_group_kill 0\n", 0),
            ("oom_group_kill 1\n", 1),
            ("oom_group_kill 1", 1),
            ("oom_group_kill 007\n", 7),
            ("oom_group_kill 18446744073709551615\n", u64::MAX),
            ("oom_group_kill 3\noom_group_killed 9\n", 3),
        ] {
            let kills = OomKills {
                processes: 2,
                groups: want,
            };
            assert_eq!(parse_oom_kills(&file(line)), Some(kills), "{line:?}");
        }
        for line in [
            "",
            "oom_group_killer 1\n",
            "oom_group_kill\n",
            "oom_group_kill \n",
            "oom_group_kill 1\noom_group_kill 1\n",
            "oom_group_kill 1\n oom_group_kill 1\n",
            "oom_group_kill +1\n",
            "oom_group_kill -1\n",
            "oom_group_kill  1\n",
            "oom_group_kill\t1\n",
            " oom_group_kill 1\n",
            "oom_group_kill 1 \n",
            "oom_group_kill 1 2\n",
            "oom_group_kill 1\r\n",
            "oom_group_kill 0x1\n",
            "oom_group_kill max\n",
            "oom_group_kill \u{661}\n",
            "oom_group_kill 18446744073709551616\n",
            "oom_group_kill 000000000000000000001\n",
            "OOM_GROUP_KILL 1\n",
        ] {
            assert_eq!(parse_oom_kills(&file(line)), None, "{line:?}");
            // The same for the processes.
            let other = line.replace("oom_group_kill", "oom_kill");
            let text = format!("oom 1\noom_group_kill 1\n{other}");
            assert_eq!(parse_oom_kills(&text), None, "{text:?}");
        }
        assert_eq!(parse_oom_kills(""), None);
        assert_eq!(parse_oom_kills("oom_group_kill 1\n"), None);
        assert_eq!(parse_oom_kills("oom_kill 1\n"), None);
    }

    /// The test seam: the keeper reports the errno and stops reading.
    #[test]
    #[ignore = "host: cgroup v2 delegation"]
    fn failed_stats_keeper_seam() {
        let _host = crate::test_guard::host_lock();
        let cg = crate::test_guard::sandbox_cgroup("keeper-seam");
        assert_eq!(cg.stats_keeper().failed, None);
        cg.fail_stats_keeper(libc::EIO);
        assert_eq!(cg.stats_keeper().failed, Some(libc::EIO));
        let reads = cg.stats_keeper().reads;
        std::thread::sleep(crate::STATS_KEEPER_PERIOD * 5);
        assert_eq!(cg.stats_keeper().reads, reads, "no read after the failure");
        cg.destroy().expect("destroy");
    }

    #[test]
    #[ignore = "host: cgroup v2 delegation (cpu)"]
    fn teardown_continues_after_a_failed_lift() {
        // A lift that fails (here cpu.max cannot be opened for writing)
        // must not skip the wait or the removal; its error is still
        // returned.
        let _host = crate::test_guard::host_lock();
        let cg = crate::test_guard::sandbox_cgroup("lift-fails");
        let path = cg.path().to_path_buf();
        std::fs::set_permissions(
            path.join("cpu.max"),
            std::os::unix::fs::PermissionsExt::from_mode(0o444),
        )
        .expect("chmod cpu.max");
        let result = cg.destroy();
        let exists = path.exists();
        let _ = std::fs::remove_dir(&path);
        match result {
            Err(Error::CgroupTeardown {
                path: p,
                removed: true,
                errors,
            }) => {
                assert_eq!(p, path);
                assert!(
                    matches!(
                        errors.as_slice(),
                        [Error::CgroupFile {
                            file: "cpu.max",
                            errno: libc::EACCES
                        }]
                    ),
                    "{errors:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(!exists, "{} left behind", path.display());
        assert!(!leaked_cgroups().contains(&path));
    }

    #[test]
    #[ignore = "host: cgroup v2 delegation (cpu)"]
    fn cpu_lift_precedes_the_wait() {
        // The CPU quota holds killed tasks back, so destroy lifts it before
        // it waits for them (#151). Errors are collected in the order of
        // the steps, so both steps are made to fail: cpu.max by a period
        // the kernel refuses, the wait by a cgroup.events descriptor that
        // cannot be read. No time is involved.
        let _host = crate::test_guard::host_lock();
        let mut cg = crate::test_guard::sandbox_cgroup("lift-order");
        cg.cpu_period_us = 0;
        cg.events = Some(
            std::fs::File::options()
                .write(true)
                .open("/dev/null")
                .expect("open /dev/null write-only")
                .into(),
        );
        let path = cg.path().to_path_buf();
        let result = cg.destroy();
        let _ = std::fs::remove_dir(&path);
        match result {
            Err(Error::CgroupTeardown {
                path: p,
                removed: true,
                errors,
            }) => {
                assert_eq!(p, path);
                assert!(
                    matches!(
                        errors.as_slice(),
                        [
                            Error::CgroupFile {
                                file: "cpu.max",
                                errno: libc::EINVAL
                            },
                            Error::CgroupFile {
                                file: "cgroup.events",
                                errno: libc::EBADF
                            }
                        ]
                    ),
                    "{errors:?}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    #[ignore = "host: cgroup v2 delegation"]
    fn failed_kill_keeps_limits() {
        // Review round 3 of PR 3: when cgroup.kill cannot be written, the
        // limits must stay (a surviving workload keeps running inside
        // them), there is no 10 s wait, and the removal is still tried.
        // The kill failure is injected through a descriptor that cannot be
        // written; a host-made sub-cgroup keeps the cgroup in place so its
        // cpu.max can be read afterwards.
        let _host = crate::test_guard::host_lock();
        let mut cg = crate::test_guard::sandbox_cgroup("failed-kill");
        let path = cg.path().to_path_buf();
        std::fs::write(path.join("cgroup.max.descendants"), "1").expect("raise from the host");
        std::fs::write(path.join("cgroup.max.depth"), "1").expect("raise from the host");
        std::fs::create_dir(path.join("sub")).expect("a sub-cgroup");
        cg.kill = Some(
            std::fs::File::open("/dev/null")
                .expect("open /dev/null read-only")
                .into(),
        );
        let start = Instant::now();
        let result = cg.destroy();
        let took = start.elapsed();
        let cpu = std::fs::read_to_string(path.join("cpu.max")).unwrap_or_default();
        let leaked = leaked_cgroups();
        let _ = std::fs::remove_dir(path.join("sub"));
        let _ = std::fs::remove_dir(&path);
        match result {
            Err(Error::CgroupTeardown {
                path: p,
                removed: false,
                errors,
            }) => {
                assert_eq!(p, path);
                assert!(
                    matches!(
                        errors.as_slice(),
                        [
                            Error::CgroupFile {
                                file: "cgroup.kill",
                                errno: libc::EBADF
                            },
                            Error::Sys {
                                call: "unlinkat(cgroup)",
                                errno: libc::EBUSY
                            }
                        ]
                    ),
                    "{errors:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(cpu.trim(), "100000 100000", "the CPU limit was lifted");
        assert!(took < Duration::from_secs(1), "waited {took:?}");
        assert!(leaked.contains(&path), "{leaked:?}");
    }

    #[test]
    #[ignore = "host: cgroup v2 delegation"]
    fn parent_requires_nsdelegate() {
        // Parent::open and vacate_and_delegate check nsdelegate themselves,
        // before touching anything, whether or not the caller ran the probe.
        let _host = crate::test_guard::host_lock();
        let parent = crate::test_guard::cgroup_parent().path().to_path_buf();
        let real = read_mountinfo().expect("mountinfo");
        let without: &[u8] =
            b"30 1 0:26 / /sys/fs/cgroup rw,relatime - cgroup2 cgroup2 rw,memory_recursiveprot\n";
        assert!(Parent::open_checked(&parent, &real).is_ok());
        assert!(
            matches!(
                Parent::open_checked(&parent, without),
                Err(Error::NsdelegateMissing(o)) if o == "rw,memory_recursiveprot"
            ),
            "open without nsdelegate"
        );
        let sub = parent.join(format!("nsdel-{}", std::process::id()));
        std::fs::create_dir(&sub).expect("a sub-cgroup");
        let refused = Parent::vacate_checked(&sub, without);
        let leaf_made = sub.join("leaf").exists();
        let _ = std::fs::remove_dir(sub.join("leaf"));
        let _ = std::fs::remove_dir(&sub);
        assert!(
            matches!(refused, Err(Error::NsdelegateMissing(_))),
            "{refused:?}"
        );
        assert!(!leaf_made, "vacate changed the cgroup before the check");
    }

    #[test]
    fn limits_validation() {
        let page = page_size();
        let with = |f: &dyn Fn(&mut Limits)| {
            let mut l = base();
            f(&mut l);
            l.validate()
        };
        assert!(base().validate().is_ok());
        assert!(matches!(
            with(&|l| l.memory_max = page - 1),
            Err(Error::InvalidLimits(_))
        ));
        assert!(with(&|l| l.memory_max = page).is_ok());
        assert!(matches!(
            with(&|l| l.pids_max = 0),
            Err(Error::InvalidLimits(_))
        ));
        assert!(with(&|l| l.pids_max = 1).is_ok());
        assert!(matches!(
            with(&|l| l.cpu = cpu(999, 100_000)),
            Err(Error::InvalidLimits(_))
        ));
        assert!(with(&|l| l.cpu = cpu(1000, 100_000)).is_ok());
        assert!(matches!(
            with(&|l| l.cpu = cpu(1000, 999)),
            Err(Error::InvalidLimits(_))
        ));
        assert!(with(&|l| l.cpu = cpu(1000, 1000)).is_ok());
        assert!(with(&|l| l.cpu = cpu(1000, 1_000_000)).is_ok());
        assert!(matches!(
            with(&|l| l.cpu = cpu(1000, 1_000_001)),
            Err(Error::InvalidLimits(_))
        ));
        assert!(with(&|l| l.memory_swap_max = 0).is_ok());
    }

    #[test]
    fn limit_files_render() {
        assert_eq!(render_number(33_554_432), "33554432");
        assert_eq!(render_cpu(&cpu(50_000, 100_000)), "50000 100000");
        // The kernel rounds memory limits down to a page.
        let page = page_size();
        assert_eq!(memory_read_back(page + 1, page), page);
        assert_eq!(memory_read_back(33_554_433, 4096), 33_554_432);
        assert_eq!(memory_read_back(0, 4096), 0);
    }

    /// [`while_busy`] on a fake clock that only a pause and each attempt
    /// (`cost`) advance; `results` is one errno and file per attempt, the
    /// last one for every later attempt too. Returns the result, the
    /// attempts and the pauses.
    fn busy(
        results: &[std::result::Result<(), (&'static str, i32)>],
        cost: Duration,
    ) -> (Result<()>, usize, Vec<Duration>) {
        let now = std::cell::Cell::new(Duration::ZERO);
        let mut attempts = 0;
        let mut pauses = Vec::new();
        let result = while_busy(
            || {
                let r = results[attempts.min(results.len() - 1)];
                attempts += 1;
                assert!(attempts <= 5000, "the retry does not end");
                now.set(now.get() + cost);
                r.map_err(|(file, errno)| Error::CgroupFile { file, errno })
            },
            || now.get(),
            |d| {
                pauses.push(d);
                now.set(now.get() + d);
            },
        );
        (result, attempts, pauses)
    }

    #[test]
    fn vacate_retry_is_bounded() {
        let ebusy = Err((SUBTREE_CONTROL, libc::EBUSY));
        let free = Duration::ZERO;
        let is = |r: &Result<()>, f: &str, e: i32| matches!(r, Err(Error::CgroupFile { file, errno }) if *file == f && *errno == e);
        // At once, and after some refusals: one pause each.
        assert!(matches!(busy(&[Ok(())], free), (Ok(()), 1, p) if p.is_empty()));
        for n in [1, 3, 4, 999, 1000] {
            let mut script = vec![ebusy; n];
            script.push(Ok(()));
            let (r, attempts, pauses) = busy(&script, free);
            assert!(r.is_ok(), "{n}: {r:?}");
            assert_eq!(attempts, n + 1);
            assert_eq!(pauses, vec![Duration::from_millis(1); n]);
        }
        // Busy for good: an attempt every millisecond through the bound,
        // the last one at it, and its own error.
        let (r, attempts, pauses) = busy(&[ebusy], free);
        assert!(is(&r, SUBTREE_CONTROL, libc::EBUSY), "{r:?}");
        assert_eq!((attempts, pauses.len()), (1001, 1000));
        // The bound is of time, not of attempts.
        let (r, attempts, _) = busy(&[ebusy], Duration::from_millis(9));
        assert!(is(&r, SUBTREE_CONTROL, libc::EBUSY), "{r:?}");
        assert_eq!(attempts, 101);
        let (r, attempts, pauses) = busy(&[ebusy], Duration::from_secs(1));
        assert!(is(&r, SUBTREE_CONTROL, libc::EBUSY), "{r:?}");
        assert_eq!((attempts, pauses.len()), (1, 0));
        // Anything else is the result at once, also after a refusal.
        for other in [
            (SUBTREE_CONTROL, libc::EACCES),
            (SUBTREE_CONTROL, libc::ENOENT),
            ("cgroup.procs", libc::EBUSY),
            ("cgroup.procs", libc::EACCES),
        ] {
            let (r, attempts, _) = busy(&[Err(other), Ok(())], free);
            assert!(is(&r, other.0, other.1), "{r:?}");
            assert_eq!(attempts, 1);
            let (r, attempts, _) = busy(&[ebusy, Err(other), Ok(())], free);
            assert!(is(&r, other.0, other.1), "{r:?}");
            assert_eq!(attempts, 2);
        }
    }

    #[test]
    fn cgroup_name_forms() {
        for ok in ["a", "sandbox-1", "A_b-9", &"x".repeat(255)] {
            assert!(check_name(ok).is_ok(), "{ok:?}");
        }
        // Every interface file of cgroupfs has a '.', so a name without
        // one can never collide with a file or be '.' or '..'.
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "memory.max",
            "a\0b",
            "a b",
            "a\nb",
            "ä",
            &"x".repeat(256),
        ] {
            assert!(
                matches!(check_name(bad), Err(Error::InvalidCgroupName(_))),
                "{bad:?}"
            );
        }
    }

    /// The kernel's `mangle` for mountinfo: space, tab, newline and
    /// backslash as `\ooo`.
    fn mangle(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &b in bytes {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\\') {
                out.extend_from_slice(format!("\\{b:03o}").as_bytes());
            } else {
                out.push(b);
            }
        }
        out
    }

    const MOUNTINFO: &[u8] = b"\
22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw
25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 25 0:43 /home /home rw,relatime shared:2 - btrfs /dev/mapper/luks\\040disk\\134x rw,seclabel
41 25 0:44 / /tmp rw,nosuid,nodev shared:3 master:1 - tmpfs tmpfs rw,size=1g
42 25 0:45 / /weird\\040mount rw - btrfs /dev/vdb rw
43 25 0:46 / /not-utf8-\xff rw - tmpfs tmpfs rw
";

    #[test]
    fn mountinfo_parses() {
        // Decoding: exact for the escapes the kernel writes.
        assert_eq!(
            unescape(b"/dev/mapper/luks\\040disk\\134x"),
            b"/dev/mapper/luks disk\\x"
        );
        assert_eq!(unescape(b"a\\011b\\012c"), b"a\tb\nc");
        // Anything that is not a three-digit octal escape stays as it is.
        assert_eq!(unescape(b"a\\9b\\04"), b"a\\9b\\04");
        // decode(encode(x)) = x for every byte 0x01-0xff, alone and in a run.
        let all: Vec<u8> = (1..=255u8).collect();
        assert_eq!(unescape(&mangle(&all)), all);
        for b in 1..=255u8 {
            assert_eq!(unescape(&mangle(&[b])), [b], "byte {b:#x}");
        }

        let entries = parse_mountinfo(MOUNTINFO);
        assert_eq!(entries.len(), 6, "a mount path need not be UTF-8");
        let at = |point: &[u8]| {
            entries
                .iter()
                .find(|e| e.mount_point == point)
                .unwrap_or_else(|| panic!("no {}", String::from_utf8_lossy(point)))
        };
        assert_eq!(at(b"/home").fstype, b"btrfs");
        assert_eq!(at(b"/home").mount_id, 40);
        assert_eq!(at(b"/home").root, b"/home");
        assert_eq!(at(b"/tmp").root, b"/");
        assert_eq!(at(b"/home").super_options, b"rw,seclabel");
        assert_eq!(at(b"/tmp").fstype, b"tmpfs", "optional fields skipped");
        assert_eq!(at(b"/weird mount").fstype, b"btrfs");
        assert_eq!(at(b"/not-utf8-\xff").super_options, b"rw");
        // A line without the dash, without anything after it or without a
        // mount id is skipped.
        for line in [
            b"1 2 3:4 / /x rw tmpfs tmpfs rw".as_slice(),
            b"x 2 3:4 / /x rw - tmpfs tmpfs rw",
            b"1 2 3:4 / /x rw -",
        ] {
            assert_eq!(parse_mountinfo(line), [], "{line:?}");
        }
    }

    #[test]
    fn cgroup2_nsdelegate_detected() {
        let with: &[u8] = b"30 1 0:26 / /sys/fs/cgroup rw,nosuid,relatime shared:4 - cgroup2 cgroup2 rw,seclabel,nsdelegate,memory_recursiveprot\n";
        assert_eq!(cgroup2_nsdelegate(with), Ok(()));
        let without: &[u8] = b"30 1 0:26 / /sys/fs/cgroup rw,relatime shared:4 - cgroup2 cgroup2 rw,seclabel,memory_recursiveprot\n";
        assert_eq!(
            cgroup2_nsdelegate(without),
            Err("rw,seclabel,memory_recursiveprot".to_string())
        );
        // A longer option that starts with the name is not the option.
        assert!(
            cgroup2_nsdelegate(b"30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegatex\n")
                .is_err()
        );
        // The last mount on the point wins: a later one without nsdelegate
        // hides the earlier one.
        let mut both = with.to_vec();
        both.extend_from_slice(b"31 30 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n");
        assert!(cgroup2_nsdelegate(&both).is_err());
        // Not cgroup2, or nothing at the point.
        assert!(
            cgroup2_nsdelegate(b"30 1 0:26 / /sys/fs/cgroup rw - tmpfs tmpfs rw,nsdelegate\n")
                .is_err()
        );
        assert!(cgroup2_nsdelegate(b"30 1 0:26 / /sys rw - sysfs sysfs rw\n").is_err());
        // The option among the per-mount options does not count.
        assert!(
            cgroup2_nsdelegate(b"30 1 0:26 / /sys/fs/cgroup rw,nsdelegate - cgroup2 cgroup2 rw\n")
                .is_err()
        );
    }

    /// `holds` lists the directory in the calling thread's descriptor
    /// table (#257). The descriptor sits at a number the leader's table
    /// does not have, so a listing through `/proc/self` finds nothing to
    /// list there and fails.
    #[test]
    fn holds_reads_its_own_table() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("bsc-holds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).expect("create the scratch directory");
        let ino = std::fs::metadata(dir.join("sub")).expect("stat sub").ino();
        let path =
            std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).expect("no NUL in the path");
        let (number, found, missing, leader) = crate::test_guard::on_private_table(|| {
            // O_PATH as `up` opens it: such a descriptor cannot be listed
            // through itself.
            // SAFETY: the path is NUL-terminated.
            let low = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            assert!(low >= 0, "open: {}", std::io::Error::last_os_error());
            // The highest number the soft limit allows, at most 1023: the
            // leader's table fills from the bottom, so it is the one least
            // likely to be open there too, and it does not grow this
            // table's copy past 1,024 entries on a host with a high limit.
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: getrlimit writes one rlimit into the struct given.
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
            assert_eq!(rc, 0, "getrlimit: {}", std::io::Error::last_os_error());
            let target = RawFd::try_from(limit.rlim_cur.min(1024)).unwrap_or(1024) - 1;
            assert!(
                target > low,
                "no free descriptor number above {low} below the soft limit {}",
                limit.rlim_cur
            );
            // SAFETY: fcntl duplicates a descriptor of this thread's table
            // to the lowest free number from target up.
            let high = unsafe { libc::fcntl(low, libc::F_DUPFD_CLOEXEC, target) };
            assert!(
                high == target,
                "F_DUPFD_CLOEXEC to {target} under the soft limit {} gave {high}: {}",
                limit.rlim_cur,
                std::io::Error::last_os_error()
            );
            // SAFETY: low is this thread's own descriptor, closed once.
            unsafe { libc::close(low) };
            // SAFETY: fcntl returned a new descriptor that nothing else owns.
            let fd = unsafe { OwnedFd::from_raw_fd(high) };
            let leader = std::fs::read_link(format!("/proc/self/fd/{high}")).is_err();
            (high, fd.holds(ino), fd.holds(ino + 1_000_000), leader)
        });
        std::fs::remove_dir_all(&dir).expect("remove the scratch directory");
        // Without this the test could pass on a leader table that happens
        // to hold the same directory at the same number.
        assert!(leader, "the leader's table holds descriptor {number}");
        assert!(matches!(found, Ok(true)), "{found:?}");
        assert!(matches!(missing, Ok(false)), "{missing:?}");
    }
}
