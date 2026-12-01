//! cgroups v2 (ADR-007, D8).
//!
//! A sandbox runs in a cgroup of its own under a delegated parent, with a
//! memory, swap, task, CPU and IO limit that are all written and read back
//! before any process enters; `spawn` then places the child there at the
//! clone (`CLONE_INTO_CGROUP`). The parent and every sandbox cgroup are
//! opened once, and every file is reached relative to those descriptors
//! (`openat`, `mkdirat`, `unlinkat`), so no path is checked and then used
//! by name (ADR-007, D8).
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

/// How often `vacate_and_delegate` retries enabling the controllers after
/// a process forked into the cgroup between the moves and the write
/// (EBUSY, the no-internal-process rule).
const VACATE_RETRIES: usize = 3;

/// Hang bound of `destroy`'s wait for an empty cgroup after `cgroup.kill`:
/// the kill is synchronous in the kernel and exits take milliseconds.
const KILL_BOUND: Duration = Duration::from_secs(10);

/// The file [`Cgroup::oom_kills`] reads.
const MEMORY_EVENTS: &str = "memory.events";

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

/// A device number, `major:minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceNumber {
    /// The major number.
    pub major: u32,
    /// The minor number.
    pub minor: u32,
}

/// `cpu.max`: `quota_us` of CPU time per `period_us`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuMax {
    /// At least 1000 µs.
    pub quota_us: u64,
    /// 1000 to 1,000,000 µs.
    pub period_us: u64,
}

/// One line of `io.max`: the limits of one whole disk. `None` is `max`
/// (unlimited); at least one field is set, and none is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoMax {
    /// The disk (not a partition: the kernel throttles per disk and gives
    /// ENODEV for a partition, measured); see [`block_device_of`].
    pub dev: DeviceNumber,
    /// Read bytes per second.
    pub rbps: Option<u64>,
    /// Written bytes per second.
    pub wbps: Option<u64>,
    /// Read operations per second.
    pub riops: Option<u64>,
    /// Write operations per second.
    pub wiops: Option<u64>,
}

/// The IO limits of a sandbox: at most one [`IoMax`] per device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoLimits(Vec<IoMax>);

impl IoLimits {
    /// No IO limit, said explicitly: a sandbox whose files live on tmpfs has
    /// no block device to limit (#8 decides when a limit is required).
    pub fn none() -> IoLimits {
        IoLimits(Vec::new())
    }

    /// Limits for these devices: no device twice, every entry sets a field,
    /// and no field is zero (the kernel answers ERANGE, measured).
    pub fn new(entries: Vec<IoMax>) -> Result<IoLimits> {
        for (i, e) in entries.iter().enumerate() {
            let fields = [e.rbps, e.wbps, e.riops, e.wiops];
            if fields.iter().all(Option::is_none) {
                return Err(Error::InvalidLimits(
                    "an io.max entry sets no field; leave the device out instead",
                ));
            }
            if fields.contains(&Some(0)) {
                return Err(Error::InvalidLimits(
                    "an io.max field is 0, which the kernel refuses (ERANGE)",
                ));
            }
            if entries[..i].iter().any(|o| o.dev == e.dev) {
                return Err(Error::InvalidLimits("an io.max device appears twice"));
            }
        }
        Ok(IoLimits(entries))
    }

    /// The entries.
    pub fn entries(&self) -> &[IoMax] {
        &self.0
    }
}

/// The limits of a sandbox's cgroup. No `Default`: the caller (#8) sizes
/// every one, and a sandbox never runs without all of them.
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
    /// `io.max`.
    pub io: IoLimits,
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

/// One `io.max` line with every field, unset ones as `max`, in the order
/// the kernel prints them; a write sets all four, so no earlier value of
/// the device survives (the kernel merges a partial line with the old one,
/// measured).
pub(crate) fn render_io(io: &IoMax) -> String {
    let f = |v: Option<u64>| v.map_or_else(|| "max".to_string(), |n| n.to_string());
    format!(
        "{}:{} rbps={} wbps={} riops={} wiops={}",
        io.dev.major,
        io.dev.minor,
        f(io.rbps),
        f(io.wbps),
        f(io.riops),
        f(io.wiops)
    )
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
// The parent.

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
    /// [`Error::ControllerMissing`]: no sandbox runs without a limit.
    pub fn open(path: &Path) -> Result<Parent> {
        Parent::open_checked(path, &read_mountinfo()?)
    }

    /// [`Parent::open`] against this mountinfo text.
    pub(crate) fn open_checked(path: &Path, mountinfo: &[u8]) -> Result<Parent> {
        check_nsdelegate(mountinfo)?;
        let dir = open_dir_path(path)?;
        check_cgroup2(&dir, path)?;
        check_controllers(&dir, "cgroup.subtree_control")?;
        Ok(Parent {
            dir,
            path: path.to_path_buf(),
        })
    }

    /// Makes the delegated cgroup `path` a parent: moves every process of
    /// its `cgroup.procs` into `path/leaf` (created if missing), then
    /// enables the four controllers for its children, which the kernel
    /// allows only in a cgroup without processes (the no-internal-process
    /// rule). A process forked into `path` between the moves and the write
    /// makes the write fail with EBUSY; the moves are retried up to 3 times.
    ///
    /// A production runner calls this once, in its own `Delegate=yes`
    /// service; the test harness only with `BONELI_SYS_TEST_CGROUP=self`,
    /// so a terminal's cgroup is never reorganized.
    pub fn vacate_and_delegate(path: &Path) -> Result<Parent> {
        Parent::vacate_checked(path, &read_mountinfo()?)
    }

    /// [`Parent::vacate_and_delegate`] against this mountinfo text; the
    /// check comes before anything is moved.
    pub(crate) fn vacate_checked(path: &Path, mountinfo: &[u8]) -> Result<Parent> {
        check_nsdelegate(mountinfo)?;
        let dir = open_dir_path(path)?;
        check_cgroup2(&dir, path)?;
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
        let mut attempt = 0;
        loop {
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
            match write_file(&dir, "cgroup.subtree_control", control.as_bytes()) {
                Ok(()) => break,
                Err(Error::CgroupFile {
                    errno: libc::EBUSY, ..
                }) if attempt < VACATE_RETRIES => attempt += 1,
                Err(e) => return Err(e),
            }
        }
        check_controllers(&dir, "cgroup.subtree_control")?;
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
    /// The devices with an `io.max` line, lifted again at the kill.
    io_devices: Vec<DeviceNumber>,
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

impl Cgroup {
    /// Creates the cgroup `name` under `parent` and writes every limit,
    /// then reads each back (memory rounded down to a page) before any
    /// process can enter: `memory.oom.group` 1, `memory.swap.max`,
    /// `memory.max`, `pids.max`, `cpu.max`, one `io.max` line per device,
    /// and `cgroup.max.descendants` and `cgroup.max.depth` 0.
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
            // Filled by write_limits as each io.max line is accepted, so
            // teardown never rewrites a line the kernel refused.
            io_devices: Vec::new(),
            cpu_period_us: limits.cpu.period_us,
            kill: None,
            events: None,
            freeze: None,
            memory_events: None,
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
        // Last, so that a failure drops `cg` and removes the directory.
        cg.keeper = Some(StatsKeeper::start(&cg.dir)?);
        Ok(cg)
    }

    fn write_limits(&mut self, l: &Limits) -> Result<()> {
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
        write_file(&self.dir, "cpu.max", render_cpu(&l.cpu).as_bytes())?;
        for io in l.io.entries() {
            write_file(&self.dir, "io.max", render_io(io).as_bytes())?;
            // Only a line the kernel accepted is lifted again at the kill.
            self.io_devices.push(io.dev);
        }
        Ok(())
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
        let mut want: Vec<String> = l.io.entries().iter().map(render_io).collect();
        want.sort();
        let text = read_file(&self.dir, "io.max")?;
        let mut found: Vec<&str> = text.lines().collect();
        found.sort_unstable();
        if found != want {
            return Err(Error::CgroupReadBack {
                file: "io.max",
                expected: want.join("; "),
                found: found.join("; "),
            });
        }
        Ok(())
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

    /// Kills every process in the cgroup (`cgroup.kill`), lifts the IO and
    /// CPU limits so that killed tasks are not held back while they exit
    /// (a task waiting for throttled IO cannot die before its queued bios
    /// drain, review of PR 3), waits until the cgroup is empty
    /// (`populated 0` in `cgroup.events`, at most 10 s), and removes it.
    /// A killed child that was not reaped yet does not keep it populated
    /// (measured); its [`crate::Child`] still reaps it.
    ///
    /// The kill goes through the `cgroup.kill` descriptor `create` held
    /// open, so the workload cannot block it by changing the file's mode.
    /// The statistics keeper is stopped and joined right after a
    /// successful kill (ADR-007, D8), and on a drop otherwise.
    /// The limits are lifted only after the kill succeeded; if it failed,
    /// they stay, there is no wait (nothing would empty the cgroup), and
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
                // Killed: no task returns to user space, so none can start
                // new IO or use the CPU it gets now; what is left is in the
                // kernel. Only now are the limits lifted. Nothing in the
                // cgroup dirties pages any more either, so its keeper stops
                // first, before the lift, the wait and the removal; after a
                // failed kill it runs on until the drop (ADR-007, D8).
                if let Some(k) = &self.keeper {
                    k.stop();
                }
                self.lift_throttles(&mut errors);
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

    /// Lifts every limit that can hold back a killed task: each accepted
    /// `io.max` line and the CPU quota. Best effort: every lift is tried,
    /// and each failure is added to `errors`.
    fn lift_throttles(&self, errors: &mut Vec<Error>) {
        for d in &self.io_devices {
            let line = format!(
                "{}:{} rbps=max wbps=max riops=max wiops=max",
                d.major, d.minor
            );
            if let Err(e) = write_file(&self.dir, "io.max", line.as_bytes()) {
                errors.push(e);
            }
        }
        let cpu = format!("max {}", self.cpu_period_us);
        if let Err(e) = write_file(&self.dir, "cpu.max", cpu.as_bytes()) {
            errors.push(e);
        }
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
            io_devices: Vec::new(),
            cpu_period_us: 100_000,
            kill: None,
            events: None,
            freeze: None,
            memory_events: None,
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
// Which disk a path lives on.

/// One line of `/proc/self/mountinfo`, the fields used here.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MountEntry {
    pub mount_id: u64,
    pub mount_point: Vec<u8>,
    pub fstype: Vec<u8>,
    pub source: Vec<u8>,
    pub super_options: Vec<u8>,
}

/// Decodes the kernel's `\ooo` escapes of mountinfo (space `\040`, tab
/// `\011`, newline `\012`, backslash `\134`); anything else stays as it is.
pub(crate) fn unescape(field: &[u8]) -> Vec<u8> {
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
pub(crate) fn parse_mountinfo(text: &[u8]) -> Vec<MountEntry> {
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
        let (Some(id), Some(point), Some(fstype), Some(source)) = (
            id,
            fields.get(4),
            fields.get(dash + 1),
            fields.get(dash + 2),
        ) else {
            continue;
        };
        out.push(MountEntry {
            mount_id: id,
            mount_point: unescape(point),
            fstype: unescape(fstype),
            source: unescape(source),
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

/// What [`resolve_device`] asks the host, so the mapping is testable on
/// fixture text.
pub(crate) trait BlockLookup {
    /// Whether `/sys/dev/block/<d>` exists.
    fn is_block(&self, d: DeviceNumber) -> bool;
    /// The whole disk of a block device: itself, or for a partition its
    /// parent's number.
    fn disk_of(&self, d: DeviceNumber) -> Option<DeviceNumber>;
    /// The device number of a block device node at an absolute path.
    fn node(&self, source: &[u8]) -> Option<DeviceNumber>;
    /// How many devices the btrfs file system of the path spans
    /// (`BTRFS_IOC_FS_INFO` `num_devices`); `None` if that cannot be read.
    fn btrfs_devices(&self) -> Option<u64>;
}

/// Why [`resolve_device`] found no disk to limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unresolved {
    /// No block device holds the file system (tmpfs, overlay), or the
    /// mount was not found.
    NoDevice,
    /// The file system spans this many devices (0: the count could not be
    /// read); one `io.max` line would limit only one of them.
    MultiDevice(u64),
}

/// The disk behind a file with `st_dev` on the mount `mount_id`: `st_dev`
/// itself if it is a block device, else (an anonymous device, as btrfs
/// gives) the mount's source node from mountinfo; either mapped from a
/// partition to its disk. A btrfs file system that spans more than one
/// device fails closed: its mountinfo source names one member only, and a
/// limit on it would leave writes to the others unthrottled.
pub(crate) fn resolve_device(
    st_dev: DeviceNumber,
    mount_id: u64,
    mountinfo: &[u8],
    sys: &dyn BlockLookup,
) -> std::result::Result<DeviceNumber, Unresolved> {
    let entries = parse_mountinfo(mountinfo);
    let entry = entries
        .iter()
        .find(|e| e.mount_id == mount_id)
        .ok_or(Unresolved::NoDevice)?;
    if entry.fstype == b"btrfs" {
        match sys.btrfs_devices() {
            Some(1) => {}
            Some(n) => return Err(Unresolved::MultiDevice(n)),
            None => return Err(Unresolved::MultiDevice(0)),
        }
    }
    if sys.is_block(st_dev) {
        return sys.disk_of(st_dev).ok_or(Unresolved::NoDevice);
    }
    if entry.source.first() != Some(&b'/') {
        return Err(Unresolved::NoDevice);
    }
    let node = sys.node(&entry.source).ok_or(Unresolved::NoDevice)?;
    if !sys.is_block(node) {
        return Err(Unresolved::NoDevice);
    }
    sys.disk_of(node).ok_or(Unresolved::NoDevice)
}

/// The host's sysfs and `/dev`, for the file at `path`.
struct HostBlocks<'a> {
    path: &'a CStr,
}

/// `struct btrfs_ioctl_fs_info_args`, `include/uapi/linux/btrfs.h`: 1024
/// bytes; `num_devices` is the second `__u64`.
#[repr(C)]
struct BtrfsFsInfo {
    max_id: u64,
    num_devices: u64,
    rest: [u8; 1008],
}

const _: () = assert!(std::mem::size_of::<BtrfsFsInfo>() == 1024);

/// `BTRFS_IOC_FS_INFO`, `include/uapi/linux/btrfs.h`:
/// `_IOR(BTRFS_IOCTL_MAGIC 0x94, 31, struct btrfs_ioctl_fs_info_args)`, the
/// generic ioctl encoding on x86_64 and arm64: read (2 << 30), size 1024
/// << 16, type 0x94 << 8, number 31.
const BTRFS_IOC_FS_INFO: u64 = (2 << 30) | (1024 << 16) | (0x94 << 8) | 31;

fn sys_path(d: DeviceNumber) -> PathBuf {
    PathBuf::from(format!("/sys/dev/block/{}:{}", d.major, d.minor))
}

fn parse_dev(text: &str) -> Option<DeviceNumber> {
    let (major, minor) = text.trim().split_once(':')?;
    Some(DeviceNumber {
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
    })
}

impl BlockLookup for HostBlocks<'_> {
    fn is_block(&self, d: DeviceNumber) -> bool {
        sys_path(d).exists()
    }

    fn disk_of(&self, d: DeviceNumber) -> Option<DeviceNumber> {
        let at = sys_path(d);
        if !at.join("partition").exists() {
            return Some(d);
        }
        // /sys/dev/block/M:m is a link into the disk's directory; `..`
        // from there is the disk (the kernel resolves `..` after the link).
        parse_dev(&std::fs::read_to_string(at.join("../dev")).ok()?)
    }

    fn node(&self, source: &[u8]) -> Option<DeviceNumber> {
        let c = CString::new(source).ok()?;
        // SAFETY: an all-zero stat is valid storage for stat to fill.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: c is NUL-terminated and st is valid storage.
        if unsafe { libc::stat(c.as_ptr(), &mut st) } < 0 {
            return None;
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFBLK {
            return None;
        }
        Some(DeviceNumber {
            major: libc::major(st.st_rdev),
            minor: libc::minor(st.st_rdev),
        })
    }

    fn btrfs_devices(&self) -> Option<u64> {
        // SAFETY: path is NUL-terminated; the descriptor is closed below.
        let fd = unsafe {
            libc::open(
                self.path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: open returned a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut info = BtrfsFsInfo {
            max_id: 0,
            num_devices: 0,
            rest: [0; 1008],
        };
        // SAFETY: info is valid storage of the 1024 bytes the request names.
        let rc = unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                BTRFS_IOC_FS_INFO as _,
                &mut info as *mut BtrfsFsInfo,
            )
        };
        if rc < 0 { None } else { Some(info.num_devices) }
    }
}

/// The disk a path lives on, for [`IoMax::dev`]: the file system's device
/// if it is a block device, else the mount's source device (btrfs and
/// other file systems with anonymous device numbers), a partition mapped
/// to its disk; [`Error::NoBlockDevice`] for tmpfs and anything else
/// without one. The mount is found by its id (`statx` `STATX_MNT_ID`), not
/// by `st_dev`, which a nested btrfs subvolume does not share with any
/// mountinfo line. A lookup only: nothing found here is mounted.
pub fn block_device_of(path: &Path) -> Result<DeviceNumber> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Nul("the path"))?;
    // SAFETY: an all-zero statx is valid storage for statx to fill.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated and stx is valid storage.
    let rc = unsafe { libc::statx(libc::AT_FDCWD, c.as_ptr(), 0, libc::STATX_MNT_ID, &mut stx) };
    if rc < 0 {
        return Err(Error::last("statx"));
    }
    if stx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(Error::Sys {
            call: "statx(STATX_MNT_ID)",
            errno: libc::ENOSYS,
        });
    }
    let mountinfo = read_mountinfo()?;
    let st_dev = DeviceNumber {
        major: stx.stx_dev_major,
        minor: stx.stx_dev_minor,
    };
    let sys = HostBlocks { path: &c };
    resolve_device(st_dev, stx.stx_mnt_id, &mountinfo, &sys).map_err(|u| match u {
        Unresolved::NoDevice => Error::NoBlockDevice(path.to_path_buf()),
        Unresolved::MultiDevice(devices) => Error::MultiDeviceFilesystem {
            path: path.to_path_buf(),
            devices,
        },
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
            io: IoLimits::none(),
        }
    }

    fn dev(major: u32, minor: u32) -> DeviceNumber {
        DeviceNumber { major, minor }
    }

    fn io(dev: DeviceNumber, wbps: Option<u64>) -> IoMax {
        IoMax {
            dev,
            rbps: None,
            wbps,
            riops: None,
            wiops: None,
        }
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
    #[ignore = "host: cgroup v2 delegation"]
    fn teardown_continues_after_a_failed_lift() {
        // A lift that fails (here a device that never had a line) must not
        // skip the wait or the removal; its error is still returned.
        let _host = crate::test_guard::host_lock();
        let mut cg = crate::test_guard::sandbox_cgroup("lift-fails");
        cg.io_devices.push(DeviceNumber {
            major: 259,
            minor: 65000,
        });
        let path = cg.path().to_path_buf();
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
                            file: "io.max",
                            errno: libc::ENODEV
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
    #[ignore = "host: cgroup v2 delegation (io)"]
    fn refused_io_line_is_not_lifted() {
        // Only an io.max line the kernel accepted is lifted at the kill, so
        // a refused one (an unknown device, ENODEV) leaves a clean teardown.
        let _host = crate::test_guard::host_lock();
        let mut cg = crate::test_guard::sandbox_cgroup("refused-io");
        let mut limits = base();
        limits.io = IoLimits::new(vec![io(dev(259, 65000), Some(1 << 20))]).expect("io");
        assert!(
            matches!(
                cg.write_limits(&limits),
                Err(Error::CgroupFile {
                    file: "io.max",
                    errno: libc::ENODEV
                })
            ),
            "the kernel refuses the line"
        );
        assert!(cg.io_devices.is_empty(), "{:?}", cg.io_devices);
        let result = cg.destroy();
        assert!(result.is_ok(), "{result:?}");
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

        // IO: one entry per device, at least one field, no zero rate (the
        // kernel answers ERANGE, measured).
        assert!(IoLimits::new(vec![io(dev(8, 0), Some(1))]).is_ok());
        assert!(matches!(
            IoLimits::new(vec![io(dev(8, 0), Some(1)), io(dev(8, 0), Some(2))]),
            Err(Error::InvalidLimits(_))
        ));
        assert!(
            IoLimits::new(vec![io(dev(8, 0), Some(1)), io(dev(8, 16), Some(2))]).is_ok(),
            "two devices"
        );
        assert!(matches!(
            IoLimits::new(vec![io(dev(8, 0), None)]),
            Err(Error::InvalidLimits(_))
        ));
        assert!(matches!(
            IoLimits::new(vec![io(dev(8, 0), Some(0))]),
            Err(Error::InvalidLimits(_))
        ));
        let mut zero_riops = io(dev(8, 0), None);
        zero_riops.riops = Some(0);
        assert!(matches!(
            IoLimits::new(vec![zero_riops]),
            Err(Error::InvalidLimits(_))
        ));
        assert!(IoLimits::none().entries().is_empty());
    }

    #[test]
    fn limit_files_render() {
        assert_eq!(render_number(33_554_432), "33554432");
        assert_eq!(render_cpu(&cpu(50_000, 100_000)), "50000 100000");
        assert_eq!(
            render_io(&io(dev(8, 0), Some(4_194_304))),
            "8:0 rbps=max wbps=4194304 riops=max wiops=max"
        );
        let all = IoMax {
            dev: dev(252, 3),
            rbps: Some(1),
            wbps: Some(2),
            riops: Some(3),
            wiops: Some(4),
        };
        assert_eq!(render_io(&all), "252:3 rbps=1 wbps=2 riops=3 wiops=4");
        // The kernel rounds memory limits down to a page.
        let page = page_size();
        assert_eq!(memory_read_back(page + 1, page), page);
        assert_eq!(memory_read_back(33_554_433, 4096), 33_554_432);
        assert_eq!(memory_read_back(0, 4096), 0);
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

    struct FakeSys {
        block: Vec<DeviceNumber>,
        partitions: Vec<(DeviceNumber, DeviceNumber)>,
        nodes: Vec<(Vec<u8>, DeviceNumber)>,
        btrfs_devices: Option<u64>,
    }

    impl BlockLookup for FakeSys {
        fn is_block(&self, d: DeviceNumber) -> bool {
            self.block.contains(&d)
        }
        fn disk_of(&self, d: DeviceNumber) -> Option<DeviceNumber> {
            Some(
                self.partitions
                    .iter()
                    .find(|(p, _)| *p == d)
                    .map_or(d, |(_, disk)| *disk),
            )
        }
        fn node(&self, source: &[u8]) -> Option<DeviceNumber> {
            self.nodes
                .iter()
                .find(|(s, _)| s == source)
                .map(|(_, d)| *d)
        }
        fn btrfs_devices(&self) -> Option<u64> {
            self.btrfs_devices
        }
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
    fn mountinfo_and_device_mapping() {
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
        let home = entries.iter().find(|e| e.mount_id == 40).expect("40");
        assert_eq!(home.fstype, b"btrfs");
        assert_eq!(home.source, b"/dev/mapper/luks disk\\x");
        let tmp = entries.iter().find(|e| e.mount_id == 41).expect("41");
        assert_eq!(tmp.fstype, b"tmpfs", "optional fields skipped");

        let sys = FakeSys {
            block: vec![dev(8, 0), dev(8, 1), dev(252, 0)],
            partitions: vec![(dev(8, 1), dev(8, 0))],
            nodes: vec![
                (b"/dev/mapper/luks disk\\x".to_vec(), dev(252, 0)),
                (b"/dev/sda1".to_vec(), dev(8, 1)),
            ],
            btrfs_devices: Some(1),
        };
        // ext4 on a partition: st_dev is the partition, mapped to its disk.
        assert_eq!(
            resolve_device(dev(8, 1), 25, MOUNTINFO, &sys),
            Ok(dev(8, 0))
        );
        // btrfs: an anonymous st_dev; the mount's source node is the device.
        assert_eq!(
            resolve_device(dev(0, 43), 40, MOUNTINFO, &sys),
            Ok(dev(252, 0))
        );
        // A nested btrfs subvolume has an st_dev no line carries; the mount
        // id still finds the mount.
        assert_eq!(
            resolve_device(dev(0, 77), 40, MOUNTINFO, &sys),
            Ok(dev(252, 0))
        );
        // tmpfs: no block device.
        let none = Err(Unresolved::NoDevice);
        assert_eq!(resolve_device(dev(0, 44), 41, MOUNTINFO, &sys), none);
        // A source without a device node, and an unknown mount.
        assert_eq!(resolve_device(dev(0, 45), 42, MOUNTINFO, &sys), none);
        assert_eq!(resolve_device(dev(0, 99), 99, MOUNTINFO, &sys), none);
    }

    #[test]
    fn multi_device_btrfs_rejected() {
        // The mountinfo source of a multi-device btrfs names one member
        // only, so the mapping fails closed instead of limiting that one.
        let sys = |btrfs_devices| FakeSys {
            block: vec![dev(252, 0)],
            partitions: vec![],
            nodes: vec![(b"/dev/mapper/luks disk\\x".to_vec(), dev(252, 0))],
            btrfs_devices,
        };
        assert_eq!(
            resolve_device(dev(0, 43), 40, MOUNTINFO, &sys(Some(1))),
            Ok(dev(252, 0))
        );
        for n in [2, 4] {
            assert_eq!(
                resolve_device(dev(0, 43), 40, MOUNTINFO, &sys(Some(n))),
                Err(Unresolved::MultiDevice(n))
            );
        }
        // An unreadable count fails closed too.
        assert_eq!(
            resolve_device(dev(0, 43), 40, MOUNTINFO, &sys(None)),
            Err(Unresolved::MultiDevice(0))
        );
        // Not btrfs: the count is not asked.
        let ext4 = FakeSys {
            block: vec![dev(8, 0), dev(8, 1)],
            partitions: vec![(dev(8, 1), dev(8, 0))],
            nodes: vec![],
            btrfs_devices: Some(3),
        };
        assert_eq!(
            resolve_device(dev(8, 1), 25, MOUNTINFO, &ext4),
            Ok(dev(8, 0))
        );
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
}
