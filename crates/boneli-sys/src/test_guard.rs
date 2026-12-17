//! The allocation guard of the unit tests, the same as the integration
//! tests' `support::alloc_guard` (ADR-007, D4): the cloned child must not
//! allocate, so an allocation from a pid other than the recorded one exits
//! at once with 97, a code no setup step or probe uses, instead of risking
//! a deadlock on a lock another thread held at the clone.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI32, Ordering};

/// Exit code of a child that allocated.
pub const EXIT_ALLOCATED: i32 = 97;

/// Setup timeout of the unit host tests that do not test a setup hang or
/// the timeout itself: the setup bound of ADR-042 D8, 325 s, the same as
/// the integration harness's `support::SETUP_TIMEOUT`, so a setup a starved
/// host stretches is not killed and reaped without a bound (ADR-051).
pub const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(325);

// The bound covers the starved setup of ADR-051 (213,473 ms).
const _: () = assert!(SETUP_TIMEOUT.as_millis() >= 24 * 338_000 / 38);

static OWNER: AtomicI32 = AtomicI32::new(0);

fn check() {
    // SAFETY: getpid has no preconditions and cannot fail.
    let me = unsafe { libc::getpid() };
    match OWNER.compare_exchange(0, me, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => {}
        Err(owner) if owner == me => {}
        Err(_) => {
            // SAFETY: _exit ends the process without running any user code;
            // it is async-signal-safe and allocates nothing.
            unsafe { libc::_exit(EXIT_ALLOCATED) }
        }
    }
}

/// The system allocator behind the pid check.
pub struct Guard;

// SAFETY: every method checks the pid and then forwards its arguments
// unchanged to the system allocator, which upholds the GlobalAlloc contract.
unsafe impl GlobalAlloc for Guard {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        check();
        // SAFETY: the caller's layout contract is forwarded unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        check();
        // SAFETY: the caller's layout contract is forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        check();
        // SAFETY: ptr was allocated by System through this allocator with
        // this layout (the caller's contract).
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        check();
        // SAFETY: the caller's contract for ptr, layout and new_size is
        // forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Serializes the unit tests that start children: they count this
/// process's descriptors and find their child among its children.
static HOST: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Shared by the plain tests that start a child ([`share_children`]),
/// exclusive for a host test ([`host_lock`]): under `--include-ignored`
/// both kinds run in one binary, and a plain test's child would be one of
/// the children a host test looks for its own among (#249).
static CHILDREN: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// What [`host_lock`] holds: the host test lock and the children lock.
pub struct HostGuard {
    _children: std::sync::RwLockWriteGuard<'static, ()>,
    _host: std::sync::MutexGuard<'static, ()>,
}

/// Takes the host test lock, then the children lock exclusively, so no
/// other host test and no plain test that starts a child runs until the
/// guard drops; a test that failed while holding them does not fail the
/// others. Never call it while holding [`share_children`]'s guard: the
/// write would wait for that read forever.
///
/// Once it holds both, no child of this process may exist: a plain test
/// that starts one without [`share_children`] would otherwise be the child
/// a host test takes for its own, so the first host test beside it fails
/// here, naming the child. After a host test failed while holding the lock
/// (poisoned), the check is skipped: its child may be left behind, and the
/// run has already failed.
pub fn host_lock() -> HostGuard {
    let failed_before = HOST.is_poisoned();
    let host = HOST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let children = CHILDREN
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let guard = HostGuard {
        _children: children,
        _host: host,
    };
    if !failed_before {
        assert_no_children();
    }
    guard
}

/// Fails, naming each child and its command, if this process has one.
fn assert_no_children() {
    let kids: Vec<String> = children()
        .into_iter()
        .map(|pid| {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            format!("{pid} ({})", comm.trim_end())
        })
        .collect();
    assert!(
        kids.is_empty(),
        "a child of another test is alive as a host test starts: {kids:?}; a plain test that \
         starts a child holds test_guard::share_children() for its whole run (#249)"
    );
}

std::thread_local! {
    /// How many [`ChildrenShared`] guards this thread holds.
    static SHARING: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// What [`share_children`] holds: the children lock, shared.
pub struct ChildrenShared {
    _children: std::sync::RwLockReadGuard<'static, ()>,
}

impl Drop for ChildrenShared {
    fn drop(&mut self) {
        SHARING.with(|n| n.set(n.get() - 1));
    }
}

/// The children lock, shared: a plain test that starts a child (a process,
/// a `fork`) holds it for its whole run, so no host test runs beside it.
/// Plain tests still run beside each other.
pub fn share_children() -> ChildrenShared {
    let children = CHILDREN
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    SHARING.with(|n| n.set(n.get() + 1));
    ChildrenShared {
        _children: children,
    }
}

/// Fails unless this thread holds [`share_children`]'s guard: called where
/// a plain test starts a child, so a test that forgot the guard fails on
/// every run, not only when a host test happens to run beside it.
pub fn assert_children_shared() {
    assert!(
        SHARING.with(std::cell::Cell::get) > 0,
        "a plain test that starts a child holds test_guard::share_children()"
    );
}

/// A descriptor table entry: number and link target.
pub type FdEntry = (i32, String);

/// Runs `f` on a new thread with a descriptor table of its own, so the leak
/// checks see what `f` and the threads it starts open and close, exactly
/// and at once, and nothing of other tests (#249). The thread unshares the
/// table (`unshare(CLONE_FILES)`) and closes every descriptor from 3 up in
/// its copy but [`cgroup_parent`]'s, so it holds no copy of another test's
/// pipe that would keep that test from seeing its end, and no descriptor
/// whose target another test renames or deletes. So `f` creates what it
/// uses itself (cgroups, pods), and the parent is opened before the call:
/// what `f` opens lives in its table only.
pub fn on_private_table<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    use std::os::fd::AsRawFd;
    let keep = PARENT
        .get()
        .and_then(|p| u32::try_from(p.dir_fd().as_raw_fd()).ok());
    std::thread::scope(|s| {
        s.spawn(|| {
            // SAFETY: unshare takes a flag; CLONE_FILES gives this thread a
            // copy of the descriptor table and touches no memory.
            let rc = unsafe { libc::unshare(libc::CLONE_FILES) };
            assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
            let ranges = match keep {
                Some(k) if k >= 3 => [(3, k - 1), (k + 1, u32::MAX)],
                _ => [(3, u32::MAX), (1, 0)],
            };
            for (first, last) in ranges {
                if first > last {
                    continue;
                }
                // SAFETY: close_range takes plain integers and closes
                // descriptors of this thread's own table, which nothing
                // else in the process uses.
                let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) };
                assert_eq!(rc, 0, "close_range: {}", std::io::Error::last_os_error());
            }
            f()
        })
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// This thread's descriptor table, from `/proc/thread-self/fd`, without
/// the listing's own descriptor.
pub fn own_fds() -> std::collections::BTreeSet<FdEntry> {
    let me = std::fs::read_link("/proc/thread-self").expect("read /proc/thread-self");
    let listing = format!("/proc/{}/fd", me.display());
    let mut table = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir("/proc/thread-self/fd").expect("list /proc/thread-self/fd") {
        let entry = entry.expect("an fd entry");
        let fd = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse().ok())
            .expect("a descriptor number");
        let target = std::fs::read_link(entry.path()).expect("read an fd link");
        let target = target.to_string_lossy().into_owned();
        if target != listing {
            table.insert((fd, target));
        }
    }
    table
}

/// What changed in this thread's table since `before`: the entries opened
/// and the entries closed (a reused number with another target is both).
pub fn own_fd_changes(
    before: &std::collections::BTreeSet<FdEntry>,
) -> (Vec<FdEntry>, Vec<FdEntry>) {
    let now = own_fds();
    (
        now.difference(before).cloned().collect(),
        before.difference(&now).cloned().collect(),
    )
}

/// Fails, naming `what` and the entries, unless this thread's table is
/// `before` again: no descriptor left open, none closed that the call did
/// not open. Meant for [`on_private_table`], where nothing else changes it.
pub fn assert_own_fds(before: &std::collections::BTreeSet<FdEntry>, what: &str) {
    let (opened, closed) = own_fd_changes(before);
    assert!(
        opened.is_empty() && closed.is_empty(),
        "{what}: the descriptor table changed: left open {opened:?}, closed {closed:?}"
    );
}

/// The pids of this process's children, in ascending order, from the
/// parent field of every `/proc/<pid>/stat`.
///
/// Not from the `children` file of each thread in `/proc/self/task`: that
/// listing is cut short when the thread the kernel stands on exits during
/// it (`next_tid` returns nothing for a task that is no longer alive), so
/// the threads after it and their children are missing, and a child whose
/// parent thread exits between two reads moves to another thread's list,
/// which may have been read already. `/proc` lists processes by pid number,
/// and the parent field is the process, not the thread (#337). A `/proc`
/// mounted with `hidepid` may hide a child that is not dumpable.
///
/// It reads a file of every process on the host, which a starved host
/// stretches to a second, so a loop that waits for a short-lived child
/// polls [`glimpse_children`] instead.
pub fn children() -> Vec<i32> {
    // This process as `/proc` names it, which is what the parent fields say
    // even where the `/proc` mount is of another PID namespace.
    let me = std::fs::read_link("/proc/self")
        .ok()
        .and_then(|link| link.to_str()?.parse::<u32>().ok())
        .expect("a pid in /proc/self");
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc").expect("list /proc") {
        let entry = entry.expect("a /proc entry");
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match std::fs::read(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(e) if is_no_child(&e) => continue,
            // Skipping it could hide a live child.
            Err(e) => panic!("read /proc/{pid}/stat: {e}"),
        };
        if parent_of(&stat) == Some(me) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

/// Whether a failed read of `/proc/<pid>/stat` says that the process is no
/// child of this one: it ended before the open (ENOENT) or between the open
/// and the read (ESRCH), or the mount hides it as another user's (EPERM).
/// Not so EMFILE and the like, which say nothing about the process.
fn is_no_child(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT | libc::ESRCH | libc::EPERM | libc::EACCES)
    )
}

/// The parent pid in the text of `/proc/<pid>/stat`: the second field after
/// the command name, which sits in parentheses, may hold spaces, `)` and
/// bytes that are not UTF-8, so the fields are counted from the last `)`.
fn parent_of(stat: &[u8]) -> Option<u32> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&stat[close + 1..]).ok()?;
    rest.split_ascii_whitespace().nth(1)?.parse().ok()
}

/// The children that the `children` files of this process's threads show,
/// in ascending order, each once. Cheap, however many processes the host
/// runs, but it may miss a live child while a thread ends ([`children`]
/// says how): only for loops that poll again, never for a verdict.
pub fn glimpse_children() -> Vec<i32> {
    let mut pids = Vec::new();
    for task in std::fs::read_dir("/proc/self/task")
        .expect("list /proc/self/task")
        .flatten()
    {
        let list = std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
        pids.extend(
            list.split_whitespace()
                .filter_map(|p| p.parse::<i32>().ok()),
        );
    }
    // A child that moves to another thread during the walk is read twice.
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// The first child that appears within `bound` (a hang bound). It polls
/// the cheap listing: its callers look for a child that lives 1.5 s, and
/// two scans by [`children`] can take longer than that on a starved host
/// (#337). A child that one look misses is there at the next.
pub fn wait_for_child(bound: std::time::Duration) -> i32 {
    let deadline = std::time::Instant::now() + bound;
    loop {
        if let Some(&pid) = glimpse_children().first() {
            return pid;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no child appeared within {bound:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Where [`UnitRoot::with_probe`] binds this test binary.
pub const UNIT_PROBE: &str = "/probe";

/// A sandbox root for the unit tests, removed on drop. It lives next to the
/// test binary (on the target directory's file system), because overlay
/// needs an upper directory with `user.*` xattrs.
pub struct UnitRoot {
    dir: std::path::PathBuf,
    /// The root.
    pub root: crate::Root,
}

impl UnitRoot {
    /// A root with every kind of mount but the writable overlay. When the
    /// last process of a sandbox with such an overlay exits, the kernel
    /// syncs the whole file system of its upper directory before it closes
    /// the process's descriptors. A sandbox that dies in its setup then
    /// keeps the report pipe open for as long as other cgroups' throttled
    /// writes to that file system take (15 s, measured, #165), which no
    /// setup timeout covers, so a test that waits for the pipe's end must
    /// not have one.
    pub fn new() -> UnitRoot {
        UnitRoot::build(false)
    }

    /// [`UnitRoot::new`] with the writable overlay, so with one mount of
    /// every kind: for the tests that fail every step in turn. The anchor
    /// tests read the report record by record, so a sync at the exit slows
    /// them and cannot fail them. `spawn` reads its report to the pipe's
    /// end, so its test uses this root only while the child has not mounted
    /// the overlay yet ([`before_overlay`]).
    pub fn with_overlay() -> UnitRoot {
        UnitRoot::build(true)
    }

    /// Creates the layer, the staging directory and, with `overlay`, the
    /// overlay's directories.
    fn build(overlay: bool) -> UnitRoot {
        use crate::{Hostname, InsidePath, Mount};
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("the test binary's directory")
            .join(format!("boneli-sys-unit-{}-{n}", std::process::id()));
        let layer = dir.join("layer");
        for d in ["usr", "proc", "dev", "tmp", "work2", "sys/fs/cgroup"] {
            std::fs::create_dir_all(layer.join(d)).expect("create a mount point");
        }
        let mut mounts = vec![Mount::Bind {
            source: "/usr".into(),
            target: InsidePath::new("/usr").expect("path"),
            writable: false,
        }];
        for top in ["bin", "lib", "lib64", "sbin"] {
            let host = std::path::Path::new("/").join(top);
            match std::fs::read_link(&host) {
                Ok(to) => std::os::unix::fs::symlink(to, layer.join(top)).expect("symlink"),
                Err(_) if host.is_dir() => {
                    std::fs::create_dir_all(layer.join(top)).expect("mount point");
                    mounts.push(Mount::Bind {
                        source: host,
                        target: InsidePath::new(&format!("/{top}")).expect("path"),
                        writable: false,
                    });
                }
                Err(_) => {}
            }
        }
        std::fs::create_dir_all(dir.join("staging")).expect("create the staging directory");
        mounts.push(Mount::Tmpfs {
            target: InsidePath::new("/tmp").expect("path"),
            size_bytes: 1 << 20,
            inodes: None,
            mode: 0o1777,
        });
        if overlay {
            for d in ["lower", "upper", "work"] {
                std::fs::create_dir_all(dir.join(d)).expect("create a directory");
            }
            mounts.push(Mount::Overlay {
                lower: dir.join("lower"),
                upper: dir.join("upper"),
                work: dir.join("work"),
                target: InsidePath::new("/work2").expect("path"),
            });
        }
        mounts.extend([
            Mount::Proc {
                target: InsidePath::new("/proc").expect("path"),
            },
            Mount::Dev {
                target: InsidePath::new("/dev").expect("path"),
                shm_size_bytes: 1 << 20,
            },
            Mount::Cgroup2 {
                target: InsidePath::new("/sys/fs/cgroup").expect("path"),
            },
        ]);
        let root = crate::Root {
            layers: vec![layer],
            staging: dir.join("staging"),
            mounts,
            hostname: Hostname::new("boneli-unit").expect("hostname"),
            cwd: InsidePath::root(),
        };
        UnitRoot { dir, root }
    }

    /// [`UnitRoot::new`] with this test binary bound read-only at
    /// [`UNIT_PROBE`], so a test can run it in the sandbox as a probe.
    pub fn with_probe() -> UnitRoot {
        let mut unit = UnitRoot::new();
        let layer = unit.root.layers[0].clone();
        std::fs::write(layer.join(UNIT_PROBE.trim_start_matches('/')), b"")
            .expect("create the probe's mount point");
        let exe = std::env::current_exe()
            .expect("current_exe")
            .canonicalize()
            .expect("canonicalize current_exe");
        unit.root.mounts.push(crate::Mount::Bind {
            source: exe,
            target: crate::InsidePath::new(UNIT_PROBE).expect("path"),
            writable: false,
        });
        unit
    }
}

/// Whether a `spawn` child that fails at `step` has not mounted the writable
/// overlay of [`UnitRoot::with_overlay`]: the seam fails a step before its
/// work, so [`crate::Step::Overlay`] itself is one of them.
pub fn before_overlay(step: crate::Step) -> bool {
    let at = |s| crate::Step::SEQUENCE.iter().position(|&x| x == s);
    at(step) <= at(crate::Step::Overlay)
}

/// Whether `root` holds a writable overlay.
pub fn has_writable_overlay(root: &crate::Root) -> bool {
    root.mounts
        .iter()
        .any(|m| matches!(m, crate::Mount::Overlay { .. }))
}

impl Drop for UnitRoot {
    fn drop(&mut self) {
        remove_tree(&self.dir);
    }
}

/// Removes a tree after making every directory in it writable: overlay
/// creates its `work/work` directory with mode 0.
pub fn remove_tree(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    fn open_up(dir: &std::path::Path) {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                open_up(&entry.path());
            }
        }
    }
    open_up(dir);
    let _ = std::fs::remove_dir_all(dir);
}

/// [`cgroup_parent`], once opened.
static PARENT: std::sync::OnceLock<crate::Parent> = std::sync::OnceLock::new();

/// The delegated parent of the unit tests' sandbox cgroups, the same as
/// the integration tests' `support::cgroup::parent` (ADR-007, D5 and D8):
/// only with `BONELI_SYS_TEST_CGROUP=self`, it vacates the run's own
/// cgroup into `leaf/` once, or uses the parent of a `leaf/` an earlier
/// test binary of the run left this one in.
pub fn cgroup_parent() -> &'static crate::Parent {
    PARENT.get_or_init(|| {
        let mode = std::env::var("BONELI_SYS_TEST_CGROUP").unwrap_or_default();
        assert_eq!(
            mode, "self",
            "host tests need BONELI_SYS_TEST_CGROUP=self in a delegated scope of their own \
             (systemd-run --user --scope -p Delegate=yes, CLAUDE.md \"Host tests\")"
        );
        let text = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
        let own = text
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("a cgroup v2 line");
        let own = std::path::Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
        if own.file_name().is_some_and(|n| n == "leaf")
            && let Ok(parent) = crate::Parent::open(own.parent().expect("leaf/ has a parent"))
        {
            return parent;
        }
        crate::Parent::vacate_and_delegate(&own)
            .unwrap_or_else(|e| panic!("delegate {}: {e}", own.display()))
    })
}

/// A sandbox cgroup for a unit test: 256 MiB without swap, 64 tasks, one
/// CPU (the integration harness's defaults).
pub fn sandbox_cgroup(tag: &str) -> crate::Cgroup {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = format!("unit-{tag}-{}-{n}", std::process::id());
    let limits = crate::Limits {
        memory_max: 256 << 20,
        memory_swap_max: 0,
        pids_max: 64,
        cpu: crate::CpuMax {
            quota_us: 100_000,
            period_us: 100_000,
        },
    };
    crate::Cgroup::create(cgroup_parent(), &name, &limits)
        .unwrap_or_else(|e| panic!("create cgroup {name}: {e}"))
}

/// Only a root that asks for it holds the writable overlay, and both roots
/// hold every other kind of mount. An overlay that came back by default
/// would fail the tests that wait for the report pipe's end, and only
/// beside a throttled writer (#165).
#[test]
fn unit_root_overlay_only_on_request() {
    use crate::Mount;
    let kind = |m: &Mount| match m {
        Mount::Bind { .. } => "bind",
        Mount::Tmpfs { .. } => "tmpfs",
        Mount::Overlay { .. } => "overlay",
        Mount::Proc { .. } => "proc",
        Mount::Dev { .. } => "dev",
        Mount::Cgroup2 { .. } => "cgroup2",
    };
    let overlays = |unit: &UnitRoot| {
        let (overlays, others): (Vec<_>, Vec<_>) = unit
            .root
            .mounts
            .iter()
            .map(kind)
            .partition(|&k| k == "overlay");
        let others: std::collections::BTreeSet<_> = others.into_iter().collect();
        assert_eq!(
            others.into_iter().collect::<Vec<_>>(),
            ["bind", "cgroup2", "dev", "proc", "tmpfs"]
        );
        overlays.len()
    };
    assert_eq!(overlays(&UnitRoot::new()), 0, "new");
    assert_eq!(overlays(&UnitRoot::with_probe()), 0, "with_probe");
    assert_eq!(overlays(&UnitRoot::with_overlay()), 1, "with_overlay");
}

/// The overlay's own step is reached on the root that has it, and every
/// step after it fails on the root without it.
#[test]
fn before_overlay_splits_the_sequence() {
    use crate::Step;
    let (with, without): (Vec<_>, Vec<_>) =
        Step::SEQUENCE.into_iter().partition(|&s| before_overlay(s));
    assert_eq!(with.last(), Some(&Step::Overlay));
    assert_eq!(without.first(), Some(&Step::Proc));
    assert_eq!([with, without].concat(), Step::SEQUENCE);
}

/// The number and link target of `fd`, as [`own_fds`] lists it.
fn entry_of(fd: &impl std::os::fd::AsRawFd) -> FdEntry {
    let n = fd.as_raw_fd();
    let target = std::fs::read_link(format!("/proc/thread-self/fd/{n}")).expect("read the link");
    (n, target.to_string_lossy().into_owned())
}

/// A descriptor that a thread of the call keeps open after the call has
/// returned is found at once, with no grace: review run 1 of #249's case,
/// a report pipe a lingering thread closes 3 s after the failed call.
#[test]
fn private_table_sees_a_late_close() {
    on_private_table(|| {
        let before = own_fds();
        let (opened, at) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let lingering = std::thread::spawn(move || {
            let (r, w) = std::io::pipe().expect("pipe");
            opened.send(entry_of(&r)).expect("send");
            released.recv().expect("released");
            drop((r, w));
        });
        let held = at.recv().expect("the pipe is open");
        let (left, closed) = own_fd_changes(&before);
        assert!(left.contains(&held), "{held:?} in {left:?}");
        assert!(closed.is_empty(), "{closed:?}");
        let failed = std::panic::catch_unwind(|| assert_own_fds(&before, "late close"));
        assert!(failed.is_err(), "the check fails while the thread holds it");
        release.send(()).expect("release");
        lingering.join().expect("join");
        assert_own_fds(&before, "after the close");
    });
}

/// A descriptor of the table closed by the call is found too.
#[test]
fn private_table_sees_a_closed_descriptor() {
    on_private_table(|| {
        let (r, w) = std::io::pipe().expect("pipe");
        let gone = entry_of(&r);
        let before = own_fds();
        drop((r, w));
        let (left, closed) = own_fd_changes(&before);
        assert!(left.is_empty(), "{left:?}");
        assert!(closed.contains(&gone), "{gone:?} in {closed:?}");
    });
}

/// A number closed and taken again by another descriptor is a change: it
/// is listed as closed with its old target and opened with the new one.
#[test]
fn private_table_sees_a_reused_number() {
    on_private_table(|| {
        let (r, w) = std::io::pipe().expect("pipe");
        let old = entry_of(&r);
        let before = own_fds();
        drop((r, w));
        // The lowest free numbers again, in a table nobody else changes.
        let (r, _w) = std::io::pipe().expect("pipe");
        let new = entry_of(&r);
        assert_eq!(new.0, old.0, "the number was taken again");
        let (left, closed) = own_fd_changes(&before);
        assert!(left.contains(&new), "{new:?} in {left:?}");
        assert!(closed.contains(&old), "{old:?} in {closed:?}");
    });
}

/// The private table holds no copy of another test's descriptors, and what
/// other threads open meanwhile is not in it: a stream whose other end
/// another thread drops ends while the private thread runs, and the
/// check that fails on any change passes while that thread holds a new
/// pipe.
#[test]
fn private_table_hides_other_threads() {
    use std::io::Read;
    let (mine, their_end) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let (go, went) = std::sync::mpsc::channel::<()>();
    let (opened, at) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn(move || {
        went.recv().expect("go");
        drop(their_end);
        // Another test's child between its fork and its exec holds a copy
        // for a moment too, so the end is awaited within a hang bound.
        mine.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .expect("read timeout");
        let ended = matches!((&mine).read(&mut [0u8; 1]), Ok(0));
        let (r, w) = std::io::pipe().expect("pipe");
        opened.send((ended, entry_of(&r))).expect("send");
        released.recv().expect("released");
        drop((r, w));
    });
    on_private_table(move || {
        let before = own_fds();
        go.send(()).expect("go");
        let (ended, theirs) = at.recv().expect("the other thread is done");
        assert!(ended, "the private table kept a copy of the other end");
        assert!(!own_fds().contains(&theirs), "{theirs:?} is not ours");
        assert_own_fds(&before, "other threads");
    });
    release.send(()).expect("release");
    other.join().expect("join");
}

/// The table never lists the descriptor it reads the directory through,
/// and lists the others.
#[test]
fn own_fds_excludes_its_own_listing() {
    on_private_table(|| {
        let me = std::fs::read_link("/proc/thread-self").expect("thread-self");
        let listing = format!("/proc/{}/fd", me.display());
        let table = own_fds();
        assert!(table.iter().all(|(_, t)| *t != listing), "{table:?}");
        let (r, _w) = std::io::pipe().expect("pipe");
        assert!(own_fds().contains(&entry_of(&r)));
        // Two listings in a row agree.
        let again = own_fds();
        assert_eq!(own_fds(), again);
    });
}

/// The guard check passes only while this thread holds a guard of
/// [`share_children`], so a child-starting test without one fails on
/// every run.
#[test]
fn children_shared_only_while_held() {
    let held = std::panic::catch_unwind(|| {
        let kids = share_children();
        assert_children_shared();
        drop(kids);
    });
    assert!(held.is_ok(), "passes while held");
    let dropped = std::panic::catch_unwind(assert_children_shared);
    assert!(dropped.is_err(), "fails once the guard is dropped");
}

/// [`host_lock`]'s backstop fails while a child of this process lives and
/// names it; once reaped, the child is no longer listed.
#[test]
fn assert_no_children_names_a_live_child() {
    let _kids = share_children();
    assert_children_shared();
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let named =
        std::panic::catch_unwind(assert_no_children).expect_err("fails while the child lives");
    let message = named.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        // The pid only: its command can still be the test thread's name
        // for a moment after the spawn returns.
        message.contains(&format!("\"{} (", child.id())),
        "{message}"
    );
    child.kill().expect("kill");
    child.wait().expect("reap");
    // Other plain tests that share the guard may hold children of their
    // own, so only this one is checked.
    let pid = i32::try_from(child.id()).expect("a pid");
    assert!(!children().contains(&pid), "{pid} reaped");
}

/// A child that is killed and reaped when dropped, also when its test
/// panics: a `sleep` left behind would hold the test binary's output open
/// for its 60 s and fail the next host test.
struct Kid(std::process::Child);

impl Kid {
    fn pid(&self) -> i32 {
        i32::try_from(self.0.id()).expect("a pid")
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A `sleep` child that outlives any test that does not end it.
fn sleep_child() -> Kid {
    Kid(std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep"))
}

/// A child with a child of its own, a `sleep` whose pid the shell prints:
/// the grandchild, which holds none of the test's output, should it be left.
fn shell_with_a_child() -> (Kid, i32) {
    let mut shell = Kid(std::process::Command::new("/bin/sh")
        .args(["-c", "sleep 60 >/dev/null 2>&1 & echo $!; wait"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sh"));
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(shell.0.stdout.take().expect("stdout")),
        &mut line,
    )
    .expect("the grandchild's pid");
    let grandchild: i32 = line.trim().parse().expect("a pid");
    (shell, grandchild)
}

/// Sets a flag when dropped, also when the test panics, so a thread that
/// loops until it is set ends and the scope that joined it can unwind.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// The parent field is found after the last `)`, whatever the command name
/// holds: spaces, parentheses, a fake `) S 1` tail, bytes that are not
/// UTF-8. A line with no parent field gives nothing.
#[test]
fn parent_of_reads_the_field_after_the_last_parenthesis() {
    let cases: [(&[u8], Option<u32>); 8] = [
        (b"123 (sleep) S 45 123 123 0 -1 4194304", Some(45)),
        (b"123 (a b) S 45 123", Some(45)),
        (b"123 (a) S 1 (b) S 77 5 5 0", Some(77)),
        (b"123 (a) S 1 2 3 \xff) S 88 5 5", Some(88)),
        (b"123 (\xff\xfe) R 8 8 8 0", Some(8)),
        (b"123 (no tail)", None),
        (b"123 (x) S", None),
        (b"123 (x) S nope 1", None),
    ];
    for (stat, want) in cases {
        assert_eq!(parent_of(stat), want, "{:?}", String::from_utf8_lossy(stat));
    }
    assert_eq!(parent_of(b"no parentheses at all"), None);
    assert_eq!(parent_of(b""), None);
}

/// A process that ends between the open and the read of its stat file is
/// skipped, and so is one that ended before; an error that says nothing
/// about the process is not.
#[test]
fn only_errors_about_the_process_skip_it() {
    let _kids = share_children();
    assert_children_shared();
    let child = sleep_child();
    let mut stat =
        std::fs::File::open(format!("/proc/{}/stat", child.pid())).expect("open the stat file");
    drop(child);
    let ended = std::io::Read::read_to_end(&mut stat, &mut Vec::new()).expect_err("reaped");
    assert!(is_no_child(&ended), "{ended:?}");
    for (errno, want) in [
        (libc::ENOENT, true),
        (libc::ESRCH, true),
        (libc::EPERM, true),
        (libc::EMFILE, false),
        (libc::ENFILE, false),
        (libc::ENOMEM, false),
    ] {
        let e = std::io::Error::from_raw_os_error(errno);
        assert_eq!(is_no_child(&e), want, "{e:?}");
    }
}

/// The children of every thread are listed, the main thread's, a spawned
/// thread's and a thread's that ended, and a grandchild is not.
#[test]
fn children_lists_what_every_thread_started() {
    let _kids = share_children();
    assert_children_shared();
    let mine = sleep_child();
    let (started, theirs) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn(move || {
        let child = sleep_child();
        started.send(child.pid()).expect("send");
        released.recv().expect("released");
        child
    });
    let theirs = theirs.recv().expect("the other thread's child");
    let (shell, grandchild) = shell_with_a_child();
    let kids = children();
    // SAFETY: kill takes plain integers; the grandchild is a `sleep` of ours.
    unsafe { libc::kill(grandchild, libc::SIGKILL) };
    assert!(kids.contains(&mine.pid()), "{kids:?}");
    assert!(kids.contains(&theirs), "{kids:?}");
    assert!(kids.contains(&shell.pid()), "{kids:?}");
    assert!(!kids.contains(&grandchild), "{grandchild} in {kids:?}");
    assert!(kids.windows(2).all(|w| w[0] < w[1]), "ascending: {kids:?}");
    release.send(()).expect("release");
    let theirs = other.join().expect("join");
    // The thread has ended and its child is another thread's now.
    let kids = children();
    assert!(kids.contains(&mine.pid()), "{kids:?}");
    assert!(kids.contains(&theirs.pid()), "{kids:?}");
}

/// The cheap listing shows a child of a thread that lives and of one that
/// has ended, in ascending order and once each, and no grandchild. It may
/// miss a child while other tests' threads end, so it is asked again until
/// it shows all three, as [`wait_for_child`] does.
#[test]
fn glimpse_children_shows_each_child_when_asked_again() {
    let _kids = share_children();
    assert_children_shared();
    let mine = sleep_child();
    let theirs = std::thread::spawn(sleep_child).join().expect("join");
    let (shell, grandchild) = shell_with_a_child();
    let deadline = std::time::Instant::now() + SETUP_TIMEOUT;
    let kids = loop {
        let kids = glimpse_children();
        if [&mine, &theirs, &shell]
            .iter()
            .all(|kid| kids.contains(&kid.pid()))
        {
            break kids;
        }
        assert!(std::time::Instant::now() < deadline, "last saw {kids:?}");
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    // SAFETY: kill takes plain integers; the grandchild is a `sleep` of ours.
    unsafe { libc::kill(grandchild, libc::SIGKILL) };
    assert!(!kids.contains(&grandchild), "{grandchild} in {kids:?}");
    assert!(kids.windows(2).all(|w| w[0] < w[1]), "ascending: {kids:?}");
}

/// A child that has ended and is not reaped is still a child, until it is.
#[test]
fn children_lists_a_zombie_until_it_is_reaped() {
    let _kids = share_children();
    assert_children_shared();
    let mut child = Kid(std::process::Command::new("/bin/true")
        .spawn()
        .expect("spawn true"));
    let pid = child.pid();
    let deadline = std::time::Instant::now() + SETUP_TIMEOUT;
    loop {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).expect("stat");
        let close = stat.iter().rposition(|&b| b == b')').expect("a name");
        if stat[close + 2] == b'Z' {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "true did not end");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(children().contains(&pid), "a zombie is listed");
    child.0.wait().expect("reap");
    assert!(!children().contains(&pid), "gone once reaped");
}

/// A child whose command name holds `)`, spaces and a byte that is not
/// UTF-8 is listed: its stat line is the one a parser can get wrong.
#[test]
fn children_lists_a_child_with_a_hostile_command_name() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    let _kids = share_children();
    assert_children_shared();
    let dir = std::env::temp_dir().join(format!("boneli-sys-comm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let name: &[u8] = b"a) S 1 2 3 \xff)";
    let link = dir.join(std::ffi::OsStr::from_bytes(name));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink("/bin/sleep", &link).expect("symlink");
    let child = Kid(std::process::Command::new(&link)
        .arg0("sleep")
        .arg("60")
        .spawn()
        .expect("spawn through the link"));
    std::fs::remove_dir_all(&dir).expect("remove the dir");
    // `exec` lets `spawn` return before it sets the command name
    // (fs/exec.c, `begin_new_exec`: the old memory and the close-on-exec
    // descriptors go first), so the name is awaited, as long as a starved
    // host may take.
    let deadline = std::time::Instant::now() + SETUP_TIMEOUT;
    loop {
        let comm = std::fs::read(format!("/proc/{}/comm", child.pid())).expect("comm");
        if comm.strip_suffix(b"\n") == Some(name) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the kernel shows {comm:?}, not the name of the link"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let kids = children();
    assert!(kids.contains(&child.pid()), "{} in {kids:?}", child.pid());
}

/// Processes that end while `/proc` is read do not fail the listing or hide
/// a child: another thread starts and reaps `true` over and over.
#[test]
fn children_ignores_processes_ending_during_the_listing() {
    let _kids = share_children();
    assert_children_shared();
    let child = sleep_child();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let stopper = SetOnDrop(&stop);
        s.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                std::process::Command::new("/bin/true")
                    .status()
                    .expect("run true");
            }
        });
        for _ in 0..10 {
            assert!(children().contains(&child.pid()));
        }
        drop(stopper);
    });
}

/// The time the statistical tests below spend on rounds once they have run
/// their minimum: a starved host, where a round takes seconds (24 spinners
/// at 300 %: 0.6 s and 1.3 s), runs fewer rounds, never a failing one.
const ROUNDS_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// A child is found while the thread that started it ends: the kernel
/// then moves it to another thread's list, which a reader of per-thread
/// lists may have read already (#337). The lister is inside a call when
/// the thread ends; 39 of 100 rounds missed the child with the old reader
/// (host kernel 7.3.6), so 30 rounds miss it with probability 4e-7.
#[test]
fn children_found_while_their_parent_thread_ends() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _kids = share_children();
    assert_children_shared();
    let began = std::time::Instant::now();
    for round in 0..30u64 {
        if round >= 5 && began.elapsed() > ROUNDS_BUDGET {
            break;
        }
        let (started, child) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            started.send(sleep_child()).expect("send");
            std::thread::park();
        });
        let child = child.recv().expect("the owner's child");
        let pid = child.pid();
        let (begun, stop, missed) = (
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicBool::new(false),
        );
        std::thread::scope(|s| {
            let stopper = SetOnDrop(&stop);
            let lister = s.spawn(|| {
                loop {
                    begun.store(true, Ordering::Release);
                    if !children().contains(&pid) {
                        missed.store(true, Ordering::Relaxed);
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                }
            });
            while !begun.load(Ordering::Acquire) {
                std::hint::spin_loop();
            }
            // Ends the owner at a different point of the call each round.
            let wait = std::time::Duration::from_micros(round * 37 % 200);
            let from = std::time::Instant::now();
            while from.elapsed() < wait {
                std::hint::spin_loop();
            }
            owner.thread().unpark();
            owner.join().expect("owner");
            drop(stopper);
            lister.join().expect("lister");
        });
        assert!(
            !missed.load(Ordering::Relaxed),
            "round {round}: the child was not listed"
        );
    }
}

/// A child is found while threads older than the lister end: the old reader
/// walked `/proc/self/task`, which stops at the thread the kernel stands
/// on when that one ends, so the younger threads and their children were
/// missing (#337). Four listers each own a child; 128 older threads end
/// from the youngest on. 20 of 100 rounds missed a child with the old
/// reader (host kernel 7.3.6), so 50 rounds miss it with probability 1e-5.
#[test]
fn children_found_while_older_threads_end() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let _kids = share_children();
    assert_children_shared();
    let began = std::time::Instant::now();
    for round in 0..50 {
        if round >= 3 && began.elapsed() > ROUNDS_BUDGET {
            break;
        }
        let older: Vec<_> = (0..128)
            .map(|_| std::thread::spawn(std::thread::park))
            .collect();
        let (begun, stop, missed) = (
            AtomicUsize::new(0),
            AtomicBool::new(false),
            AtomicBool::new(false),
        );
        let (ready, listers_ready) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            let stopper = SetOnDrop(&stop);
            let listers: Vec<_> = (0..4)
                .map(|_| {
                    let ready = ready.clone();
                    let (begun, stop, missed) = (&begun, &stop, &missed);
                    s.spawn(move || {
                        let child = sleep_child();
                        ready.send(()).expect("ready");
                        // So the wait below ends if a lister fails to start.
                        drop(ready);
                        loop {
                            begun.fetch_add(1, Ordering::AcqRel);
                            if !children().contains(&child.pid()) {
                                missed.store(true, Ordering::Relaxed);
                            }
                            if stop.load(Ordering::Acquire) {
                                break;
                            }
                        }
                    })
                })
                .collect();
            drop(ready);
            for _ in 0..4 {
                listers_ready.recv().expect("a lister is ready");
            }
            while begun.load(Ordering::Acquire) < 4 {
                std::hint::spin_loop();
            }
            for thread in older.iter().rev() {
                thread.thread().unpark();
            }
            for thread in older {
                thread.join().expect("older thread");
            }
            drop(stopper);
            for lister in listers {
                lister.join().expect("lister");
            }
        });
        assert!(
            !missed.load(Ordering::Relaxed),
            "round {round}: a child was not listed"
        );
    }
}
