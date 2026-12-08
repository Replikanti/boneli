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

/// The pids of this process's children, from every thread's list.
pub fn children() -> Vec<i32> {
    let mut pids = Vec::new();
    for task in std::fs::read_dir("/proc/self/task")
        .into_iter()
        .flatten()
        .flatten()
    {
        let list = std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
        pids.extend(
            list.split_whitespace()
                .filter_map(|p| p.parse::<i32>().ok()),
        );
    }
    pids
}

/// The first child that appears within `bound` (a hang bound).
pub fn wait_for_child(bound: std::time::Duration) -> i32 {
    let deadline = std::time::Instant::now() + bound;
    loop {
        if let Some(&pid) = children().first() {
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
