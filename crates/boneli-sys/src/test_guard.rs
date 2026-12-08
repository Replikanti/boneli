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
pub fn host_lock() -> HostGuard {
    let host = HOST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let children = CHILDREN
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    HostGuard {
        _children: children,
        _host: host,
    }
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

/// This process's open descriptors, as (number, link target), from
/// `/proc/self/fd`. The listing's own descriptor (target `/proc/<pid>/fd`)
/// is left out, and so is an entry closed before its link is read.
pub fn fd_table() -> std::collections::BTreeSet<(i32, String)> {
    let listing = format!("/proc/{}/fd", std::process::id());
    let mut table = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir("/proc/self/fd")
        .expect("list /proc/self/fd")
        .flatten()
    {
        let Some(fd) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target = target.to_string_lossy().into_owned();
        if target != listing {
            table.insert((fd, target));
        }
    }
    table
}

/// The entries of [`fd_table`] that `before` does not hold: a descriptor
/// opened since, also at a number `before` had for another target.
pub fn new_fds(before: &std::collections::BTreeSet<(i32, String)>) -> Vec<(i32, String)> {
    fd_table().difference(before).cloned().collect()
}

/// Fails, naming `what` and the descriptors, when a descriptor that
/// `before` does not hold is still open after `bound` (a hang bound).
/// Other tests' threads open and close descriptors while a test runs, so
/// what they closed since `before` is ignored and what they opened only
/// has to be closed again within the bound; a leaked descriptor stays.
pub fn assert_no_new_fds(
    before: &std::collections::BTreeSet<(i32, String)>,
    bound: std::time::Duration,
    what: &str,
) {
    let deadline = std::time::Instant::now() + bound;
    loop {
        let new = new_fds(before);
        if new.is_empty() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: descriptors still open after {bound:?}: {new:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// The hang bound of [`assert_no_new_fds`] in the leak checks: a
/// descriptor another test's thread holds for a moment is closed long
/// before it, also on a starved host (ADR-051), and a leaked one is never.
pub const FD_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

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

/// The delegated parent of the unit tests' sandbox cgroups, the same as
/// the integration tests' `support::cgroup::parent` (ADR-007, D5 and D8):
/// only with `BONELI_SYS_TEST_CGROUP=self`, it vacates the run's own
/// cgroup into `leaf/` once, or uses the parent of a `leaf/` an earlier
/// test binary of the run left this one in.
pub fn cgroup_parent() -> &'static crate::Parent {
    static PARENT: std::sync::OnceLock<crate::Parent> = std::sync::OnceLock::new();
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

/// The number and link target of `fd`, as [`fd_table`] lists it.
fn entry_of(fd: &impl std::os::fd::AsRawFd) -> (i32, String) {
    let n = fd.as_raw_fd();
    let target = std::fs::read_link(format!("/proc/self/fd/{n}")).expect("read the link");
    (n, target.to_string_lossy().into_owned())
}

/// A descriptor opened after the table and kept open fails the check
/// once the bound has passed, and the message names it.
#[test]
#[should_panic(expected = "descriptors still open after")]
fn assert_no_new_fds_reports_a_leaked_descriptor() {
    let before = fd_table();
    // A pipe, not a file: its target names its own inode, so no table
    // entry another thread left behind can match it.
    let (r, _w) = std::io::pipe().expect("pipe");
    let (n, target) = entry_of(&r);
    assert!(
        new_fds(&before).contains(&(n, target.clone())),
        "{n} {target} is new"
    );
    assert_no_new_fds(
        &before,
        std::time::Duration::from_millis(100),
        "leaked pipe",
    );
}

/// A descriptor open at the table and closed since does not count: the
/// table held another thread's descriptor that the call it watches did
/// not close (#249: 14 counted before, 12 after).
#[test]
fn assert_no_new_fds_ignores_closed_descriptors() {
    let (r, w) = std::io::pipe().expect("pipe");
    let gone = [entry_of(&r), entry_of(&w)];
    let before = fd_table();
    assert!(gone.iter().all(|e| before.contains(e)), "{gone:?} listed");
    drop((r, w));
    assert_no_new_fds(&before, FD_BOUND, "closed pipe");
}

/// A descriptor another thread opens after the table and closes a moment
/// later passes once it is closed: the check waits instead of failing on
/// its first look. The 50 ms start once this thread has seen the pipe
/// open, so a starved test thread cannot find it closed already; one
/// starved past them finds it closed at the check, which passes too.
#[test]
fn assert_no_new_fds_waits_out_a_transient_descriptor() {
    let before = fd_table();
    let (opened, at) = std::sync::mpsc::channel();
    let (seen, saw) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let (r, w) = std::io::pipe().expect("pipe");
        opened.send(entry_of(&r)).expect("send");
        saw.recv().expect("the test thread saw the pipe");
        std::thread::sleep(std::time::Duration::from_millis(50));
        drop((r, w));
    });
    let held = at.recv().expect("the pipe is open");
    assert!(new_fds(&before).contains(&held), "{held:?} is new");
    seen.send(()).expect("send");
    assert_no_new_fds(&before, FD_BOUND, "transient pipe");
    holder.join().expect("join");
}

/// A number the table had for another target is new: a leaked descriptor
/// that took the number of one closed since the table is still found.
#[test]
fn assert_no_new_fds_flags_a_reused_number() {
    let (r, _w) = std::io::pipe().expect("pipe");
    let (n, target) = entry_of(&r);
    let mut before = fd_table();
    assert!(before.remove(&(n, target.clone())), "{n} {target} listed");
    before.insert((n, "pipe:[1]".to_owned()));
    assert!(
        new_fds(&before).contains(&(n, target.clone())),
        "{n} {target} is new under another target"
    );
}

/// The table never lists the descriptor it reads the directory through,
/// whose number differs from one listing to the next.
#[test]
fn fd_table_excludes_its_own_listing() {
    let listing = format!("/proc/{}/fd", std::process::id());
    let table = fd_table();
    assert!(
        table.iter().all(|(_, target)| *target != listing),
        "{table:?}"
    );
    // And it lists the others: a pipe opened before it is there.
    let (r, _w) = std::io::pipe().expect("pipe");
    assert!(fd_table().contains(&entry_of(&r)));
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
