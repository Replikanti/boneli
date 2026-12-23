//! The process directory and the sweep, on temp directories and a fake
//! cgroup tree of plain files. Pods of a killed process are the host
//! tests'.

use super::*;

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::log::tests::{Lines, text};

/// A short private directory of the test's own, removed on drop.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new() -> Scratch {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("the temp dir")
            .join(format!(
                "bc-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        Scratch(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A pid no process has: above the kernel's largest.
const DEAD_PID: u32 = 5_000_000;

/// An ender that must not be used.
const NO_POD: Ender = Ender {
    bound: Duration::ZERO,
    remove: |dir| panic!("{} was removed", dir.display()),
    lives_below: |_, _| false,
};

/// An ender for plain files, where a "pod" ends when its `cgroup.events`
/// says so from the start.
const FAKE: Ender = Ender {
    bound: Duration::from_millis(30),
    remove: |dir| fs::remove_dir_all(dir),
    lives_below: |_, _| false,
};

struct Rig {
    scratch: Scratch,
    log: Log,
    lines: Lines,
}

impl Rig {
    fn new() -> Rig {
        let (log, lines) = Lines::log();
        let scratch = Scratch::new();
        fs::create_dir(scratch.path().join("cg")).expect("mkdir");
        Rig {
            scratch,
            log,
            lines,
        }
    }

    fn work(&self) -> PathBuf {
        self.scratch.path().join("w")
    }

    fn cgroup(&self) -> PathBuf {
        self.scratch.path().join("cg")
    }

    fn owner(&self, pid: u32) -> Owner {
        Owner {
            boot: String::from("boot"),
            pid,
            parent: Some(self.cgroup().to_str().expect("UTF-8").to_owned()),
        }
    }

    fn open(&self, ender: Ender) -> WorkDir {
        let owner = self.owner(std::process::id());
        WorkDir::open_as(&self.work(), owner, ender, &self.log).expect("open")
    }

    /// A directory a dead process of `owner` left, with a file deep in it.
    fn dead(&self, owner: &Owner) -> PathBuf {
        prepare_root(&self.work(), &|_| Ok(())).expect("work");
        let own = create(&self.work(), owner).expect("create");
        let dir = own.path().to_path_buf();
        fs::create_dir_all(dir.join("sandbox/layers/0")).expect("mkdir");
        fs::write(dir.join("sandbox/layers/0/f"), "x").expect("write");
        // Dropped with `sandbox` there, so only the lock goes.
        drop(own);
        assert!(dir.join("sandbox/layers/0/f").exists());
        dir
    }

    /// A pod's cgroup of process `pid`.
    fn pod(&self, pid: u32, events: &str) -> PathBuf {
        let dir = self.cgroup().join(format!("boneli-{pid}-abc-0"));
        fs::create_dir(&dir).expect("mkdir");
        fs::write(dir.join("cgroup.kill"), "").expect("write");
        fs::write(dir.join("cgroup.events"), events).expect("write");
        dir
    }

    fn kept_because(&self, dir: &Path) -> String {
        let objects = self.lines.objects();
        let line = objects
            .iter()
            .find(|o| {
                text(o, "event") == "work.stale_kept"
                    && text(o, "path") == dir.to_str().expect("UTF-8")
            })
            .unwrap_or_else(|| panic!("{} was not logged: {objects:?}", dir.display()));
        text(line, "cause")
    }
}

#[test]
fn first_start_sweeps_nothing() {
    let rig = Rig::new();
    let own = rig.open(NO_POD);
    assert!(is_process_dir(own.path().file_name().expect("a name")));
    let mode = fs::metadata(own.path()).expect("stat").permissions().mode();
    assert_eq!(mode & 0o7777, 0o700);
    assert_eq!(Owner::read(own.path()), Some(rig.owner(std::process::id())));
    assert!(rig.lines.events().is_empty(), "{:?}", rig.lines.events());
    // A normal end leaves nothing but `work` and its lock.
    let dir = own.path().to_path_buf();
    drop(own);
    assert!(!dir.exists());
    let left: Vec<_> = fs::read_dir(rig.work())
        .expect("list")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert_eq!(left, [LOCK]);
}

/// The longest names this program makes below the longest `work` fit a
/// socket address.
#[test]
fn work_bound_leaves_room_for_the_sockets() {
    let pid_max = 4_194_304;
    let longest = format!("/p-{pid_max}-{}/e999.sock", 9_999_999_999_999u64);
    assert_eq!(
        crate::config::MAX_WORK_BYTES + longest.len(),
        boneli_egress_process::MAX_SOCKET_BYTES
    );
}

#[test]
fn live_process_directory_is_kept() {
    let rig = Rig::new();
    let first = rig.open(NO_POD);
    fs::create_dir(first.sandbox_root()).expect("mkdir");
    let second = rig.open(NO_POD);
    assert_ne!(first.path(), second.path());
    assert!(first.sandbox_root().exists());
    assert!(rig.lines.events().is_empty());
}

#[test]
fn dead_process_directory_is_removed() {
    let rig = Rig::new();
    let dir = rig.dead(&rig.owner(DEAD_PID));
    let pod = rig.pod(DEAD_PID, "populated 0\n");
    let other = rig.pod(DEAD_PID * 10, "populated 1\n");
    let own = rig.open(FAKE);
    assert!(!dir.exists());
    assert!(!pod.exists());
    assert!(other.exists());
    assert!(own.path().exists());
    assert_eq!(rig.lines.events(), ["work.stale_removed"]);
}

/// The sweep comes before this start's own directory: on a full disk there
/// is room for that one only once the dead ones are gone.
#[test]
fn sweep_comes_before_the_own_directory() {
    let rig = Rig::new();
    rig.dead(&rig.owner(DEAD_PID));
    rig.pod(DEAD_PID, "populated 0\n");
    let own = rig.open(Ender {
        remove: |pod| {
            let work = pod.ancestors().nth(2).expect("the scratch").join("w");
            let dirs: Vec<_> = fs::read_dir(&work)?
                .map(|e| e.expect("an entry").file_name())
                .filter(|n| is_process_dir(n))
                .collect();
            assert_eq!(dirs.len(), 1, "only the dead one's: {dirs:?}");
            // Nor is the lock of `work` held over a removal.
            let file = lock_file(&work.join(LOCK)).expect("open");
            drop(FileLock::try_take(file, Kind::Exclusive).expect("free"));
            fs::remove_dir_all(pod)
        },
        ..FAKE
    });
    assert!(own.path().join(OWNER).exists());
    assert_eq!(rig.lines.events(), ["work.stale_removed"]);
}

/// A whole second start while the first one sweeps, between its two holds of
/// the lock of `work`: it leaves the dead directory to the first, whose lock
/// on it is held since the look, and neither touches the other's own.
#[test]
fn a_start_within_the_sweep_of_another_is_safe() {
    let rig = Rig::new();
    let dead = rig.dead(&rig.owner(DEAD_PID));
    rig.pod(DEAD_PID, "populated 0\n");
    let first = rig.open(Ender {
        remove: |pod| {
            let scratch = pod.ancestors().nth(2).expect("the scratch");
            let owner = Owner {
                boot: String::from("boot"),
                pid: DEAD_PID + 1,
                parent: Some(scratch.join("cg").to_str().expect("UTF-8").to_owned()),
            };
            let (log, lines) = Lines::log();
            // `NO_POD`: it would panic on the dead one's pod.
            let second = WorkDir::open_as(&scratch.join("w"), owner, NO_POD, &log)
                .expect("the second start");
            assert!(lines.events().is_empty(), "{:?}", lines.events());
            // Lives on, its lock held, past the end of the first start.
            std::mem::forget(second);
            fs::remove_dir_all(pod)
        },
        ..FAKE
    });
    assert!(!dead.exists());
    let mut owners: Vec<_> = fs::read_dir(rig.work())
        .expect("list")
        .map(|e| e.expect("an entry").path())
        .filter(|p| is_process_dir(p.file_name().expect("a name")))
        .map(|p| Owner::read(&p).expect("whole").pid)
        .collect();
    owners.sort_unstable();
    assert_eq!(owners, [std::process::id(), DEAD_PID + 1]);
    assert!(first.path().join(LOCK).exists());
    assert_eq!(rig.lines.events(), ["work.stale_removed"]);
}

/// The pid in the name is this very process's, which is alive and, for the
/// kernel, below the recorded cgroup; but it has no pod yet.
#[test]
fn reused_pid_does_not_protect() {
    let rig = Rig::new();
    let dir = rig.dead(&rig.owner(std::process::id()));
    let pod = rig.pod(std::process::id(), "populated 0\n");
    let _own = rig.open(Ender {
        lives_below: |_, _| true,
        ..FAKE
    });
    // Not its name: within one millisecond the own directory gets the same.
    assert!(!dir.join("sandbox").exists());
    assert!(!pod.exists());
}

/// No lock file, no owner, or nothing at all in it.
#[test]
fn half_removed_directory_is_finished() {
    let rig = Rig::new();
    let no_lock = rig.dead(&rig.owner(DEAD_PID));
    fs::remove_file(no_lock.join(LOCK)).expect("unlink");
    let no_owner = rig.dead(&rig.owner(DEAD_PID + 1));
    fs::remove_file(no_owner.join(OWNER)).expect("unlink");
    let cut_owner = rig.dead(&rig.owner(DEAD_PID + 2));
    fs::write(cut_owner.join(OWNER), "{\"boot\":\"bo").expect("write");
    let empty = rig.work().join("p-1-1");
    fs::create_dir(&empty).expect("mkdir");
    let _own = rig.open(NO_POD);
    for dir in [no_lock, no_owner, cut_owner, empty] {
        assert!(!dir.exists(), "{}", dir.display());
    }
}

/// Starts racing from many threads: each finds its own directory whole
/// after all have started, and the dead one is gone.
#[test]
fn two_starts_never_sweep_each_other() {
    let rig = Rig::new();
    for _ in 0..20 {
        let dead = rig.dead(&rig.owner(DEAD_PID));
        let gate = std::sync::Barrier::new(4);
        let own: Vec<WorkDir> = std::thread::scope(|s| {
            let starts: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        gate.wait();
                        rig.open(NO_POD)
                    })
                })
                .collect();
            starts
                .into_iter()
                .map(|t| t.join().expect("a start"))
                .collect()
        });
        for own in &own {
            assert!(own.path().join(OWNER).exists());
            assert!(own.path().join(LOCK).exists());
        }
        assert!(!dead.exists());
    }
    assert!(
        !rig.lines
            .events()
            .contains(&String::from("work.stale_kept"))
    );
}

/// The two races of `two_starts_never_sweep_each_other`, forced: another
/// start removes a listed directory before this one tells its type, or
/// after, before its mount is read. Neither is an error or a kept
/// directory.
#[test]
fn a_directory_removed_while_looked_at_is_skipped() {
    let rig = Rig::new();
    let dead = rig.dead(&rig.owner(DEAD_PID));
    // Gone before its type is read: the `lstat` fallback's `NotFound`.
    let found = look_with(&rig.work(), &rig.log, &|_| {
        Err(io::Error::from(io::ErrorKind::NotFound))
    })
    .expect("a directory gone before its type is skipped");
    assert!(found.is_empty());
    assert!(dead.exists());
    // Gone after its type was read, before its mount.
    let found = look_with(&rig.work(), &rig.log, &|entry| {
        let kind = entry.file_type();
        fs::remove_dir_all(entry.path()).expect("another start's removal");
        kind
    })
    .expect("a directory gone before its mount is skipped");
    assert!(found.is_empty());
    assert!(!dead.exists());
    assert_eq!(rig.lines.events(), Vec::<String>::new());
    // Any other failure to tell the type is still an error.
    rig.dead(&rig.owner(DEAD_PID));
    let failed = look_with(&rig.work(), &rig.log, &|_| {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    });
    assert!(failed.is_err());
}

/// Two removals of one directory at the same time both succeed.
#[test]
fn a_directory_may_be_removed_twice_at_once() {
    let scratch = Scratch::new();
    let dir = scratch.path().join("p-1-1");
    for _ in 0..50 {
        for n in 0..20 {
            let sub = dir.join(n.to_string());
            fs::create_dir_all(&sub).expect("mkdir");
            fs::write(sub.join("f"), "x").expect("write");
        }
        let gate = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    gate.wait();
                    remove_shared(&dir).expect("removed");
                });
            }
        });
        assert!(!dir.exists());
    }
}

#[test]
fn foreign_entries_are_left() {
    let rig = Rig::new();
    prepare_root(&rig.work(), &|_| Ok(())).expect("work");
    let outside = rig.scratch.path().join("outside");
    fs::create_dir(&outside).expect("mkdir");
    fs::write(outside.join("f"), "x").expect("write");
    symlink(&outside, rig.work().join("p-1-1")).expect("symlink");
    fs::write(rig.work().join("p-2-2"), "x").expect("write");
    let dirs = [
        "p-1", "p-1-", "p--1", "p-1-1-1", "p-01-1", "p-1-+1", "q-1-1", "p-1-1 ", "notes",
    ];
    for name in dirs {
        fs::create_dir(rig.work().join(name)).expect("mkdir");
    }
    let _own = rig.open(NO_POD);
    assert!(outside.join("f").exists());
    assert!(fs::symlink_metadata(rig.work().join("p-1-1")).is_ok());
    assert!(rig.work().join("p-2-2").exists());
    for name in dirs {
        assert!(rig.work().join(name).exists(), "{name}");
    }
    let events = rig.lines.events();
    assert_eq!(events.len(), dirs.len() + 2);
    assert!(events.iter().all(|e| e == "work.foreign_kept"));
}

#[test]
fn earlier_boot_touches_no_cgroup() {
    let rig = Rig::new();
    let mut owner = rig.owner(DEAD_PID);
    owner.boot = String::from("earlier");
    let dir = rig.dead(&owner);
    let pod = rig.pod(DEAD_PID, "populated 1\n");
    let _own = rig.open(NO_POD);
    assert!(!dir.exists());
    assert_eq!(
        fs::read_to_string(pod.join("cgroup.kill")).expect("read"),
        ""
    );
}

/// This program records an absolute cgroup. A relative one would name
/// whatever lies there from the directory the next start runs in.
#[test]
fn a_relative_parent_names_no_cgroup() {
    let rig = Rig::new();
    let here = std::env::current_dir().expect("the working directory");
    let mut relative: PathBuf = here.ancestors().skip(1).map(|_| "..").collect();
    relative.push(rig.cgroup().strip_prefix("/").expect("absolute"));
    assert!(relative.is_dir(), "{}", relative.display());
    let mut owner = rig.owner(DEAD_PID);
    owner.parent = Some(relative.to_str().expect("UTF-8").to_owned());
    let dir = rig.dead(&owner);
    let pod = rig.pod(DEAD_PID, "populated 0\n");
    let _own = rig.open(NO_POD);
    assert!(!dir.exists());
    let kill = fs::read_to_string(pod.join("cgroup.kill")).expect("read");
    assert_eq!(kill, "");
}

#[test]
fn stuck_leftover_keeps_the_directory() {
    let rig = Rig::new();
    let dir = rig.dead(&rig.owner(DEAD_PID));
    let pod = rig.pod(DEAD_PID, "populated 1\n");
    let after = rig.dead(&rig.owner(DEAD_PID + 1));
    let own = rig.open(FAKE);
    assert!(own.path().exists());
    assert!(dir.join("sandbox/layers/0/f").exists());
    assert!(!after.exists(), "the sweep went on");
    let why = rig.kept_because(&dir);
    assert!(why.contains("did not end"), "{why}");
    // Its lock is free again: the next start tries once more.
    fs::write(pod.join("cgroup.events"), "populated 0\n").expect("write");
    let _next = rig.open(FAKE);
    assert!(!dir.exists());
}

/// A live process that got the dead one's pid below the same cgroup names
/// its pods alike: none is killed, and the directory stays. Without such a
/// pod there is nothing to mistake.
#[test]
fn pods_a_live_process_may_own_are_left() {
    let rig = Rig::new();
    let dir = rig.dead(&rig.owner(DEAD_PID));
    let pod = rig.pod(DEAD_PID, "populated 0\n");
    let ender = Ender {
        lives_below: |pid, cgroup| pid == DEAD_PID && cgroup.ends_with("cg"),
        ..NO_POD
    };
    let _own = rig.open(ender);
    assert!(pod.exists());
    assert!(rig.kept_because(&dir).contains("a live process"));
    fs::remove_dir_all(&pod).expect("remove");
    let _next = rig.open(ender);
    assert!(!dir.exists());
}

/// Closing removes the directory, or says why it stays: the sandbox
/// adapter's own directory in it, or a removal that fails.
#[test]
fn close_says_what_stays() {
    let rig = Rig::new();
    let own = rig.open(NO_POD);
    let dir = own.path().to_path_buf();
    fs::write(dir.join("a-file"), "x").expect("write");
    assert_eq!(own.close(), Ok(()));
    assert!(!dir.exists());

    let own = rig.open(NO_POD);
    let dir = own.path().to_path_buf();
    fs::create_dir(own.sandbox_root()).expect("mkdir");
    assert_eq!(
        own.close(),
        Err(String::from("the sandbox adapter left its own directory"))
    );
    assert!(dir.join("sandbox").exists());

    // Nothing in a directory without write permission can be removed,
    // unless the tests run as root.
    if fs::metadata("/proc/self").expect("proc").uid() == 0 {
        return;
    }
    let own = rig.open(NO_POD);
    let stuck = own.path().join("stuck");
    fs::create_dir(&stuck).expect("mkdir");
    fs::write(stuck.join("f"), "x").expect("write");
    let mode = |mode| fs::set_permissions(&stuck, fs::Permissions::from_mode(mode));
    mode(0o500).expect("chmod");
    let why = own.close().expect_err("it stays");
    assert!(why.starts_with("remove it: "), "{why}");
    assert!(stuck.join("f").exists());
    mode(0o700).expect("chmod");
}

#[test]
fn unsafe_work_is_refused() {
    let rig = Rig::new();
    fs::create_dir(rig.work()).expect("mkdir");
    fs::set_permissions(rig.work(), fs::Permissions::from_mode(0o770)).expect("chmod");
    let owner = rig.owner(DEAD_PID);
    let got = WorkDir::open_as(&rig.work(), owner, NO_POD, &rig.log);
    assert!(matches!(got, Err(WorkError::Root(_))), "{got:?}");
}

#[test]
fn this_process_is_its_owner() {
    let owner = Owner::current(Some(Path::new("/sys/fs/cgroup/x"))).expect("owner");
    assert_eq!(owner.pid, std::process::id());
    assert_eq!(owner.boot.len(), 36, "{}", owner.boot);
    assert_eq!(owner.parent.as_deref(), Some("/sys/fs/cgroup/x"));
}
