//! The runner's own cgroup: where it is, whether the runner is alone in
//! it, and the pods a dead runner left below one (ADR-093, D5 and D6).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// Where the kernel mounts cgroup2 on every host the Linux adapter
/// supports.
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

/// How long the processes of a left pod may take to end after
/// `cgroup.kill`, per pod (ADR-093, D5).
pub const KILL_BOUND: Duration = Duration::from_secs(10);

/// How often a wait for a killed pod looks: `populated` flips within
/// milliseconds of the last exit.
const KILL_POLL: Duration = Duration::from_millis(10);

/// The directory of this process's own cgroup.
pub fn own() -> Result<PathBuf, String> {
    let text = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
    own_in(&text, Path::new(CGROUP_MOUNT))
}

/// The directory below `mount` that a `/proc/self/cgroup` text names.
fn own_in(text: &str, mount: &Path) -> Result<PathBuf, String> {
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .ok_or("no cgroup v2 line in /proc/self/cgroup")?;
    let relative = Path::new(path);
    if !plain(relative) {
        return Err(format!(
            "the cgroup path {path:?} lies outside this process's cgroup namespace"
        ));
    }
    Ok(mount.join(relative))
}

/// Whether every component is a name.
fn plain(relative: &Path) -> bool {
    relative
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}

/// Refuses a cgroup this process is not alone in: turning it into the
/// pods' parent moves every process in it, and in a terminal that is the
/// whole session. Reads only; a process of any number of threads is one
/// line of `cgroup.procs`.
pub fn alone_in(cgroup: &Path, pid: u32) -> Result<(), String> {
    let file = cgroup.join("cgroup.procs");
    let procs = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let mut others = procs.lines().filter(|l| **l != *pid.to_string());
    match others.next() {
        None if procs.lines().count() == 1 => Ok(()),
        _ => Err(format!(
            "this process is not alone in its cgroup {}, and the pods' parent cgroup is made of \
             it: start it in one of its own (systemd-run --user --scope -p Delegate=yes boneli ...)",
            cgroup.display()
        )),
    }
}

/// How the pods a dead process left are ended. What asks the kernel is a
/// field, so that a test can work on a tree of plain files.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ender {
    pub(crate) bound: Duration,
    pub(crate) remove: fn(&Path) -> io::Result<()>,
    /// Whether a process of this pid runs in this cgroup or below it.
    pub(crate) lives_below: fn(u32, &Path) -> bool,
}

/// Whether process `pid` runs in `cgroup` or below it. One that is there
/// but whose cgroup or state cannot be read counts as if it did.
fn lives_below(pid: u32, cgroup: &Path) -> bool {
    let below = match fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        Ok(text) => names_below(&text, cgroup),
        Err(e) => there(e),
    };
    // Bytes: the program's name in it may be anything.
    below && fs::read(format!("/proc/{pid}/stat")).map_or_else(there, |stat| runs(&stat))
}

/// Whether a `/proc/<pid>/cgroup` text names `cgroup` or one below it. One
/// that names none this process can see, as from outside its cgroup
/// namespace, may be there.
fn names_below(text: &str, cgroup: &Path) -> bool {
    own_in(text, Path::new(CGROUP_MOUNT)).map_or(true, |c| c.starts_with(cgroup))
}

/// What the read of an open `/proc/<pid>` file gives once the process was
/// waited for; `io::ErrorKind` has no name for it.
const ESRCH: i32 = 3;

/// Whether a process whose `/proc` file gave this error is there. It is
/// gone before the open with `NotFound`, after it with `ESRCH`.
fn there(e: io::Error) -> bool {
    e.kind() != io::ErrorKind::NotFound && e.raw_os_error() != Some(ESRCH)
}

/// Whether a `/proc/<pid>/stat` is that of a process that still runs, not
/// of one that ended and whose parent has not waited for it: `/proc` shows
/// such a zombie with its cgroup. The fields are counted from the last
/// `)`, since the name before it may hold any byte. A zombie with other
/// threads is a process whose first thread alone ended, so it runs.
fn runs(stat: &[u8]) -> bool {
    let Some(name_end) = stat.iter().rposition(|&b| b == b')') else {
        return true;
    };
    // Field 3, then field 20 (proc_pid_stat(5)).
    let mut fields = stat[name_end + 1..]
        .split(u8::is_ascii_whitespace)
        .filter(|f| !f.is_empty());
    let ended = matches!(fields.next(), Some(b"Z" | b"X"));
    !(ended && matches!(fields.nth(16), Some(b"0" | b"1")))
}

impl Ender {
    pub(crate) const KERNEL: Ender = Ender {
        bound: KILL_BOUND,
        remove: |dir| fs::remove_dir(dir),
        lives_below,
    };

    /// Ends the pod whose cgroup is `dir`: kills every process of it, lifts
    /// its CPU limit, waits until none is left, and removes the cgroup. One
    /// that is gone already is done.
    pub(crate) fn end(&self, dir: &Path) -> io::Result<()> {
        let done = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        };
        // Not created when missing: that would be no cgroup.
        if let Err(e) = OpenOptions::new()
            .write(true)
            .open(dir.join("cgroup.kill"))
            .and_then(|mut f| f.write_all(b"1"))
        {
            return done(e);
        }
        // A quota that is used up holds a killed task back until its next
        // period, so the limit goes as in `Cgroup::destroy` (ADR-007, D8):
        // after the kill, since nothing of the pod returns to user space
        // then. `max` alone keeps the period. Without it the end only takes
        // longer, so a failure is left to the wait below.
        let _ = OpenOptions::new()
            .write(true)
            .open(dir.join("cpu.max"))
            .and_then(|mut f| f.write_all(b"max"));
        let until = Instant::now() + self.bound;
        loop {
            match fs::read_to_string(dir.join("cgroup.events")) {
                Ok(events) if events.lines().any(|l| l == "populated 0") => break,
                Ok(_) => {}
                Err(e) => return done(e),
            }
            if Instant::now() >= until {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("its processes did not end within {:?}", self.bound),
                ));
            }
            std::thread::sleep(KILL_POLL);
        }
        (self.remove)(dir).or_else(done)
    }
}

/// The cgroups of the pods of process `pid` below `parent`: the Linux
/// adapter names them `boneli-<pid>-<start>-<n>` (ADR-042, D3). A parent
/// that is gone has none.
pub(crate) fn pods_of(parent: &Path, pid: u32) -> io::Result<Vec<PathBuf>> {
    let prefix = format!("boneli-{pid}-");
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut pods = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix))
        {
            pods.push(entry.path());
        }
    }
    pods.sort();
    Ok(pods)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    use crate::work::tests::Scratch;

    #[test]
    fn own_cgroup_forms() {
        let mount = Path::new("/m");
        assert_eq!(own_in("0::/a/b c\n", mount), Ok(mount.join("a/b c")));
        assert_eq!(own_in("1:name=x:/y\n0::/a\n", mount), Ok(mount.join("a")));
        assert_eq!(own_in("0::/\n", mount), Ok(mount.join("")));
        for bad in ["", "1:cpu:/x\n", "0::rel\n", "0::/../up\n", "0::/a/../b\n"] {
            assert!(own_in(bad, mount).is_err(), "{bad:?}");
        }
    }

    /// This process lives in its own cgroup and every one above it; no
    /// process has the pid the kernel never gives.
    #[test]
    fn a_process_is_found_by_its_cgroup() {
        let me = std::process::id();
        let own = own().expect("the own cgroup");
        assert!(lives_below(me, &own));
        assert!(lives_below(me, Path::new(CGROUP_MOUNT)));
        assert!(!lives_below(me, &own.join("below")));
        assert!(!lives_below(5_000_000, Path::new(CGROUP_MOUNT)));
    }

    /// What cannot be told is no reason to kill.
    #[test]
    fn a_cgroup_that_cannot_be_told_counts_as_below() {
        let cgroup = Path::new("/sys/fs/cgroup/a/b");
        for text in ["", "0::\n", "1:cpu:/a/b\n", "0::/../a/b\n", "0::/a/../c\n"] {
            assert!(names_below(text, cgroup), "{text:?}");
        }
        assert!(names_below("0::/a/b\n", cgroup));
        assert!(names_below("0::/a/b/leaf\n", cgroup));
        for text in ["0::/a\n", "0::/a/bc\n", "0::/\n", "0::/c/a/b\n"] {
            assert!(!names_below(text, cgroup), "{text:?}");
        }
    }

    /// A killed process whose parent has not waited for it still has its
    /// `/proc` directory and its cgroup there, but it runs no more.
    #[test]
    fn an_unreaped_process_does_not_live() {
        let mount = Path::new(CGROUP_MOUNT);
        let mut child = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .expect("start a child");
        let pid = child.id();
        assert!(lives_below(pid, mount), "it runs");
        child.kill().expect("kill it");
        let stat = format!("/proc/{pid}/stat");
        let until = Instant::now() + Duration::from_secs(120);
        while !fs::read_to_string(&stat)
            .expect("its stat")
            .contains(") Z ")
        {
            assert!(Instant::now() < until, "it never ended");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(Path::new(&format!("/proc/{pid}/cgroup")).exists());
        let lives = lives_below(pid, mount);
        let mut opened = fs::File::open(&stat).expect("open its stat");
        child.wait().expect("wait for it");
        assert!(!lives, "a zombie counts as alive");
        // Waited for between the open and the read: ESRCH, not ENOENT.
        let gone = opened.read_to_end(&mut Vec::new()).expect_err("its stat");
        assert_eq!(gone.raw_os_error(), Some(3), "{gone}");
        assert!(!there(gone), "waited for after the open");
        assert!(!lives_below(pid, mount), "it is gone");
    }

    /// Only a zombie or dead process with no other thread ended, whatever
    /// its name; what cannot be told counts as running.
    #[test]
    fn states_that_run() {
        let stat = |name: &str, state: &str, threads: &str| {
            format!("7 ({name}) {state} 1 7 7 0 -1 4 0 0 0 0 1 2 3 4 20 0 {threads} 0 99 0\n")
                .into_bytes()
        };
        for name in ["sleep", "a) R 1 (b", "a b)", "\n) S"] {
            for (state, ended) in [("Z", true), ("X", true), ("R", false), ("D", false)] {
                assert_eq!(runs(&stat(name, state, "1")), !ended, "{name} {state}");
            }
        }
        let odd = [b"7 (\xff) Z".as_slice(), &stat("a", "Z", "1")[1..]].concat();
        assert!(!runs(&odd), "a name that is no UTF-8");
        assert!(!runs(&stat("a", "X", "0")));
        assert!(runs(&stat("a", "Z", "2")), "another thread runs");
        for cut in ["", "7 (a", "7 (a)", "7 (a) Z", "7 (a) Z 1 7 7"] {
            assert!(runs(cut.as_bytes()), "{cut:?}");
        }
        assert!(there(io::ErrorKind::PermissionDenied.into()));
        assert!(there(io::Error::from_raw_os_error(5)), "EIO");
        assert!(!there(io::Error::from_raw_os_error(3)), "ESRCH");
        assert!(!there(io::ErrorKind::NotFound.into()));
    }

    /// The CPU limit goes once every process is killed, so that none waits
    /// for its next period to end; a pod that was not killed keeps it.
    #[test]
    fn the_cpu_limit_is_lifted_after_the_kill() {
        let scratch = Scratch::new();
        let ender = Ender {
            bound: Duration::from_secs(120),
            remove: |dir| {
                assert_eq!(fs::read_to_string(dir.join("cpu.max"))?, "max");
                fs::remove_dir_all(dir)
            },
            lives_below,
        };
        let pod = |name: &str| {
            let pod = scratch.path().join(name);
            fs::create_dir(&pod).expect("mkdir");
            fs::write(pod.join("cgroup.events"), "populated 0\n").expect("write");
            fs::write(pod.join("cpu.max"), "9 9").expect("write");
            pod
        };
        let killed = pod("boneli-12-a-0");
        fs::write(killed.join("cgroup.kill"), "").expect("write");
        ender.end(&killed).expect("ended");
        assert!(!killed.exists());

        let alive = pod("boneli-12-a-1");
        fs::create_dir(alive.join("cgroup.kill")).expect("mkdir");
        ender.end(&alive).expect_err("no kill");
        let limit = fs::read_to_string(alive.join("cpu.max")).expect("read");
        assert_eq!(limit, "9 9");
    }

    /// Any other process in the cgroup refuses it, and reading is all that
    /// happens: nothing is made or moved.
    #[test]
    fn shared_cgroup_is_refused_before_any_move() {
        let scratch = Scratch::new();
        let procs = scratch.path().join("cgroup.procs");
        for (text, ok) in [
            ("12\n", true),
            ("12\n13\n", false),
            ("1\n12\n", false),
            ("13\n", false),
            ("120\n", false),
            ("", false),
            // A process of another pid namespace reads as 0.
            ("0\n12\n", false),
        ] {
            fs::write(&procs, text).expect("write");
            let got = alone_in(scratch.path(), 12);
            assert_eq!(got.is_ok(), ok, "{text:?}");
            if let Err(why) = got {
                assert!(why.contains("systemd-run --user --scope -p Delegate=yes"));
            }
            assert_eq!(fs::read_to_string(&procs).expect("read"), text);
            assert_eq!(fs::read_dir(scratch.path()).expect("list").count(), 1);
        }
        assert!(alone_in(&scratch.path().join("gone"), 12).is_err());
    }

    /// Process 12's pods are never process 123's, nor another program's.
    #[test]
    fn cgroup_prefix_is_delimited() {
        let scratch = Scratch::new();
        for name in [
            "boneli-12-a-0",
            "boneli-123-a-0",
            "boneli-1-a-0",
            "leaf",
            "xboneli-12-a",
        ] {
            fs::create_dir(scratch.path().join(name)).expect("mkdir");
        }
        fs::write(scratch.path().join("boneli-12-file"), "").expect("write");
        assert_eq!(
            pods_of(scratch.path(), 12).expect("list"),
            [scratch.path().join("boneli-12-a-0")]
        );
        let gone = pods_of(&scratch.path().join("gone"), 12).expect("gone");
        assert!(gone.is_empty());
    }

    /// The kill comes first, the removal only once nothing runs.
    #[test]
    fn a_pod_is_killed_then_removed() {
        let scratch = Scratch::new();
        let pod = scratch.path().join("boneli-12-a-0");
        fs::create_dir(&pod).expect("mkdir");
        fs::write(pod.join("cgroup.kill"), "").expect("write");
        fs::write(pod.join("cgroup.events"), "populated 1\nfrozen 0\n").expect("write");
        let kernel = {
            let pod = pod.clone();
            std::thread::spawn(move || {
                while fs::read_to_string(pod.join("cgroup.kill")).expect("kill") != "1" {
                    std::thread::sleep(Duration::from_millis(1));
                }
                // As the kernel does, in one step.
                fs::write(pod.join("new"), "populated 0\nfrozen 0\n").expect("write");
                fs::rename(pod.join("new"), pod.join("cgroup.events")).expect("rename");
            })
        };
        let ender = Ender {
            bound: Duration::from_secs(120),
            remove: |dir| {
                let events = fs::read_to_string(dir.join("cgroup.events"))?;
                assert!(events.starts_with("populated 0"));
                fs::remove_dir_all(dir)
            },
            lives_below,
        };
        ender.end(&pod).expect("ended");
        kernel.join().expect("the kernel's part");
        assert!(!pod.exists());
        ender.end(&pod).expect("gone already");
    }

    #[test]
    fn a_pod_that_does_not_end_is_an_error() {
        let scratch = Scratch::new();
        fs::write(scratch.path().join("cgroup.kill"), "").expect("write");
        fs::write(scratch.path().join("cgroup.events"), "populated 1\n").expect("write");
        let ender = Ender {
            bound: Duration::from_millis(30),
            remove: |_| panic!("removed while populated"),
            lives_below,
        };
        let e = ender.end(scratch.path()).expect_err("still runs");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(KILL_BOUND, Duration::from_secs(10));
    }
}
