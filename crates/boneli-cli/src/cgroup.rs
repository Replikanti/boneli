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

/// Whether process `pid` runs in `cgroup` or below it. One whose cgroup
/// cannot be read, but is there, counts as if it did.
fn lives_below(pid: u32, cgroup: &Path) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        Ok(text) => own_in(&text, Path::new(CGROUP_MOUNT)).map_or(true, |c| c.starts_with(cgroup)),
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

impl Ender {
    pub(crate) const KERNEL: Ender = Ender {
        bound: KILL_BOUND,
        remove: |dir| fs::remove_dir(dir),
        lives_below,
    };

    /// Ends the pod whose cgroup is `dir`: kills every process of it, waits
    /// until none is left, and removes the cgroup. One that is gone already
    /// is done.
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
