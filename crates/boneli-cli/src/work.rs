//! The directory of one process below `work`, and the sweep of what dead
//! processes left there (ADR-093, D5).
//!
//! A process holds an exclusive lock in its directory for its whole life,
//! and the kernel gives the lock up with the process, however it ends. A
//! directory whose lock is free is therefore a dead process's. Directories
//! are made, locked and looked at only under the one lock of `work`, so a
//! start never takes another's half-made directory for a dead one.
//!
//! A start sweeps before it makes its own directory: what dead processes
//! left may be what fills the disk.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use boneli_json::{Limits, Object, Value};
use boneli_private_dir::lock::{FileLock, Kind, TakeError};
use boneli_private_dir::{create_new_root, prepare_root, remove_tree_where};

use crate::cgroup::{self, Ender};
use crate::config::work_rule;
use crate::log::{self, Level, Log, unix_ms};

/// How long a start waits for `<work>/lock`, each of the two times. It is
/// held for a listing or for a few small files, never for a sweep, so 10 s
/// is a stuck disk.
pub const WORK_LOCK_WAIT: Duration = Duration::from_secs(10);

/// The lock file of `work` and of every process directory.
const LOCK: &str = "lock";

/// Who a process directory belongs to.
const OWNER: &str = "owner";

/// The largest `owner` file read: three short members and a cgroup path,
/// which `PATH_MAX` bounds at 4,096 bytes.
const MAX_OWNER_BYTES: usize = 8_192;

/// Why the work directory could not be opened.
#[derive(Debug)]
pub enum WorkError {
    /// `work` breaks a rule, or could not be made.
    Root(boneli_private_dir::Error),
    /// Another start held `<work>/lock` for the whole wait.
    Busy,
    /// The file system failed.
    Io {
        /// Where.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

impl fmt::Display for WorkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkError::Root(e) => write!(f, "work: {e}"),
            WorkError::Busy => write!(
                f,
                "work: another start held its lock for {WORK_LOCK_WAIT:?}"
            ),
            WorkError::Io { path, source } => write!(f, "work: {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for WorkError {}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> WorkError {
    let path = path.to_path_buf();
    move |source| WorkError::Io { path, source }
}

/// Which process a directory is, so that the pods it left can be told from
/// every other process's: the pid is only meaningful within the boot, and
/// the pods lie below the cgroup the process started in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Owner {
    boot: String,
    pid: u32,
    /// `None` on a host without cgroup2, which the Linux adapter refuses.
    parent: Option<String>,
}

impl Owner {
    /// This process, with `parent` as the cgroup its pods will lie below.
    fn current(parent: Option<&Path>) -> Result<Owner, WorkError> {
        let boot = Path::new("/proc/sys/kernel/random/boot_id");
        Ok(Owner {
            boot: fs::read_to_string(boot)
                .map_err(io_at(boot))?
                .trim()
                .to_owned(),
            pid: std::process::id(),
            parent: parent.and_then(Path::to_str).map(str::to_owned),
        })
    }

    fn to_json(&self) -> Value {
        let mut object = Object::new();
        object.insert("boot", self.boot.as_str());
        object.insert("pid", u64::from(self.pid));
        let parent = self.parent.as_deref();
        object.insert("parent", parent.map_or(Value::Null, Value::from));
        Value::Object(object)
    }

    /// The owner a process wrote, or `None` for anything else: a crash may
    /// have cut the file short.
    fn read(dir: &Path) -> Option<Owner> {
        let limits = Limits::new(MAX_OWNER_BYTES, 2, 8).ok()?;
        let value = boneli_json::parse(&fs::read(dir.join(OWNER)).ok()?, &limits).ok()?;
        let parent = match value.get("parent")? {
            Value::Null => None,
            other => Some(other.as_str()?.to_owned()),
        };
        Some(Owner {
            boot: value.get("boot")?.as_str()?.to_owned(),
            pid: u32::try_from(value.get("pid")?.as_number()?.as_u64()?).ok()?,
            parent,
        })
    }
}

/// This process's directory below `work`. Dropping it removes the
/// directory, unless the sandbox adapter left its own in there, which it
/// does only with pods that did not end; the next start sweeps those.
#[derive(Debug)]
pub struct WorkDir {
    dir: PathBuf,
    /// Held for the life of the process.
    _lock: FileLock,
}

/// A directory whose owner is dead.
struct Dead {
    dir: PathBuf,
    /// Held until the directory is gone, so no other start removes it as
    /// well; `None` when there was no lock file.
    _lock: Option<FileLock>,
}

impl WorkDir {
    /// Removes what dead processes left below `work`, first their pods,
    /// then their directories, and makes this process's directory there,
    /// whose pods will lie below the cgroup `parent`. What cannot be removed
    /// is logged and stays; the start goes on.
    pub fn open(work: &Path, parent: Option<&Path>, log: &Log) -> Result<WorkDir, WorkError> {
        WorkDir::open_as(work, Owner::current(parent)?, Ender::KERNEL, log)
    }

    pub(crate) fn open_as(
        work: &Path,
        owner: Owner,
        ender: Ender,
        log: &Log,
    ) -> Result<WorkDir, WorkError> {
        let work = prepare_root(work, &work_rule).map_err(WorkError::Root)?;
        let guard = lock_work(&work)?;
        let dead = look(&work, log).map_err(io_at(&work))?;
        // The removals may take long and need no other start to wait: each
        // dead directory's own lock, held since the look, keeps it from
        // being taken twice.
        drop(guard);
        for dead in dead {
            if let Err(why) = remove(&dead.dir, &owner, ender) {
                kept(log, &dead.dir, &why);
            } else {
                let fields = [("path", log::path(&dead.dir))];
                log.event(Level::Info, "work.stale_removed", fields);
            }
        }
        let _guard = lock_work(&work)?;
        create(&work, &owner)
    }

    /// The directory: the egress sockets and the runs' files lie in it.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// The sandbox adapter's own root, which the adapter makes.
    pub fn sandbox_root(&self) -> PathBuf {
        self.dir.join("sandbox")
    }

    /// Removes the directory as dropping it does, once every adapter that
    /// writes below it has ended, and says why it stays when it does. For a
    /// command whose exit code says whether something was left.
    pub fn close(self) -> Result<(), String> {
        match fs::symlink_metadata(self.sandbox_root()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(String::from("the sandbox adapter left its own directory")),
            Err(e) => return Err(format!("the sandbox adapter's directory: {e}")),
        }
        remove_shared(&self.dir).map_err(|e| format!("remove it: {e}"))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if fs::symlink_metadata(self.sandbox_root()).is_err() {
            let _ = remove_shared(&self.dir);
        }
    }
}

fn kept(log: &Log, path: &Path, why: &str) {
    let fields = [("path", log::path(path)), ("cause", why.into())];
    log.event(Level::Warn, "work.stale_kept", fields);
}

/// The one lock of `work`, under which directories are made and looked at.
fn lock_work(work: &Path) -> Result<FileLock, WorkError> {
    let path = work.join(LOCK);
    let deadline = Instant::now() + WORK_LOCK_WAIT;
    match FileLock::take_until(lock_file(&path)?, Kind::Exclusive, deadline) {
        Ok(lock) => Ok(lock),
        Err(TakeError::Busy) => Err(WorkError::Busy),
        Err(TakeError::Io(e)) => Err(io_at(&path)(e)),
    }
}

/// The lock file at `path`, made when it is not there.
fn lock_file(path: &Path) -> Result<File, WorkError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(io_at(path))
}

/// Makes `<work>/p-<pid>-<ms>`, locked, with its owner written, or leaves
/// nothing. Under the lock of `work`.
fn create(work: &Path, owner: &Owner) -> Result<WorkDir, WorkError> {
    // A name in use is another directory of this pid in this millisecond.
    let dir = (unix_ms()..)
        .map(|ms| work.join(format!("p-{}-{ms}", owner.pid)))
        .find(|dir| fs::symlink_metadata(dir).is_err())
        .ok_or(WorkError::Busy)?;
    // The rule is `work`'s, which `prepare_root` checked.
    let dir = create_new_root(&dir, &|_| Ok(())).map_err(WorkError::Root)?;
    match fill(&dir, owner) {
        Ok(lock) => Ok(WorkDir { dir, _lock: lock }),
        Err(e) => {
            // The next start would remove it too; this error is the news.
            let _ = remove_shared(&dir);
            Err(e)
        }
    }
}

/// Locks the new directory `dir` and writes its owner.
fn fill(dir: &Path, owner: &Owner) -> Result<FileLock, WorkError> {
    let path = dir.join(LOCK);
    let lock = FileLock::try_take(lock_file(&path)?, Kind::Exclusive)
        .map_err(|e| io_at(&path)(io::Error::other(e.to_string())))?;
    let path = dir.join(OWNER);
    boneli_json::to_vec(&owner.to_json())
        .map_err(|e| io::Error::other(e.to_string()))
        .and_then(|bytes| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?
                .write_all(&bytes)
        })
        .map_err(io_at(&path))?;
    Ok(lock)
}

/// Whether `name` is one [`create`] gives: `p-<pid>-<ms>`, both plain
/// decimal numbers.
fn is_process_dir(name: &OsStr) -> bool {
    let number = |text: &str| text.parse::<u64>().is_ok_and(|n| n.to_string() == text);
    name.to_str()
        .and_then(|n| n.strip_prefix("p-")?.split_once('-'))
        .is_some_and(|(pid, ms)| number(pid) && number(ms))
}

/// Every process directory whose owner is dead, with its lock taken.
/// Anything else in `work` is logged and left: this program did not make
/// it, and so is a process directory on another mount than `work`, which
/// shows a directory from elsewhere (ADR-095, amendment of 2026-12-18): a
/// store bound there has a lock file nobody holds, and would be removed.
/// Under the lock of `work`.
fn look(work: &Path, log: &Log) -> io::Result<Vec<Dead>> {
    look_with(work, log, &fs::DirEntry::file_type)
}

/// [`look`], with `kind` telling a listed entry's type: the seam the
/// tests force another start's removal through.
fn look_with(
    work: &Path,
    log: &Log,
    kind: &dyn Fn(&fs::DirEntry) -> io::Result<fs::FileType>,
) -> io::Result<Vec<Dead>> {
    let on = mount_of(work)?;
    let mut dead = Vec::new();
    for entry in fs::read_dir(work)? {
        let entry = entry?;
        let dir = entry.path();
        if entry.file_name() == LOCK {
            continue;
        }
        let is_dir = is_process_dir(&entry.file_name())
            && match kind(&entry) {
                Ok(kind) => kind.is_dir(),
                // Another start removed it since it was listed, as below;
                // a file system without the type in its listing makes this
                // an `lstat`.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
        if !is_dir {
            log.event(
                Level::Warn,
                "work.foreign_kept",
                [("path", log::path(&dir))],
            );
            continue;
        }
        // Before anything in it is opened: its lock file may be another's.
        match mount_of(&dir) {
            Ok(id) if id == on => {}
            Ok(_) => {
                kept(log, &dir, ANOTHER_MOUNT);
                continue;
            }
            // Another start removed it since it was listed: that start's
            // lock of `work` ended before its removal did.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                kept(log, &dir, &format!("its mount: {e}"));
                continue;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(LOCK));
        let lock = match file {
            Ok(file) => match FileLock::try_take(file, Kind::Exclusive) {
                Ok(lock) => Some(lock),
                Err(TakeError::Busy) => continue,
                Err(TakeError::Io(e)) => {
                    kept(log, &dir, &format!("its lock: {e}"));
                    continue;
                }
            },
            // A live process makes both under the lock of `work`, so this
            // is a crash between the two, or within a removal.
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                kept(log, &dir, &format!("its lock: {e}"));
                continue;
            }
        };
        dead.push(Dead { dir, _lock: lock });
    }
    dead.sort_by(|a, b| a.dir.cmp(&b.dir));
    Ok(dead)
}

/// Ends the pods the dead owner of `dir` left and removes the directory,
/// for the start `own`. The pods come first: their anchors still have the
/// layers mounted, and the disk of a removed layer comes back only once
/// nothing does.
fn remove(dir: &Path, own: &Owner, ender: Ender) -> Result<(), String> {
    // After a reboot no pod is left, and the pid and the cgroup may be
    // anyone's.
    if let Some(owner) = Owner::read(dir).filter(|o| o.boot == own.boot)
        && let Some(parent) = owner.parent.as_deref().map(Path::new)
        && parent.is_absolute()
    {
        let pods = cgroup::pods_of(parent, owner.pid)
            .map_err(|e| format!("list {}: {e}", parent.display()))?;
        // A live process below the parent that got the dead one's pid names
        // its pods the same way, so whose these are cannot be told. This
        // process has none yet.
        if !pods.is_empty() && owner.pid != own.pid && (ender.lives_below)(owner.pid, parent) {
            return Err(String::from(
                "a live process has its pid and cgroup, and the pods there may be that one's",
            ));
        }
        for pod in pods {
            ender
                .end(&pod)
                .map_err(|e| format!("end the pod {}: {e}", pod.display()))?;
        }
    }
    remove_shared(dir).map_err(|e| format!("remove it: {e}"))
}

/// Removes `dir`, which another start may be removing as well once its lock
/// file is gone, its own process included. An entry that vanished is that
/// one's progress, so this ends. Every directory it enters, `dir` included,
/// must be on the mount of `work`, its parent: a mount below is never
/// crossed, and what was removed before it stays removed (ADR-095,
/// amendment of 2026-12-18).
fn remove_shared(dir: &Path) -> io::Result<()> {
    let work = dir.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let on = mount_of(work)?;
    let enter = |at: &Path| match mount_of(at)? {
        id if id == on => Ok(()),
        _ => Err(io::Error::other(format!(
            "{}: {ANOTHER_MOUNT}",
            at.display()
        ))),
    };
    loop {
        match remove_tree_where(dir, &enter) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
}

/// Why a directory on another mount than `work` is kept.
const ANOTHER_MOUNT: &str = "another mount is there, and the sweep does not cross mounts";

/// The mount `path` is on, not following a symlink at its end, with its
/// `errno` kept, so a directory another start removed meanwhile is
/// `NotFound`.
fn mount_of(path: &Path) -> io::Result<u64> {
    boneli_sys::fs::mount_id(path).map_err(|e| match e {
        boneli_sys::Error::Sys { errno, .. } => io::Error::from_raw_os_error(errno),
        other => io::Error::other(other.to_string()),
    })
}

#[cfg(test)]
pub(crate) mod tests;
