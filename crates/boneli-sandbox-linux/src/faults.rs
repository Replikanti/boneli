//! The fault injections of this crate's tests (ADR-042, D8). Outside
//! `cfg(test)` there are none: the value is empty and every hook does what
//! it would do without it, so nothing here can be set through a
//! configuration.

use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use boneli_sys::{Child, Collected};

use crate::pod::Pod;
use crate::tree::TreeError;

#[cfg(test)]
use boneli_sys::End;
#[cfg(test)]
use std::collections::BTreeSet;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::Ordering;
#[cfg(test)]
use std::sync::{Mutex, PoisonError};

/// A fault a test injects.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fault {
    /// The supervisor of the next exec stops right after its start.
    LoseExecSupervisor,
    /// The statistics keeper of a new pod stops before its first check.
    KeeperFailsInCreate,
    /// A freeze has no time.
    ZeroFreezeBound,
    /// The pod's `destroy` begins right after the next exec's program was
    /// placed in the cgroup and too late for its kill to end it.
    DestroyBegins,
    /// A start waits until its service has ended.
    ServiceEndsAtOnce,
    /// A name file of the pod's last container is gone before its anchor
    /// resumes.
    LastResume,
    /// A drop does not wait for pods that were left.
    ZeroLeftoverBound,
    /// A thaw reports a failure after it thawed.
    ThawFails,
    /// The kill of an exec at its wall limit reports that it did not end it
    /// within the bound.
    KillTimesOut,
    /// The write-back of a name file a pod is given fails.
    SyncFails,
    /// The name files are left unwritten, as a control for what the
    /// write-back removes from the page cache.
    SkipWriteBack,
    /// The next seal past its grant of the total waits there, holding the
    /// grant, until [`Faults::clear`] (ADR-073); once.
    NextSealWaits,
    /// A seal took [`Fault::NextSealWaits`] and waits.
    SealWaiting,
    /// A cleanup after a failure (the teardown of a refused `create`, the
    /// destroy after a failed first check, the removal of a failed seal's
    /// partial copy) reports a failure after it ran.
    CleanupFails,
    /// The first check of a new pod hits for the workload, as a verified
    /// OOM kill of an anchor would.
    WorkloadHitInCreate,
    /// The mountinfo a failed start reads shows the cgroup2 hierarchy
    /// remounted with `pids_localevents` since the pod's `create`.
    RemountedLocalEvents,
}

/// The line [`Fault::RemountedLocalEvents`] appends: a later mount at
/// `/sys/fs/cgroup`, which wins over the one before it.
#[cfg(test)]
const REMOUNT_LINE: &[u8] =
    b"999 1 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate,pids_localevents\n";

/// The injected faults.
#[derive(Debug, Default)]
pub(crate) struct Faults {
    #[cfg(test)]
    set: Mutex<BTreeSet<Fault>>,
    /// What the runner wrote back for pods, in order.
    #[cfg(test)]
    synced: Mutex<Vec<PathBuf>>,
    /// The files a [`Fault::SkipWriteBack`] left unwritten, each with
    /// whether it was held as delayed allocation right then.
    #[cfg(test)]
    unwritten: Mutex<Vec<(PathBuf, bool)>>,
    /// What every seal's copier gave, in order.
    #[cfg(test)]
    copies: Mutex<Vec<Result<u64, TreeError>>>,
}

#[cfg(test)]
impl Faults {
    /// Injects `fault` until [`Faults::clear`].
    pub(crate) fn inject(&self, fault: Fault) {
        self.set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(fault);
    }

    /// Removes every fault.
    pub(crate) fn clear(&self) {
        self.set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn has(&self, fault: Fault) -> bool {
        self.set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&fault)
    }

    /// Takes `fault` out of the set, and whether it was there.
    fn take(&self, fault: Fault) -> bool {
        let mut set = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        let had = set.remove(&fault);
        if had && fault == Fault::NextSealWaits {
            set.insert(Fault::SealWaiting);
        }
        had
    }

    /// A seal took its grant of the total: under [`Fault::NextSealWaits`]
    /// it waits until [`Faults::clear`], holding the grant.
    pub(crate) fn seal_granted(&self) {
        if self.take(Fault::NextSealWaits) {
            while self.has(Fault::SealWaiting) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Whether a seal waits under [`Fault::NextSealWaits`].
    pub(crate) fn seal_waiting(&self) -> bool {
        self.has(Fault::SealWaiting)
    }

    pub(crate) fn exec_started(&self, child: &mut Child, destroying: &AtomicBool) {
        if self.has(Fault::LoseExecSupervisor) {
            child.fail_supervisor();
        }
        if self.has(Fault::DestroyBegins) {
            destroying.store(true, Ordering::SeqCst);
        }
    }

    pub(crate) fn created(&self, pod: &Pod) {
        if self.has(Fault::KeeperFailsInCreate) {
            pod.fail_keeper(5);
        }
        if self.has(Fault::WorkloadHitInCreate) {
            pod.fail_for_the_workload("an injected hit of the workload's");
        }
    }

    /// The mountinfo a failed start read, with [`REMOUNT_LINE`] after it
    /// under [`Fault::RemountedLocalEvents`].
    pub(crate) fn mountinfo(
        &self,
        read: Result<Vec<u8>, boneli_sys::Error>,
    ) -> Result<Vec<u8>, boneli_sys::Error> {
        read.map(|mut m| {
            if self.has(Fault::RemountedLocalEvents) {
                m.extend_from_slice(REMOUNT_LINE);
            }
            m
        })
    }

    /// What a cleanup after a failure gave, or under
    /// [`Fault::CleanupFails`] a failure after it ran.
    pub(crate) fn cleaned(&self, cleaned: Result<(), String>) -> Result<(), String> {
        if self.has(Fault::CleanupFails) {
            return Err(String::from("an injected cleanup failure"));
        }
        cleaned
    }

    pub(crate) fn service_started(&self, child: &Child) {
        while self.has(Fault::ServiceEndsAtOnce) && !child.exited().expect("look at the pidfd") {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(crate) fn freeze_bound(&self, bound: Duration) -> Duration {
        if self.has(Fault::ZeroFreezeBound) {
            Duration::ZERO
        } else {
            bound
        }
    }

    pub(crate) fn leftover_bound(&self, bound: Duration) -> Duration {
        if self.has(Fault::ZeroLeftoverBound) {
            Duration::ZERO
        } else {
            bound
        }
    }

    pub(crate) fn collected(
        &self,
        got: Result<Collected, boneli_sys::Error>,
    ) -> Result<Collected, boneli_sys::Error> {
        match got {
            Ok(c) if c.end == End::TimedOut && self.has(Fault::KillTimesOut) => {
                Err(boneli_sys::Error::KillTimeout(crate::outcome::KILL_BOUND))
            }
            got => got,
        }
    }

    pub(crate) fn before_resume(&self, last: bool, files: &Path) {
        if last && self.has(Fault::LastResume) {
            std::fs::remove_file(files.join("hosts")).expect("remove the hosts file");
        }
    }

    /// Whether the write-back of `path`, made for a pod, is left out. A
    /// file left out is asked at once whether it is held as delayed
    /// allocation, before anything else on the host can write it back:
    /// the control of `name_files_leave_nothing_dirty`.
    pub(crate) fn skip_write_back(&self, path: &Path) -> bool {
        if !self.has(Fault::SkipWriteBack) {
            return false;
        }
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            use std::os::fd::AsFd;
            let file = std::fs::File::open(path).expect("open a file left unwritten");
            let held = boneli_sys::fs::delayed_allocation(file.as_fd()).expect("fiemap");
            self.unwritten
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((path.to_path_buf(), held));
        }
        true
    }

    /// Takes what [`Faults::skip_write_back`] recorded, in order.
    pub(crate) fn take_unwritten(&self) -> Vec<(PathBuf, bool)> {
        std::mem::take(
            &mut self
                .unwritten
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Records a write-back of `path` for a pod, or fails it.
    pub(crate) fn synced(&self, path: &Path) -> io::Result<()> {
        if self.has(Fault::SyncFails) {
            return Err(io::Error::from_raw_os_error(5));
        }
        self.synced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path.to_path_buf());
        Ok(())
    }

    /// Every path recorded by [`Faults::synced`], in order.
    pub(crate) fn synced_paths(&self) -> Vec<PathBuf> {
        self.synced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records what a seal's copier gave.
    pub(crate) fn copied(&self, copied: &Result<u64, TreeError>) {
        self.copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(copied.clone());
    }

    /// Takes what [`Faults::copied`] recorded, in order.
    pub(crate) fn take_copies(&self) -> Vec<Result<u64, TreeError>> {
        std::mem::take(&mut self.copies.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn thawed(
        &self,
        thawed: Result<(), boneli_sys::Error>,
    ) -> Result<(), boneli_sys::Error> {
        if self.has(Fault::ThawFails) {
            return Err(boneli_sys::Error::CgroupFile {
                file: "cgroup.freeze",
                errno: 5,
            });
        }
        thawed
    }
}

#[cfg(not(test))]
impl Faults {
    pub(crate) fn copied(&self, _: &Result<u64, TreeError>) {}

    pub(crate) fn seal_granted(&self) {}

    pub(crate) fn exec_started(&self, _: &mut Child, _: &AtomicBool) {}

    pub(crate) fn created(&self, _: &Pod) {}

    pub(crate) fn mountinfo(
        &self,
        read: Result<Vec<u8>, boneli_sys::Error>,
    ) -> Result<Vec<u8>, boneli_sys::Error> {
        read
    }

    pub(crate) fn cleaned(&self, cleaned: Result<(), String>) -> Result<(), String> {
        cleaned
    }

    pub(crate) fn service_started(&self, _: &Child) {}

    pub(crate) fn freeze_bound(&self, bound: Duration) -> Duration {
        bound
    }

    pub(crate) fn leftover_bound(&self, bound: Duration) -> Duration {
        bound
    }

    pub(crate) fn collected(
        &self,
        got: Result<Collected, boneli_sys::Error>,
    ) -> Result<Collected, boneli_sys::Error> {
        got
    }

    pub(crate) fn before_resume(&self, _: bool, _: &Path) {}

    pub(crate) fn skip_write_back(&self, _: &Path) -> bool {
        false
    }

    pub(crate) fn synced(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn thawed(
        &self,
        thawed: Result<(), boneli_sys::Error>,
    ) -> Result<(), boneli_sys::Error> {
        thawed
    }
}
