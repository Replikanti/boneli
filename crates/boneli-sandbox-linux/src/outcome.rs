//! What makes an operation fail closed (ADR-042, D8): the checks after
//! every operation on a pod, the hang bounds, and the record of refused
//! calls as the port carries it (D10).

use std::time::Duration;

use boneli_app::{ExitStatus, Refusal, Refusals};
use boneli_sys::seccomp::{Arch, Denials};
use boneli_sys::{KeeperReport, OomKills, STATS_KEEPER_PERIOD};

/// How long an anchor may take to its fill point and from the resume to its
/// hold, and an exec to its `execve`: ten times the slowest of the measured
/// setups, 23,683.7 ms, rounded up (D8; `adapter_timing_report`).
pub(crate) const SETUP_BOUND: Duration = Duration::from_secs(237);

/// How long a killed command may take to end: ten times 15,697.8 ms,
/// rounded up (D8).
pub(crate) const KILL_BOUND: Duration = Duration::from_secs(157);

/// How long a pod may take to freeze: ten times 8,597.6 ms, rounded up (D8).
pub(crate) const FREEZE_BOUND: Duration = Duration::from_secs(86);

/// A keeper gap past this many periods leaves an OOM kill unverified: the
/// tests of ADR-007 D8 call a kill beside one `KeeperStalled`, not
/// `OomKilled`, because the keeper is then its first suspect.
const STALE_PERIODS: u32 = 10;

/// The OOM killer has killed in the pod, or its counter cannot be read. A
/// pod starts with both counts at 0.
pub(crate) fn oom_hit(
    kills: Result<OomKills, boneli_sys::Error>,
    keeper: &KeeperReport,
) -> Option<String> {
    let kills = match kills {
        Ok(OomKills {
            processes: 0,
            groups: 0,
        }) => return None,
        Ok(kills) => kills,
        Err(e) => return Some(format!("the pod's OOM kills cannot be read: {e}")),
    };
    let mut detail = format!(
        "an OOM kill: the pod's memory limit killed {} processes ({} group kills)",
        kills.processes, kills.groups
    );
    if keeper.max_gap > STATS_KEEPER_PERIOD * STALE_PERIODS {
        detail.push_str(&format!(
            "; unverified, the statistics keeper had a gap of {} ms",
            keeper.max_gap.as_millis()
        ));
    }
    Some(detail)
}

/// The pod's statistics keeper has stopped.
pub(crate) fn keeper_hit(keeper: &KeeperReport) -> Option<String> {
    keeper.failed.map(|errno| {
        format!(
            "the pod's statistics keeper stopped: {}",
            std::io::Error::from_raw_os_error(errno)
        )
    })
}

/// The supervisor of a command's refused calls has stopped.
pub(crate) fn supervisor_hit(who: &str, denials: &Denials) -> Option<String> {
    denials
        .failed()
        .map(|why| format!("the seccomp supervisor of {who} stopped early: {why:?}"))
}

/// A process that must run has ended, or its pidfd cannot be looked at.
pub(crate) fn exited_hit(what: &str, exited: Result<bool, boneli_sys::Error>) -> Option<String> {
    match exited {
        Ok(false) => None,
        Ok(true) => Some(format!("{what} ended")),
        Err(e) => Some(format!("{what} cannot be checked: {e}")),
    }
}

/// The record of refused calls, as the port carries it (D10).
pub(crate) fn refusals(denials: &Denials) -> Refusals {
    Refusals {
        entries: denials
            .entries()
            .iter()
            .map(|denial| {
                let parts = denial.parts(Arch::NATIVE);
                Refusal {
                    row: parts.row,
                    syscall: parts.syscall,
                    arguments: parts.arguments,
                    errno: parts.errno,
                    count: denial.count,
                    pid: parts.pid,
                    comm: parts.comm,
                }
            })
            .collect(),
        complete: denials.failed().is_none(),
    }
}

/// How a program ended.
pub(crate) fn status(ended: boneli_sys::ExitStatus) -> ExitStatus {
    match ended {
        boneli_sys::ExitStatus::Exited(code) => ExitStatus::Code(code),
        boneli_sys::ExitStatus::Signaled(signal) => ExitStatus::Signal(signal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keeper(max_gap: Duration, failed: Option<i32>) -> KeeperReport {
        KeeperReport {
            max_gap,
            failed,
            ..KeeperReport::default()
        }
    }

    fn kills(processes: u64, groups: u64) -> Result<OomKills, boneli_sys::Error> {
        Ok(OomKills { processes, groups })
    }

    #[test]
    fn oom_hit_forms() {
        let fresh = keeper(STATS_KEEPER_PERIOD, None);
        assert_eq!(oom_hit(kills(0, 0), &fresh), None);
        for (p, g) in [(1, 0), (0, 1), (3, 1)] {
            let why = oom_hit(kills(p, g), &fresh).expect("a kill is a hit");
            assert!(why.starts_with("an OOM kill"), "{why}");
            assert!(!why.contains("unverified"), "{why}");
        }
        // A counter that cannot be read is no evidence of no kill.
        let unreadable = Err(boneli_sys::Error::CgroupFile {
            file: "memory.events",
            errno: 5,
        });
        assert!(oom_hit(unreadable, &fresh).is_some());
    }

    #[test]
    fn oom_is_unverified_past_ten_keeper_periods() {
        let at = |ms| oom_hit(kills(1, 1), &keeper(Duration::from_millis(ms), None));
        let ten = u64::try_from((STATS_KEEPER_PERIOD * 10).as_millis()).expect("ms");
        assert_eq!(ten, 50);
        assert!(!at(ten).expect("a hit").contains("unverified"));
        let why = at(ten + 1).expect("a hit");
        assert!(why.contains("unverified") && why.contains("51 ms"), "{why}");
    }

    #[test]
    fn keeper_hit_forms() {
        assert_eq!(keeper_hit(&keeper(Duration::ZERO, None)), None);
        let why = keeper_hit(&keeper(Duration::ZERO, Some(5))).expect("a hit");
        assert!(why.contains("keeper"), "{why}");
    }

    #[test]
    fn exited_hit_forms() {
        assert_eq!(exited_hit("the anchor", Ok(false)), None);
        assert!(exited_hit("the anchor", Ok(true)).is_some());
        let unreadable = Err(boneli_sys::Error::Sys {
            call: "poll",
            errno: 12,
        });
        assert!(exited_hit("the anchor", unreadable).is_some());
    }

    #[test]
    fn a_record_without_a_loss_is_complete() {
        assert_eq!(refusals(&Denials::default()), Refusals::none());
        assert_eq!(supervisor_hit("x", &Denials::default()), None);
    }

    #[test]
    fn status_forms() {
        use boneli_sys::ExitStatus::{Exited, Signaled};
        assert_eq!(status(Exited(0)), ExitStatus::Code(0));
        assert_eq!(status(Exited(9)), ExitStatus::Code(9));
        assert_eq!(status(Signaled(9)), ExitStatus::Signal(9));
    }
}
