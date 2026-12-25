//! What makes an operation fail closed (ADR-042, D8): the checks after
//! every operation on a pod, the hang bounds, and the record of refused
//! calls as the port carries it (D10).

use std::time::{Duration, Instant};

use boneli_app::{ExitStatus, FaultOrigin, Refusal, Refusals, SandboxError};
use boneli_sys::Step;
use boneli_sys::seccomp::{Arch, Denials};
use boneli_sys::{KeeperReport, OomKills, STATS_KEEPER_PERIOD};

/// How long an anchor may take to its fill point and from the resume to its
/// hold, and an exec to its `execve`: ten times the slowest of the measured
/// setups, 32,498.0 ms, rounded up (D8; `adapter_timing_report`).
pub(crate) const SETUP_BOUND: Duration = Duration::from_secs(325);

/// How long a killed command may take to end: ten times 19,699.5 ms,
/// rounded up (D8).
pub(crate) const KILL_BOUND: Duration = Duration::from_secs(197);

/// How long a pod may take to freeze: ten times 8,597.6 ms, rounded up (D8).
pub(crate) const FREEZE_BOUND: Duration = Duration::from_secs(86);

/// A keeper gap past this many periods leaves an OOM kill unverified: the
/// tests of ADR-007 D8 call a kill beside one `KeeperStalled`, not
/// `OomKilled`, because the keeper is then its first suspect.
const STALE_PERIODS: u32 = 10;

/// A check of D8 that hit: why the pod failed and whose the failure is
/// (ADR-087).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hit {
    /// Why, as the port's detail carries it.
    pub(crate) why: String,
    /// Whose it is.
    pub(crate) origin: FaultOrigin,
}

impl Hit {
    pub(crate) fn host(why: String) -> Hit {
        Hit {
            why,
            origin: FaultOrigin::Host,
        }
    }
}

/// Whose a pod's failure is when these checks hit (ADR-087): the host's
/// when any hit is, as what the workload did beside a failure of the
/// host's may be its consequence (an OOM kill beside a keeper that
/// stopped); else the workload's.
pub(crate) fn origin_of(hits: &[Hit]) -> FaultOrigin {
    if hits.iter().any(|hit| hit.origin == FaultOrigin::Host) {
        FaultOrigin::Host
    } else {
        FaultOrigin::Workload
    }
}

/// The pod's failure when the checks hit: the hit the pod keeps, and the
/// error the operation returns. The hits alone decide whose it is
/// ([`origin_of`]), whatever the operation's own error said: a verified OOM
/// group kill takes every process of the pod, so an exec whose own setup
/// it cut (`setns` on a reaped anchor, a child gone before its report) is
/// the workload's as much as one that saw the anchor end first (ADR-087,
/// D2; CI of #317 at 1866e67f). The operation's error joins the detail
/// unless a hit already says it.
pub(crate) fn failure(hits: &[Hit], operation: Option<&SandboxError>) -> (Hit, SandboxError) {
    let why = hits
        .iter()
        .map(|hit| hit.why.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let origin = origin_of(hits);
    let detail = match operation {
        Some(SandboxError::Failed { detail, .. }) if !hits.iter().any(|h| h.why == *detail) => {
            format!("{why}; the operation itself: {detail}")
        }
        _ => why.clone(),
    };
    (Hit { why, origin }, SandboxError::Failed { detail, origin })
}

/// The OOM killer has killed in the pod, or its counter cannot be read. A
/// pod starts with both counts at 0. A kill under the pod's memory limit is
/// the workload's; one beside a keeper gap past [`STALE_PERIODS`] is the
/// host's, as ADR-007 D8 (4) calls it `KeeperStalled`: a starved keeper,
/// whose page-cache throttling then failed, is its first suspect. A counter
/// that cannot be read is the host's.
pub(crate) fn oom_hit(
    kills: Result<OomKills, boneli_sys::Error>,
    keeper: &KeeperReport,
) -> Option<Hit> {
    let kills = match kills {
        Ok(OomKills {
            processes: 0,
            groups: 0,
        }) => return None,
        Ok(kills) => kills,
        Err(e) => {
            return Some(Hit::host(format!(
                "the pod's OOM kills cannot be read: {e}"
            )));
        }
    };
    let mut why = format!(
        "an OOM kill: the pod's memory limit killed {} processes ({} group kills)",
        kills.processes, kills.groups
    );
    let mut origin = FaultOrigin::Workload;
    if keeper.max_gap > STATS_KEEPER_PERIOD * STALE_PERIODS {
        why.push_str(&format!(
            "; unverified, the statistics keeper had a gap of {} ms",
            keeper.max_gap.as_millis()
        ));
        origin = FaultOrigin::Host;
    }
    Some(Hit { why, origin })
}

/// Whose an anchor's end is (ADR-087, D2): the workload's when a verified
/// OOM group kill of the pod is counted, as a group kill (`memory.oom.group`
/// is 1 on every pod, ADR-042 D8) takes every process of the pod, its
/// anchors included, so that kill ended it; else the host's, as an anchor
/// runs no code of the workload's. A kill beside a keeper gap past
/// [`STALE_PERIODS`] is unverified and leaves it the host's, as does a kill
/// of single processes (`oom_group_kill` 0), which says nothing of the
/// anchor, and a counter that cannot be read. Both are to be read after the
/// look that found the anchor ended ([`look_then_count`], #457): the kernel
/// counts the group kill before it kills the group, but after it has killed
/// the first victim, which may be the anchor.
pub(crate) fn anchor_end_origin(
    kills: &Result<OomKills, boneli_sys::Error>,
    keeper: &KeeperReport,
) -> FaultOrigin {
    match kills {
        Ok(kills) if kills.groups > 0 && keeper.max_gap <= STATS_KEEPER_PERIOD * STALE_PERIODS => {
            FaultOrigin::Workload
        }
        _ => FaultOrigin::Host,
    }
}

/// How long a check waits for the pod's group-kill count once an anchor has
/// ended beside a counted kill (ADR-087, D2): D8's hang rule,
/// `max(5 s, 10 × the slowest measured)`, over the gap between the kernel's
/// two counts.
pub(crate) const GROUP_COUNT_BOUND: Duration = Duration::from_secs(5);

/// How long that wait sleeps between two reads: about the median gap
/// between the two counts on CI (ADR-087, D2).
const GROUP_COUNT_PAUSE: Duration = Duration::from_millis(1);

/// One read of the pod's OOM counts, and its keeper's report taken after it.
#[derive(Debug)]
pub(crate) struct Counts {
    pub(crate) kills: Result<OomKills, boneli_sys::Error>,
    pub(crate) keeper: KeeperReport,
}

impl Counts {
    /// Whether these counts leave open whose an ended anchor is: a kill is
    /// counted, no group kill is, and the keeper is within its bound. Past
    /// the bound the end is the host's whatever count follows.
    pub(crate) fn group_count_due(&self) -> bool {
        matches!(&self.kills, Ok(kills) if kills.processes > 0 && kills.groups == 0)
            && self.keeper.max_gap <= STATS_KEEPER_PERIOD * STALE_PERIODS
    }
}

/// Every anchor of the pod by name, and whether it had ended.
pub(crate) type Looked = Vec<(String, Result<bool, boneli_sys::Error>)>;

/// Looks at the pod's anchors, then reads its counts, so every count is
/// read after the end it has to explain (ADR-087, D2; #457): a count read
/// first can miss the group kill that ended an anchor right after it.
///
/// The kernel counts a group kill's first victim, ends it, and only then
/// counts the group kill (`mm/oom_kill.c`). So an anchor seen ended beside
/// a kill and no group kill may be that victim: the counts are then read
/// again, after each `pause` that gives `true`, until the group count
/// shows. A count that cannot be read, a cgroup that is gone (`None`) and a
/// keeper past its bound end the wait too. The last read decides.
pub(crate) fn look_then_count(
    look: impl FnOnce() -> Looked,
    mut read: impl FnMut() -> Option<Counts>,
    mut pause: impl FnMut() -> bool,
) -> (Looked, Option<Counts>) {
    let anchors = look();
    let mut counts = read();
    let ended = anchors.iter().any(|(_, ended)| matches!(ended, Ok(true)));
    while ended && counts.as_ref().is_some_and(Counts::group_count_due) && pause() {
        counts = read();
    }
    (anchors, counts)
}

/// The pause before the next read of [`look_then_count`]: `None` once the
/// deadline is reached or the pod is being destroyed, whose `destroy` waits
/// for the lock the check holds.
pub(crate) fn group_count_pause(
    now: Instant,
    deadline: Instant,
    destroying: bool,
) -> Option<Duration> {
    if destroying || now >= deadline {
        return None;
    }
    Some(GROUP_COUNT_PAUSE.min(deadline.duration_since(now)))
}

/// The pod's statistics keeper has stopped: the host's.
pub(crate) fn keeper_hit(keeper: &KeeperReport) -> Option<Hit> {
    keeper.failed.map(|errno| {
        Hit::host(format!(
            "the pod's statistics keeper stopped: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    })
}

/// The supervisor of a command's refused calls has stopped: the host's.
pub(crate) fn supervisor_hit(who: &str, denials: &Denials) -> Option<Hit> {
    denials.failed().map(|why| {
        Hit::host(format!(
            "the seccomp supervisor of {who} stopped early: {why:?}"
        ))
    })
}

/// A process that must run has ended, or its pidfd cannot be looked at.
/// `ended` is whose an end is: a service's, a program the caller started,
/// is the workload's; an anchor's by [`anchor_end_origin`]. A pidfd that
/// cannot be looked at is the host's.
pub(crate) fn exited_hit(
    what: &str,
    exited: Result<bool, boneli_sys::Error>,
    ended: FaultOrigin,
) -> Option<Hit> {
    match exited {
        Ok(false) => None,
        Ok(true) => Some(Hit {
            why: format!("{what} ended"),
            origin: ended,
        }),
        Err(e) => Some(Hit::host(format!("{what} cannot be checked: {e}"))),
    }
}

/// The pod's own limit counts, read before a command's start and again
/// after it failed (ADR-087, D2): each `None` where it cannot be read or
/// the kernel does not keep it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LimitCounts {
    /// The forks the pod's own `pids.max` refused (`pids.events.local`
    /// `max`).
    pub(crate) pids: Option<u64>,
    /// The allocations the pod's `memory.max` left without room after
    /// reclaim (`memory.events` `oom`).
    pub(crate) oom: Option<u64>,
}

/// What the pod's own limits did while a command that could not be started
/// ran (ADR-087, D2): judged by [`spawn_origin`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AtLimit {
    /// The pod's own `processes` limit refused a fork during the call.
    pub(crate) tasks: bool,
    /// The pod's `memory.max` left an allocation without room during the
    /// call.
    pub(crate) memory: bool,
}

impl AtLimit {
    /// What the counts before and after a failed start show: a limit hit
    /// only where both reads of its count succeeded and the count rose. A
    /// count that cannot be read, or that this kernel does not keep apart
    /// from a limit above the pod, shows none (fail closed: the failure is
    /// then the host's).
    pub(crate) fn between(before: LimitCounts, after: LimitCounts) -> AtLimit {
        AtLimit {
            tasks: rose(before.pids, after.pids),
            memory: rose(before.oom, after.oom),
        }
    }
}

/// Whether a count that goes up only rose between two reads: only where
/// both reads succeeded. One that cannot be read shows nothing, so a
/// caller that judges by it fails closed to the host (ADR-087, D2 and
/// D6).
pub(crate) fn rose(before: Option<u64>, after: Option<u64>) -> bool {
    before.zip(after).is_some_and(|(b, a)| a > b)
}

/// Whose a failed start of `program` is (ADR-087, D2): [`sys_origin`],
/// except where the pod's limits or the runner's own program decide.
///
/// - `EAGAIN` of the `clone3`, a setup step or the `execve` is the
///   workload's only when the pod's own `processes` limit refused a fork
///   while the call ran; else a limit above the pod, the runner's or the
///   host's, is what was hit, or it cannot be told, and the failure is the
///   host's. `ENOMEM` likewise by the pod's `memory.max` (review runs 1
///   and 2 of #317, finding 1).
/// - `E2BIG` of the `execve` is the host's: the runner sized the
///   arguments and the environment against its own stack limit (finding 7).
/// - An `execve` of the runner's shim at [`crate::SHIM_PATH`] that fails is
///   the host's: the runner binds the shim, no configuration names it
///   (finding 7). A workload program that is missing or cannot be executed
///   stays the workload's.
pub(crate) fn spawn_origin(e: &boneli_sys::Error, program: &str, at: AtLimit) -> FaultOrigin {
    use boneli_sys::Error as E;
    use std::io::ErrorKind;
    let errno = match e {
        E::Sys {
            call: "clone3",
            errno,
        }
        | E::Setup { errno, .. }
        | E::Exec { errno } => Some(*errno),
        _ => None,
    };
    let kind = errno.map(|errno| std::io::Error::from_raw_os_error(errno).kind());
    let pod = |at_limit: bool| {
        if at_limit {
            FaultOrigin::Workload
        } else {
            FaultOrigin::Host
        }
    };
    match kind {
        Some(ErrorKind::WouldBlock) => return pod(at.tasks),
        Some(ErrorKind::OutOfMemory) => return pod(at.memory),
        _ => {}
    }
    let execve = matches!(
        e,
        E::Exec { .. }
            | E::Setup {
                step: Step::Exec,
                ..
            }
    );
    if execve && (kind == Some(ErrorKind::ArgumentListTooLong) || program == crate::SHIM_PATH) {
        return FaultOrigin::Host;
    }
    sys_origin(e)
}

/// Whose a failed call of the runtime is when it starts or collects a
/// caller's command (ADR-087): a command the runtime refuses for its own
/// shape (a relative program, a NUL, an environment name, an inside path)
/// and an `execve` of the program that fails are the workload's, as the
/// caller chose the command; every other error is the host's: the runner,
/// its kernel or the sandbox's own setup failed. A failed start is judged
/// by [`spawn_origin`], which narrows the `execve` and adds the limits.
pub(crate) fn sys_origin(e: &boneli_sys::Error) -> FaultOrigin {
    use boneli_sys::Error as E;
    match e {
        E::RelativeProgram(_)
        | E::Nul(_)
        | E::InvalidEnvName(_)
        | E::InvalidInsidePath { .. }
        | E::Exec { .. }
        | E::Setup {
            step: Step::Exec, ..
        } => FaultOrigin::Workload,
        E::InvalidId(_)
        | E::RunningAsRoot
        | E::SetuidCaller
        | E::ZeroSetupTimeout
        | E::Setup { .. }
        | E::SetupTimeout(_)
        | E::Protocol(_)
        | E::Sys { .. }
        | E::HostUnsupported(_)
        | E::AlreadyWaited
        | E::NotMainThread
        | E::InvalidHostname(_)
        | E::InvalidRoot(_)
        | E::InvalidMount { .. }
        | E::MountOptionsTooLong { .. }
        | E::NotCgroup2(_)
        | E::ControllerMissing(_)
        | E::InvalidLimits(_)
        | E::InvalidCgroupName(_)
        | E::CgroupFile { .. }
        | E::CgroupReadBack { .. }
        | E::CgroupKillTimeout(_)
        | E::KillTimeout(_)
        | E::CgroupTeardown { .. }
        | E::NsdelegateMissing(_)
        | E::AncestorIoLimit { .. }
        | E::IoLimitUnknown { .. }
        | E::PartialCgroupMount { .. }
        | E::StatsKeeper { .. }
        | E::HugetlbfsSource { .. }
        | E::CapLastCap(_)
        | E::SeccompProgram(_)
        | E::NotifySizes { .. }
        | E::Supervisor { .. }
        | E::LandlockUnavailable { .. }
        | E::LandlockAbiTooOld { .. }
        | E::LandlockUnsupported { .. }
        | E::LandlockRuleNotHandled { .. }
        | E::InvalidAnchor(_)
        | E::InvalidBeneathPath(_)
        | E::TooManyEntries { .. }
        | E::CgroupFreezeTimeout(_)
        | E::NotInit(_)
        | E::InvalidSignal(_)
        | E::ForwardTarget(_)
        | E::SocketPath(_)
        | E::OutputSpent => FaultOrigin::Host,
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
    use std::cell::Cell;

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

    /// The shapes a verified group kill gives an exec (CI of #317 at
    /// 1866e67f): the anchor seen ended, the exec's own setup cut by the
    /// kill before the anchor's end shows, its own error the host's, or the
    /// kill's count alone. Each is the workload's, the operation's words
    /// kept; beside a keeper gap the kill is unverified and the whole
    /// failure the host's.
    #[test]
    fn a_group_kill_decides_whatever_the_exec_said() {
        let fresh = keeper(STATS_KEEPER_PERIOD, None);
        let stale = keeper(
            STATS_KEEPER_PERIOD * STALE_PERIODS + Duration::from_millis(1),
            None,
        );
        let anchor = "the anchor of container \"app\"";
        let cut = |detail: &str| SandboxError::Failed {
            detail: format!("exec of \"/bin/sh\": {detail}"),
            origin: FaultOrigin::Host,
        };
        let setns = cut("setup step setns (item 0) failed: No such process (os error 3)");
        let report = cut("malformed setup report from the child: no listener message");
        for (what, keeper, anchor_ended, operation, origin) in [
            ("setns", &fresh, false, Some(&setns), FaultOrigin::Workload),
            (
                "report",
                &fresh,
                false,
                Some(&report),
                FaultOrigin::Workload,
            ),
            ("anchor", &fresh, true, None, FaultOrigin::Workload),
            ("counted first", &fresh, false, None, FaultOrigin::Workload),
            (
                "anchor and setns",
                &fresh,
                true,
                Some(&setns),
                FaultOrigin::Workload,
            ),
            (
                "unverified setns",
                &stale,
                false,
                Some(&setns),
                FaultOrigin::Host,
            ),
            ("unverified anchor", &stale, true, None, FaultOrigin::Host),
        ] {
            let mut hits: Vec<Hit> = oom_hit(kills(3, 1), keeper).into_iter().collect();
            let ended = anchor_end_origin(&kills(3, 1), keeper);
            hits.extend(exited_hit(anchor, Ok(anchor_ended), ended));
            let (kept, error) = failure(&hits, operation);
            let SandboxError::Failed {
                detail,
                origin: got,
            } = error
            else {
                panic!("{what}: {error:?}");
            };
            assert_eq!((got, kept.origin), (origin, origin), "{what}: {detail}");
            assert!(detail.starts_with("an OOM kill"), "{what}: {detail}");
            assert!(!kept.why.contains("the operation itself"), "{what}");
            assert_eq!(
                detail.contains("the operation itself: exec of"),
                operation.is_some(),
                "{what}: {detail}"
            );
            assert_eq!(detail.contains(anchor), anchor_ended, "{what}: {detail}");
        }
    }

    #[test]
    fn oom_hit_forms() {
        let fresh = keeper(STATS_KEEPER_PERIOD, None);
        assert_eq!(oom_hit(kills(0, 0), &fresh), None);
        for (p, g) in [(1, 0), (0, 1), (3, 1)] {
            let hit = oom_hit(kills(p, g), &fresh).expect("a kill is a hit");
            assert!(hit.why.starts_with("an OOM kill"), "{hit:?}");
            assert!(!hit.why.contains("unverified"), "{hit:?}");
            assert_eq!(hit.origin, FaultOrigin::Workload, "{hit:?}");
        }
        // A counter that cannot be read is no evidence of no kill.
        let unreadable = Err(boneli_sys::Error::CgroupFile {
            file: "memory.events",
            errno: 5,
        });
        let hit = oom_hit(unreadable, &fresh).expect("a hit");
        assert_eq!(hit.origin, FaultOrigin::Host, "{hit:?}");
    }

    #[test]
    fn oom_is_unverified_past_ten_keeper_periods() {
        let at = |ms| oom_hit(kills(1, 1), &keeper(Duration::from_millis(ms), None));
        let ten = u64::try_from((STATS_KEEPER_PERIOD * 10).as_millis()).expect("ms");
        assert_eq!(ten, 50);
        let verified = at(ten).expect("a hit");
        assert!(!verified.why.contains("unverified"), "{verified:?}");
        assert_eq!(verified.origin, FaultOrigin::Workload);
        // ADR-007 D8 (4): a kill beside a stalled keeper is the host's.
        let hit = at(ten + 1).expect("a hit");
        assert!(
            hit.why.contains("unverified") && hit.why.contains("51 ms"),
            "{hit:?}"
        );
        assert_eq!(hit.origin, FaultOrigin::Host, "{hit:?}");
    }

    /// Review run 3 of #311, finding 3: a verified OOM kill beside a
    /// keeper that stopped is the host's, as is any mix with a host hit.
    #[test]
    fn hits_of_the_host_make_the_failure_the_hosts() {
        let fresh = keeper(STATS_KEEPER_PERIOD, None);
        let oom = oom_hit(kills(1, 0), &fresh).expect("a hit");
        let stopped = keeper_hit(&keeper(Duration::ZERO, Some(5))).expect("a hit");
        assert_eq!(origin_of(std::slice::from_ref(&oom)), FaultOrigin::Workload);
        assert_eq!(
            origin_of(&[oom.clone(), stopped.clone()]),
            FaultOrigin::Host
        );
        assert_eq!(origin_of(&[stopped, oom]), FaultOrigin::Host);
    }

    #[test]
    fn keeper_hit_forms() {
        assert_eq!(keeper_hit(&keeper(Duration::ZERO, None)), None);
        let hit = keeper_hit(&keeper(Duration::ZERO, Some(5))).expect("a hit");
        assert!(hit.why.contains("keeper"), "{hit:?}");
        assert_eq!(hit.origin, FaultOrigin::Host);
    }

    #[test]
    fn exited_hit_forms() {
        for ended in [FaultOrigin::Host, FaultOrigin::Workload] {
            assert_eq!(exited_hit("the anchor", Ok(false), ended), None);
            let hit = exited_hit("the anchor", Ok(true), ended).expect("a hit");
            assert_eq!(hit.origin, ended);
            let unreadable = Err(boneli_sys::Error::Sys {
                call: "poll",
                errno: 12,
            });
            let hit = exited_hit("the anchor", unreadable, ended).expect("a hit");
            assert_eq!(hit.origin, FaultOrigin::Host);
        }
    }

    /// QA of #317 at c2149514: the group kill of a workload's memory
    /// overrun takes the anchor too, and that end is the workload's; any
    /// other end of an anchor stays the host's.
    #[test]
    fn an_anchor_ended_by_a_verified_group_kill_is_the_workloads() {
        let fresh = keeper(STATS_KEEPER_PERIOD, None);
        assert_eq!(
            anchor_end_origin(&kills(3, 1), &fresh),
            FaultOrigin::Workload
        );
        assert_eq!(anchor_end_origin(&kills(0, 0), &fresh), FaultOrigin::Host);
        // Single processes killed: nothing says the anchor was one.
        assert_eq!(anchor_end_origin(&kills(2, 0), &fresh), FaultOrigin::Host);
        let ten = STATS_KEEPER_PERIOD * 10;
        assert_eq!(
            anchor_end_origin(&kills(3, 1), &keeper(ten, None)),
            FaultOrigin::Workload
        );
        let stale = keeper(ten + Duration::from_millis(1), None);
        assert_eq!(anchor_end_origin(&kills(3, 1), &stale), FaultOrigin::Host);
        let unreadable = Err(boneli_sys::Error::CgroupFile {
            file: "memory.events",
            errno: 5,
        });
        assert_eq!(anchor_end_origin(&unreadable, &fresh), FaultOrigin::Host);
    }

    /// What the checks make of the anchors and the counts, as `Pod::check`
    /// does: whose the failure is and its detail, `None` where none hit.
    fn judged(anchors: Looked, counts: Option<Counts>) -> Option<(FaultOrigin, String)> {
        let mut hits = Vec::new();
        let mut ended = FaultOrigin::Host;
        match counts {
            Some(Counts { kills, keeper }) => {
                ended = anchor_end_origin(&kills, &keeper);
                hits.extend(oom_hit(kills, &keeper));
                hits.extend(keeper_hit(&keeper));
            }
            None => hits.push(Hit::host(String::from("the pod's cgroup is gone"))),
        }
        for (who, exited) in anchors {
            hits.extend(exited_hit(&who, exited, ended));
        }
        (!hits.is_empty()).then(|| {
            let (kept, _) = failure(&hits, None);
            (kept.origin, kept.why)
        })
    }

    fn fresh_counts(processes: u64, groups: u64) -> Option<Counts> {
        Some(Counts {
            kills: kills(processes, groups),
            keeper: keeper(STATS_KEEPER_PERIOD, None),
        })
    }

    fn unreadable_kills() -> Result<OomKills, boneli_sys::Error> {
        Err(boneli_sys::Error::CgroupFile {
            file: "memory.events",
            errno: 5,
        })
    }

    fn one_anchor(ended: bool) -> Looked {
        vec![(String::from("the anchor"), Ok(ended))]
    }

    /// #457: a model of the kernel in its order (`mm/oom_kill.c`): the
    /// victim's count, its end, the group's count, the rest of the pod.
    /// Whatever two moments the check's look and its first read fall on, a
    /// group kill is the workload's; the CI record is a look at the last
    /// state of the first script with the counts of its second.
    #[test]
    fn a_group_kill_is_the_workloads_at_every_point_of_the_checks() {
        type State = (u64, u64, bool);
        let other: [State; 4] = [(0, 0, false), (1, 0, false), (1, 1, false), (3, 1, true)];
        let anchor: [State; 4] = [(0, 0, false), (1, 0, false), (1, 0, true), (1, 1, true)];
        let mut cases = 0;
        for (victim, states) in [("another process", other), ("the anchor", anchor)] {
            for first in 0..states.len() {
                for second in first..states.len() {
                    cases += 1;
                    let what = format!("victim {victim}, states {first} and {second}");
                    // The clock of the kernel: `first` at the check's first
                    // access, look or read, `second` at the next; each
                    // pause lets it do one more step.
                    let now = Cell::new(first);
                    let last = Cell::new((0, 0));
                    let (anchors, counts) = look_then_count(
                        || {
                            let (_, _, ended) = states[now.get()];
                            now.set(now.get().max(second));
                            one_anchor(ended)
                        },
                        || {
                            let (processes, groups, _) = states[now.get()];
                            now.set(now.get().max(second));
                            last.set((processes, groups));
                            fresh_counts(processes, groups)
                        },
                        || {
                            assert!(now.get() + 1 < states.len(), "{what}: waits for nothing");
                            now.set(now.get() + 1);
                            true
                        },
                    );
                    match judged(anchors, counts) {
                        None => assert_eq!(last.get(), (0, 0), "{what}"),
                        Some((origin, why)) => {
                            assert_ne!(last.get(), (0, 0), "{what}: {why}");
                            assert_eq!(origin, FaultOrigin::Workload, "{what}: {why}");
                            assert!(why.starts_with("an OOM kill"), "{what}: {why}");
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 20);
    }

    /// A pod whose group kill was switched off never counts one: the wait
    /// ends when `pause` says so and the anchor's end stays the host's
    /// (#457), as nothing shows that the kill took it.
    #[test]
    fn a_count_that_never_comes_leaves_the_anchor_the_hosts() {
        let (mut reads, mut pauses) = (0, 0);
        let (anchors, counts) = look_then_count(
            || one_anchor(true),
            || {
                reads += 1;
                fresh_counts(1, 0)
            },
            || {
                pauses += 1;
                assert!(pauses <= 4, "a pause after the bound");
                pauses <= 3
            },
        );
        assert_eq!((reads, pauses), (4, 4));
        let (origin, why) = judged(anchors, counts).expect("a hit");
        assert_eq!(origin, FaultOrigin::Host, "{why}");
        assert!(
            why.contains("(0 group kills)") && why.contains("the anchor ended"),
            "{why}"
        );
    }

    /// The checks read again only where a group count can still change the
    /// verdict: an anchor ended, a kill counted, no group kill, a keeper
    /// within its bound (#457). Every other pod is judged at once.
    #[test]
    fn the_checks_wait_only_where_a_group_count_is_due() {
        use FaultOrigin::{Host, Workload};
        let ten = STATS_KEEPER_PERIOD * STALE_PERIODS;
        assert_eq!(ten, Duration::from_millis(50));
        let at = |kills, max_gap| {
            Some(Counts {
                kills,
                keeper: keeper(max_gap, None),
            })
        };
        let anchors = |ended: &[bool]| -> Looked {
            ended
                .iter()
                .map(|ended| (String::from("the anchor"), Ok(*ended)))
                .collect()
        };
        let no_pidfd = vec![(
            String::from("the anchor"),
            Err(boneli_sys::Error::Sys {
                call: "poll",
                errno: 12,
            }),
        )];
        let rows = [
            (
                "ended, no kill",
                anchors(&[true]),
                fresh_counts(0, 0),
                false,
                Some(Host),
            ),
            (
                "a kill, no anchor ended",
                anchors(&[false]),
                fresh_counts(1, 0),
                false,
                Some(Workload),
            ),
            (
                "a group kill counted",
                anchors(&[true]),
                fresh_counts(3, 1),
                false,
                Some(Workload),
            ),
            (
                "a kill, no pidfd",
                no_pidfd,
                fresh_counts(1, 0),
                false,
                Some(Host),
            ),
            (
                "counts unreadable",
                anchors(&[true]),
                at(unreadable_kills(), STATS_KEEPER_PERIOD),
                false,
                Some(Host),
            ),
            ("cgroup gone", anchors(&[true]), None, false, Some(Host)),
            (
                "no anchor",
                anchors(&[]),
                fresh_counts(1, 0),
                false,
                Some(Workload),
            ),
            (
                "nothing",
                anchors(&[false]),
                fresh_counts(0, 0),
                false,
                None,
            ),
            (
                "the second anchor ended",
                anchors(&[false, true]),
                fresh_counts(1, 0),
                true,
                Some(Host),
            ),
            (
                "the first anchor ended",
                anchors(&[true, false]),
                fresh_counts(1, 0),
                true,
                Some(Host),
            ),
            (
                "a keeper gap of 50 ms",
                anchors(&[true]),
                at(kills(1, 0), ten),
                true,
                Some(Host),
            ),
            (
                "a keeper gap of 51 ms",
                anchors(&[true]),
                at(kills(1, 0), ten + Duration::from_millis(1)),
                false,
                Some(Host),
            ),
        ];
        for (what, anchors, counts, waits, origin) in rows {
            let mut counts = Some(counts);
            let mut pauses = 0;
            let (anchors, counts) = look_then_count(
                || anchors,
                || counts.take().expect("one read, as no pause gave true"),
                || {
                    pauses += 1;
                    false
                },
            );
            assert_eq!(pauses, usize::from(waits), "{what}");
            let got = judged(anchors, counts);
            assert_eq!(got.as_ref().map(|(o, _)| *o), origin, "{what}: {got:?}");
        }
    }

    /// What the wait read last is what the verdict and the detail are made
    /// of (#457), the keeper's gap included.
    #[test]
    fn the_last_read_decides() {
        let ten = STATS_KEEPER_PERIOD * STALE_PERIODS;
        let at = |kills, max_gap| {
            Some(Counts {
                kills,
                keeper: keeper(max_gap, None),
            })
        };
        for (what, reads, origin, words) in [
            (
                "a group kill",
                [fresh_counts(1, 0), fresh_counts(4, 1)],
                FaultOrigin::Workload,
                "killed 4 processes (1 group kills)",
            ),
            (
                "unreadable",
                [
                    fresh_counts(1, 0),
                    at(unreadable_kills(), STATS_KEEPER_PERIOD),
                ],
                FaultOrigin::Host,
                "cannot be read",
            ),
            (
                "the cgroup gone",
                [fresh_counts(1, 0), None],
                FaultOrigin::Host,
                "cgroup is gone",
            ),
            (
                "a keeper that stalled meanwhile",
                [
                    at(kills(1, 0), ten),
                    at(kills(4, 1), ten + Duration::from_millis(1)),
                ],
                FaultOrigin::Host,
                "unverified, the statistics keeper had a gap of 51 ms",
            ),
        ] {
            let mut reads = reads.into_iter();
            let (anchors, counts) = look_then_count(
                || one_anchor(true),
                || reads.next().expect("no read after the last"),
                || true,
            );
            assert!(reads.next().is_none(), "{what}: both reads are made");
            let (got, why) = judged(anchors, counts).expect("a hit");
            assert_eq!(got, origin, "{what}: {why}");
            assert!(why.contains(words), "{what}: {why}");
        }
    }

    #[test]
    fn the_wait_ends_at_its_bound_and_at_a_destroy() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(5);
        let before = |left: Duration| deadline.checked_sub(left).expect("after start");
        let two = Duration::from_millis(2);
        let short = Duration::from_micros(400);
        for (what, now, destroying, pause) in [
            (
                "2 ms left",
                before(two),
                false,
                Some(Duration::from_millis(1)),
            ),
            ("0.4 ms left", before(short), false, Some(short)),
            ("at the deadline", deadline, false, None),
            ("after it", deadline + two, false, None),
            ("a destroy", before(two), true, None),
        ] {
            assert_eq!(
                group_count_pause(now, deadline, destroying),
                pause,
                "{what}"
            );
        }
    }

    #[test]
    fn a_record_without_a_loss_is_complete() {
        assert_eq!(refusals(&Denials::default()), Refusals::none());
        assert_eq!(supervisor_hit("x", &Denials::default()), None);
    }

    /// A command's own shape and its `execve` are the workload's; the
    /// runtime's setup around it is the host's (ADR-087).
    #[test]
    fn sys_origin_forms() {
        use boneli_sys::Error as E;
        let workload = [
            E::RelativeProgram("x".into()),
            E::Nul("program"),
            E::InvalidEnvName("".into()),
            E::Exec { errno: 2 },
            E::Setup {
                step: Step::Exec,
                index: 0,
                errno: 2,
            },
        ];
        for e in &workload {
            assert_eq!(sys_origin(e), FaultOrigin::Workload, "{e:?}");
        }
        let host = [
            E::Setup {
                step: Step::Seccomp,
                index: 0,
                errno: 1,
            },
            E::SetupTimeout(Duration::from_secs(1)),
            E::Sys {
                call: "pipe2",
                errno: 24,
            },
            E::KillTimeout(Duration::from_secs(1)),
            E::OutputSpent,
        ];
        for e in &host {
            assert_eq!(sys_origin(e), FaultOrigin::Host, "{e:?}");
        }
    }

    /// A failed start is judged by the pod's limits and the program
    /// (review run 1 of #317, findings 1 and 7): `EAGAIN` with the pod's
    /// tasks at its limit and `ENOMEM` with its memory at `memory.max` are
    /// the workload's, either without the pod at its limit the host's;
    /// `E2BIG` and a failed `execve` of the runner's shim are the host's; a
    /// workload program that cannot be executed stays the workload's.
    #[test]
    fn spawn_origin_forms() {
        use FaultOrigin::{Host, Workload};
        use boneli_sys::Error as E;
        const EAGAIN: i32 = 11;
        const ENOMEM: i32 = 12;
        const E2BIG: i32 = 7;
        let clone3 = |errno| E::Sys {
            call: "clone3",
            errno,
        };
        let step = |step, errno| E::Setup {
            step,
            index: 0,
            errno,
        };
        let full = AtLimit {
            tasks: true,
            memory: false,
        };
        let memory = AtLimit {
            tasks: false,
            memory: true,
        };
        let none = AtLimit::default();
        let shell = "/bin/sh";
        let shim = crate::SHIM_PATH;
        let rows = [
            // The pod's own processes filled its limit.
            (clone3(EAGAIN), shell, full, Workload),
            (step(Step::InnerClone, EAGAIN), shell, full, Workload),
            (step(Step::Forked, EAGAIN), shim, full, Workload),
            // A limit above the pod.
            (clone3(EAGAIN), shell, none, Host),
            (clone3(EAGAIN), shell, memory, Host),
            (step(Step::InnerClone, EAGAIN), shell, none, Host),
            (step(Step::Exec, EAGAIN), shell, none, Host),
            // The pod's memory at its limit, or the host's.
            (clone3(ENOMEM), shell, memory, Workload),
            (step(Step::Exec, ENOMEM), shell, memory, Workload),
            (E::Exec { errno: ENOMEM }, shell, memory, Workload),
            (clone3(ENOMEM), shell, full, Host),
            (step(Step::Exec, ENOMEM), shell, none, Host),
            // The runner sized the arguments.
            (step(Step::Exec, E2BIG), shell, full, Host),
            (E::Exec { errno: E2BIG }, shell, none, Host),
            // The runner's shim, missing or not executable.
            (step(Step::Exec, 2), shim, none, Host),
            (step(Step::Exec, 8), shim, none, Host),
            (E::Exec { errno: 13 }, shim, none, Host),
            // The workload's program, missing, not executable, a directory.
            (step(Step::Exec, 2), shell, none, Workload),
            (step(Step::Exec, 8), "/usr/bin/x", none, Workload),
            (step(Step::Exec, 13), "/run/boneli/shim2", none, Workload),
            (E::Exec { errno: 2 }, shell, full, Workload),
            // Neither the limits nor the program change the rest.
            (E::RelativeProgram("x".into()), shim, none, Workload),
            (step(Step::Seccomp, 1), shell, full, Host),
            (
                E::Sys {
                    call: "pipe2",
                    errno: EAGAIN,
                },
                shell,
                full,
                Host,
            ),
            (E::SetupTimeout(Duration::from_secs(1)), shell, full, Host),
        ];
        for (e, program, at, origin) in &rows {
            assert_eq!(
                spawn_origin(e, program, *at),
                *origin,
                "{e:?} {program} {at:?}"
            );
        }
    }

    /// The counts around a failed start: a limit shows only where both
    /// reads of its count succeeded and it rose; a count the kernel does
    /// not keep (`None`) shows none, so the failure is the host's (review
    /// run 2 of #317, finding 1).
    #[test]
    fn at_limit_between() {
        let counts = |pids, oom| LimitCounts { pids, oom };
        let none = AtLimit::default();
        let tasks = AtLimit {
            tasks: true,
            memory: false,
        };
        let memory = AtLimit {
            tasks: false,
            memory: true,
        };
        for (before, after, want) in [
            (counts(None, None), counts(None, None), none),
            (counts(Some(3), Some(4)), counts(Some(3), Some(4)), none),
            (counts(Some(3), Some(4)), counts(Some(4), Some(4)), tasks),
            (counts(Some(0), Some(0)), counts(Some(9), Some(0)), tasks),
            (counts(Some(3), Some(4)), counts(Some(3), Some(5)), memory),
            (
                counts(Some(3), Some(4)),
                counts(Some(4), Some(5)),
                AtLimit {
                    tasks: true,
                    memory: true,
                },
            ),
            // A count that went down is no hit, nor one read on one side.
            (counts(Some(4), Some(5)), counts(Some(3), Some(4)), none),
            (counts(None, None), counts(Some(9), Some(9)), none),
            (counts(Some(0), Some(0)), counts(None, None), none),
            (
                counts(Some(u64::MAX - 1), None),
                counts(Some(u64::MAX), None),
                tasks,
            ),
        ] {
            assert_eq!(
                AtLimit::between(before, after),
                want,
                "{before:?} {after:?}"
            );
        }
    }

    #[test]
    fn status_forms() {
        use boneli_sys::ExitStatus::{Exited, Signaled};
        assert_eq!(status(Exited(0)), ExitStatus::Code(0));
        assert_eq!(status(Exited(9)), ExitStatus::Code(9));
        assert_eq!(status(Signaled(9)), ExitStatus::Signal(9));
    }
}
