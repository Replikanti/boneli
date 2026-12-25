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
/// pod starts with every count at 0. A kill is the workload's only at the
/// pod's own memory limit ([`Counts::by_the_pods_limit`], ADR-132). Where
/// the pod's `oom` is 0 the memory ran out above it, at a limit of the
/// runner or an outer cgroup or on the host itself, and where it cannot be
/// read nothing shows whose limit it was: both are the host's, whatever the
/// keeper did. A kill at the pod's limit beside a keeper gap past
/// [`STALE_PERIODS`] is the host's too, as ADR-007 D8 (4) calls it
/// `KeeperStalled`: a starved keeper, whose page-cache throttling then
/// failed, is its first suspect. Kills that cannot be read are the host's.
pub(crate) fn oom_hit(counts: &Counts) -> Option<Hit> {
    let (processes, groups) = match &counts.kills {
        Ok(OomKills {
            processes: 0,
            groups: 0,
        }) => return None,
        Ok(kills) => (kills.processes, kills.groups),
        Err(e) => {
            return Some(Hit::host(format!(
                "the pod's OOM kills cannot be read: {e}"
            )));
        }
    };
    let at_the_pods = format!(
        "an OOM kill: the pod's memory limit killed {processes} processes ({groups} group kills)"
    );
    if counts.by_the_pods_limit() {
        return Some(Hit {
            why: at_the_pods,
            origin: FaultOrigin::Workload,
        });
    }
    Some(Hit::host(match &counts.own {
        Ok(0) => format!(
            "an OOM kill: memory ran out above the pod, at a limit of the runner or an outer \
             cgroup or on the host itself, and {processes} processes were killed ({groups} \
             group kills)"
        ),
        Ok(_) => format!(
            "{at_the_pods}; unverified, the statistics keeper had a gap of {} ms",
            counts.keeper.max_gap.as_millis()
        ),
        Err(e) => format!(
            "an OOM kill: {processes} processes were killed ({groups} group kills), and whose \
             limit was reached cannot be read: {e}"
        ),
    }))
}

/// Whose an anchor's end is (ADR-087, D2): the workload's when a verified
/// OOM group kill at the pod's own limit is counted
/// ([`Counts::by_the_pods_limit`], ADR-132), as a group kill
/// (`memory.oom.group` is 1 on every pod, ADR-042 D8) takes every process
/// of the pod, its anchors included, so that kill ended it; else the
/// host's, as an anchor runs no code of the workload's. A kill at a limit
/// above the pod leaves it the host's, as does one beside a keeper gap past
/// [`STALE_PERIODS`], a kill of single processes (`oom_group_kill` 0),
/// which says nothing of the anchor, and a count that cannot be read. The
/// counts are to be read after the look that found the anchor ended
/// ([`look_then_count`], #457): the kernel counts the group kill before it
/// kills the group, but after it has killed the first victim, which may be
/// the anchor.
pub(crate) fn anchor_end_origin(counts: &Counts) -> FaultOrigin {
    match &counts.kills {
        Ok(kills) if kills.groups > 0 && counts.by_the_pods_limit() => FaultOrigin::Workload,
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

/// One read of the pod's OOM counts, made by [`read_counts`].
#[derive(Debug)]
pub(crate) struct Counts {
    /// The kills in the pod, at whatever limit.
    pub(crate) kills: Result<OomKills, boneli_sys::Error>,
    /// How often the pod's own memory limit ran out (`oom`), read after
    /// `kills`.
    pub(crate) own: Result<u64, boneli_sys::Error>,
    /// The keeper's report, taken after both.
    pub(crate) keeper: KeeperReport,
}

/// Reads the pod's counts, the kills first and its own `oom` second
/// (ADR-132). For a kill at a cgroup's own limit the kernel counts `oom` on
/// it, then `oom_kill`, and only then `oom_group_kill`, so once the first
/// read shows such a kill its `oom` is there for the second. The other way
/// round, or in one read of the file, which prints `oom` first, a kill can
/// show without its `oom`, and the workload's own overrun would be the
/// host's.
pub(crate) fn read_counts(
    kills: impl FnOnce() -> Result<OomKills, boneli_sys::Error>,
    own: impl FnOnce() -> Result<u64, boneli_sys::Error>,
    keeper: impl FnOnce() -> KeeperReport,
) -> Counts {
    let kills = kills();
    let own = own();
    let keeper = keeper();
    Counts { kills, own, keeper }
}

impl Counts {
    /// Whether a kill these counts show is the workload's (ADR-132): the
    /// pod's own memory limit ran out, and the keeper is within its bound.
    /// The kernel counts `oom` on the cgroup whose limit ran out and on
    /// those above it, never below, so a pod killed at a limit above it, or
    /// because the host has no memory left, reads 0. A pod that reached its
    /// own limit without a kill and is later killed from above reads as its
    /// own overrun does, and is the workload's. A count that cannot be read
    /// shows no limit of the pod's.
    pub(crate) fn by_the_pods_limit(&self) -> bool {
        matches!(self.own, Ok(own) if own > 0)
            && self.keeper.max_gap <= STATS_KEEPER_PERIOD * STALE_PERIODS
    }

    /// Whether these counts leave open whose an ended anchor is: a kill at
    /// the pod's own limit is counted and no group kill is. Past the
    /// keeper's bound, and for a kill from above the pod, whose group kill
    /// may be counted above it only, the end is the host's whatever count
    /// follows.
    pub(crate) fn group_count_due(&self) -> bool {
        matches!(&self.kills, Ok(kills) if kills.processes > 0 && kills.groups == 0)
            && self.by_the_pods_limit()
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
/// shows. A count that cannot be read, a kill from above the pod, a cgroup
/// that is gone (`None`) and a keeper past its bound end the wait too. The last
/// read decides.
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

    /// Counts beside a keeper within its bound, or with the gap given.
    fn counts(
        kills: Result<OomKills, boneli_sys::Error>,
        own: Result<u64, boneli_sys::Error>,
        max_gap: Duration,
    ) -> Counts {
        Counts {
            kills,
            own,
            keeper: keeper(max_gap, None),
        }
    }

    fn unreadable<T>() -> Result<T, boneli_sys::Error> {
        Err(boneli_sys::Error::CgroupFile {
            file: "memory.events",
            errno: 5,
        })
    }

    /// The shapes a verified group kill gives an exec (CI of #317 at
    /// 1866e67f): the anchor seen ended, the exec's own setup cut by the
    /// kill before the anchor's end shows, its own error the host's, or the
    /// kill's count alone. Each is the workload's, the operation's words
    /// kept; beside a keeper gap the kill is unverified and the whole
    /// failure the host's.
    #[test]
    fn a_group_kill_decides_whatever_the_exec_said() {
        let fresh = counts(kills(3, 1), Ok(1), STATS_KEEPER_PERIOD);
        let stale = counts(
            kills(3, 1),
            Ok(1),
            STATS_KEEPER_PERIOD * STALE_PERIODS + Duration::from_millis(1),
        );
        let anchor = "the anchor of container \"app\"";
        let cut = |detail: &str| SandboxError::Failed {
            detail: format!("exec of \"/bin/sh\": {detail}"),
            origin: FaultOrigin::Host,
        };
        let setns = cut("setup step setns (item 0) failed: No such process (os error 3)");
        let report = cut("malformed setup report from the child: no listener message");
        for (what, counts, anchor_ended, operation, origin) in [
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
            let mut hits: Vec<Hit> = oom_hit(counts).into_iter().collect();
            let ended = anchor_end_origin(counts);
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
        let fresh = |kills| counts(kills, Ok(1), STATS_KEEPER_PERIOD);
        assert_eq!(oom_hit(&fresh(kills(0, 0))), None);
        for (p, g) in [(1, 0), (0, 1), (3, 1)] {
            let hit = oom_hit(&fresh(kills(p, g))).expect("a kill is a hit");
            assert!(hit.why.starts_with("an OOM kill"), "{hit:?}");
            assert!(!hit.why.contains("unverified"), "{hit:?}");
            assert_eq!(hit.origin, FaultOrigin::Workload, "{hit:?}");
        }
        // A counter that cannot be read is no evidence of no kill.
        let hit = oom_hit(&fresh(unreadable())).expect("a hit");
        assert_eq!(hit.origin, FaultOrigin::Host, "{hit:?}");
    }

    #[test]
    fn oom_is_unverified_past_ten_keeper_periods() {
        let at = |ms| oom_hit(&counts(kills(1, 1), Ok(1), Duration::from_millis(ms)));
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
        let oom = oom_hit(&counts(kills(1, 0), Ok(1), STATS_KEEPER_PERIOD)).expect("a hit");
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
    /// other end of an anchor stays the host's, a group kill at a limit
    /// above the pod included (#460).
    #[test]
    fn an_anchor_ended_by_a_verified_group_kill_is_the_workloads() {
        use FaultOrigin::{Host, Workload};
        let fresh = STATS_KEEPER_PERIOD;
        let ten = STATS_KEEPER_PERIOD * 10;
        let stale = ten + Duration::from_millis(1);
        for (what, counts, origin) in [
            ("a group kill", counts(kills(3, 1), Ok(1), fresh), Workload),
            ("no kill", counts(kills(0, 0), Ok(0), fresh), Host),
            // Single processes killed: nothing says the anchor was one.
            ("single kills", counts(kills(2, 0), Ok(1), fresh), Host),
            ("a gap of 50 ms", counts(kills(3, 1), Ok(1), ten), Workload),
            ("a gap of 51 ms", counts(kills(3, 1), Ok(1), stale), Host),
            ("no kill count", counts(unreadable(), Ok(1), fresh), Host),
            ("from above", counts(kills(3, 1), Ok(0), fresh), Host),
            (
                "no own count",
                counts(kills(3, 1), unreadable(), fresh),
                Host,
            ),
        ] {
            assert_eq!(anchor_end_origin(&counts), origin, "{what}: {counts:?}");
        }
    }

    /// Whose a kill is and what the detail says of it, for every form of
    /// the three counts (ADR-132, #460): the workload's only where the
    /// pod's own `oom` is above 0 beside a keeper within its bound.
    #[test]
    fn the_origin_of_a_kill_from_the_counts() {
        let ms = Duration::from_millis;
        assert_eq!(STATS_KEEPER_PERIOD * STALE_PERIODS, ms(50));
        let every_kills = [Some((0, 0)), Some((1, 0)), Some((0, 1)), Some((3, 1)), None];
        let every_own = [Some(0), Some(1), Some(u64::MAX), None];
        let (mut none, mut workload, mut host) = (0, 0, 0);
        for read in every_kills {
            for own in every_own {
                for gap in [50, 51] {
                    let what = format!("kills {read:?}, oom {own:?}, gap {gap} ms");
                    let hit = oom_hit(&counts(
                        read.map_or_else(unreadable, |(p, g)| kills(p, g)),
                        own.map_or_else(unreadable, Ok),
                        ms(gap),
                    ));
                    let Some((p, g)) = read else {
                        host += 1;
                        let hit = hit.expect("a count that cannot be read is a hit");
                        assert_eq!(hit.origin, FaultOrigin::Host, "{what}: {hit:?}");
                        assert!(
                            hit.why.starts_with("the pod's OOM kills cannot be read: "),
                            "{what}: {hit:?}"
                        );
                        continue;
                    };
                    if (p, g) == (0, 0) {
                        none += 1;
                        assert_eq!(hit, None, "{what}");
                        continue;
                    }
                    let hit = hit.unwrap_or_else(|| panic!("{what}: a kill is a hit"));
                    let at_the_pods = format!(
                        "an OOM kill: the pod's memory limit killed {p} processes ({g} group kills)"
                    );
                    let (origin, why) = match own {
                        Some(0) => (
                            FaultOrigin::Host,
                            format!(
                                "an OOM kill: memory ran out above the pod, at a limit of the \
                                 runner or an outer cgroup or on the host itself, and {p} \
                                 processes were killed ({g} group kills)"
                            ),
                        ),
                        Some(_) if gap == 50 => (FaultOrigin::Workload, at_the_pods),
                        Some(_) => (
                            FaultOrigin::Host,
                            format!(
                                "{at_the_pods}; unverified, the statistics keeper had a gap of \
                                 51 ms"
                            ),
                        ),
                        None => (
                            FaultOrigin::Host,
                            format!(
                                "an OOM kill: {p} processes were killed ({g} group kills), and \
                                 whose limit was reached cannot be read: {}",
                                unreadable::<u64>().expect_err("an error")
                            ),
                        ),
                    };
                    match origin {
                        FaultOrigin::Host => host += 1,
                        FaultOrigin::Workload => workload += 1,
                    }
                    assert_eq!(hit, Hit { why, origin }, "{what}");
                }
            }
        }
        assert_eq!((none, workload, host), (8, 6, 26));
    }

    /// A model of the kernel at the pod's own limit, in its order: `oom`,
    /// the victim's kill, the group kill, the rest of the pod. The kills
    /// are read first ([`read_counts`]), so whatever two moments the reads
    /// fall on, a kill that shows is the workload's; read the other way
    /// round, three of the pairs would be the host's.
    #[test]
    fn the_own_count_is_read_after_the_kills() {
        let states = [(0, 0, 0), (1, 0, 0), (1, 1, 0), (1, 1, 1), (1, 3, 1)];
        let (mut none, mut workload) = (0, 0);
        for first in 0..states.len() {
            for second in first..states.len() {
                // The clock of the kernel: `first` at the first read,
                // whichever it is, `second` at the next.
                let now = Cell::new(first);
                let read = || {
                    let state = states[now.get()];
                    now.set(second);
                    state
                };
                let counts = read_counts(
                    || {
                        let (_, processes, groups) = read();
                        kills(processes, groups)
                    },
                    || Ok(read().0),
                    || keeper(STATS_KEEPER_PERIOD, None),
                );
                let (_, processes, _) = states[first];
                match oom_hit(&counts) {
                    None => {
                        none += 1;
                        assert_eq!(processes, 0, "states {first} and {second}");
                    }
                    Some(hit) => {
                        workload += 1;
                        assert_eq!(
                            hit.origin,
                            FaultOrigin::Workload,
                            "states {first} and {second}: {hit:?}"
                        );
                    }
                }
            }
        }
        assert_eq!((none, workload), (9, 6));
    }

    /// What the checks make of the anchors and the counts, as `Pod::check`
    /// does: whose the failure is and its detail, `None` where none hit.
    fn judged(anchors: Looked, counts: Option<Counts>) -> Option<(FaultOrigin, String)> {
        let mut hits = Vec::new();
        let mut ended = FaultOrigin::Host;
        match counts {
            Some(counts) => {
                ended = anchor_end_origin(&counts);
                hits.extend(oom_hit(&counts));
                hits.extend(keeper_hit(&counts.keeper));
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

    /// Kills at the pod's own limit, beside a keeper within its bound.
    fn fresh_counts(processes: u64, groups: u64) -> Option<Counts> {
        let own = u64::from((processes, groups) != (0, 0));
        Some(counts(
            kills(processes, groups),
            Ok(own),
            STATS_KEEPER_PERIOD,
        ))
    }

    /// Kills at a limit above the pod, beside a keeper within its bound.
    fn from_above(processes: u64, groups: u64) -> Option<Counts> {
        Some(counts(kills(processes, groups), Ok(0), STATS_KEEPER_PERIOD))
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

    /// A kill from a limit above the pod (#460): the kernel writes the same
    /// counts in the same order but the pod's own `oom`, which stays 0, and
    /// with `memory.oom.group` set above the pod too it counts the group
    /// kill there, never on the pod. Whatever two moments the check's look
    /// and its read fall on, a kill that shows is the host's, at once: a
    /// wait for the group count would be for nothing.
    #[test]
    fn a_kill_from_above_is_the_hosts_at_every_point_of_the_checks() {
        type State = (u64, u64, bool);
        let other: &[State] = &[(0, 0, false), (1, 0, false), (1, 1, false), (3, 1, true)];
        let anchor: &[State] = &[(0, 0, false), (1, 0, false), (1, 0, true), (1, 1, true)];
        let group_above: &[State] = &[(0, 0, false), (1, 0, false), (3, 0, true)];
        let mut cases = 0;
        for (script, states) in [
            ("another process", other),
            ("the anchor", anchor),
            ("the group kill counted above", group_above),
        ] {
            for first in 0..states.len() {
                for second in first..states.len() {
                    cases += 1;
                    let what = format!("{script}, states {first} and {second}");
                    let (_, _, ended) = states[first];
                    let (processes, groups, _) = states[second];
                    let (anchors, counts) = look_then_count(
                        || one_anchor(ended),
                        || from_above(processes, groups),
                        || panic!("{what}: waits for nothing"),
                    );
                    let got = judged(anchors, counts);
                    if (processes, groups) == (0, 0) {
                        assert_eq!(got, None, "{what}");
                        continue;
                    }
                    let (origin, why) = got.expect("a kill is a hit");
                    assert_eq!(origin, FaultOrigin::Host, "{what}: {why}");
                    assert!(why.contains("above the pod"), "{what}: {why}");
                }
            }
        }
        assert_eq!(cases, 26);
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
    /// verdict: an anchor ended, a kill counted at the pod's own limit
    /// (#460), no group kill, a keeper within its bound (#457). Every other pod is judged at once.
    #[test]
    fn the_checks_wait_only_where_a_group_count_is_due() {
        use FaultOrigin::{Host, Workload};
        let ten = STATS_KEEPER_PERIOD * STALE_PERIODS;
        assert_eq!(ten, Duration::from_millis(50));
        let at = |kills, own, max_gap| Some(counts(kills, own, max_gap));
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
                at(unreadable(), Ok(1), STATS_KEEPER_PERIOD),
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
                at(kills(1, 0), Ok(1), ten),
                true,
                Some(Host),
            ),
            (
                "a keeper gap of 51 ms",
                anchors(&[true]),
                at(kills(1, 0), Ok(1), ten + Duration::from_millis(1)),
                false,
                Some(Host),
            ),
            (
                "a kill from above",
                anchors(&[true]),
                from_above(1, 0),
                false,
                Some(Host),
            ),
            (
                "a kill, no own count",
                anchors(&[true]),
                at(kills(1, 0), unreadable(), STATS_KEEPER_PERIOD),
                false,
                Some(Host),
            ),
            (
                "a kill from above, no anchor ended",
                anchors(&[false]),
                from_above(1, 0),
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
        let at = |kills, own, max_gap| Some(counts(kills, own, max_gap));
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
                    at(unreadable(), Ok(1), STATS_KEEPER_PERIOD),
                ],
                FaultOrigin::Host,
                "the pod's OOM kills cannot be read",
            ),
            (
                "the own count unreadable",
                [
                    fresh_counts(1, 0),
                    at(kills(4, 1), unreadable(), STATS_KEEPER_PERIOD),
                ],
                FaultOrigin::Host,
                "whose limit was reached cannot be read",
            ),
            (
                // Not a kernel's: `oom` never goes down. The last read
                // decides even so.
                "the own count 0",
                [fresh_counts(1, 0), from_above(4, 1)],
                FaultOrigin::Host,
                "memory ran out above the pod",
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
                    at(kills(1, 0), Ok(1), ten),
                    at(kills(4, 1), Ok(1), ten + Duration::from_millis(1)),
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
