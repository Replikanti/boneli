//! cgroups v2 (ADR-007, D8): delegation, limits written before any
//! process enters, the limits holding, the cgroup namespace rooted at the
//! sandbox's cgroup, and cleanup.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boneli_sys::{
    Cgroup, CpuMax, Error, ExitStatus, KeeperReport, Limits, Mount, OomKills, Parent, Root,
    STATS_KEEPER_PERIOD, Spec, Stdio, Step, spawn,
};

use crate::support::cgroup::{self, highest_wbytes, highest_wbytes_of, keyed, read};
use crate::support::rootfs::{Fixture, inside};
use crate::support::{self, dev_null, ids, report, run_probe_in, wait_bounded};

/// The default fixture mounts plus the sandbox's cgroup, read-only at
/// `/sys/fs/cgroup`.
fn root_with_cgroup(fixture: &Fixture) -> Root {
    let mut mounts = fixture.mounts();
    mounts.push(Mount::Cgroup2 {
        target: inside("/sys/fs/cgroup"),
    });
    fixture.root_with(vec![fixture.layer.clone()], mounts)
}

fn spec<'a>(root: Root, cgroup: &'a Cgroup, program: &str, args: &[&str]) -> Spec<'a> {
    Spec {
        program: PathBuf::from(program),
        args: args.iter().map(OsString::from).collect(),
        env: Vec::new(),
        stdio: Stdio {
            stdin: dev_null(),
            stdout: dev_null(),
            stderr: dev_null(),
        },
        ids: ids(0, 0),
        setup_timeout: support::SETUP_TIMEOUT,
        root,
        cgroup,
    }
}

fn limits(memory_max: u64, pids_max: u64, cpu: (u64, u64)) -> Limits {
    Limits {
        memory_max,
        memory_swap_max: 0,
        pids_max,
        cpu: CpuMax {
            quota_us: cpu.0,
            period_us: cpu.1,
        },
    }
}

fn populated(cg: &Cgroup) -> u64 {
    keyed(&read(cg, "cgroup.events"), "populated")
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids)"]
fn limit_files_render_and_read_back() {
    // 33554433 is one byte over 32 MiB: the kernel rounds memory limits
    // down to a page, and create's read-back accepts exactly that.
    let cg = cgroup::create("render", &limits(33_554_433, 7, (50_000, 100_000)));
    assert_eq!(read(&cg, "memory.max").trim(), "33554432");
    assert_eq!(read(&cg, "cpu.max").trim(), "50000 100000");
    assert_eq!(read(&cg, "pids.max").trim(), "7");
    assert_eq!(read(&cg, "io.max"), "", "no IO limit (ADR-046)");
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), user namespaces"]
fn limits_written_before_entry() {
    let mut l = limits(48 << 20, 17, (30_000, 60_000));
    l.memory_swap_max = 1 << 20;
    let cg = cgroup::create("before-entry", &l);
    // Nothing has entered yet, and every limit is already in place.
    assert_eq!(read(&cg, "cgroup.procs").trim(), "", "no process yet");
    assert_eq!(populated(&cg), 0);
    assert_eq!(read(&cg, "memory.max").trim(), (48u64 << 20).to_string());
    assert_eq!(
        read(&cg, "memory.swap.max").trim(),
        (1u64 << 20).to_string()
    );
    assert_eq!(read(&cg, "memory.oom.group").trim(), "1");
    assert_eq!(read(&cg, "cgroup.max.descendants").trim(), "0");
    assert_eq!(read(&cg, "cgroup.max.depth").trim(), "0");
    assert_eq!(read(&cg, "pids.max").trim(), "17");
    assert_eq!(read(&cg, "cpu.max").trim(), "30000 60000");
    assert_eq!(read(&cg, "io.max"), "", "no IO limit (ADR-046)");
    // And the workload starts inside them: the probe reads its own view.
    let fixture = Fixture::new("before-entry");
    let p = run_probe_in(
        "read",
        ids(0, 0),
        &[("BONELI_PROBE_FILES", "/sys/fs/cgroup/pids.max")],
        root_with_cgroup(&fixture),
        &cg,
    );
    p.assert_ok();
    assert_eq!(
        p.get("file:/sys/fs/cgroup/pids.max").trim(),
        "17",
        "{}",
        p.raw
    );
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: cgroup v2 delegation (memory), user namespaces"]
fn memory_limit_kills_whole_group() {
    // memory.max 32 MiB without swap; PID 1 of the sandbox forks a child
    // that touches 64 MiB (twice the limit) one byte per page and waits.
    // With memory.oom.group the OOM kill takes PID 1 too; without it only
    // the child would die and PID 1 would exit 0.
    let mut l = limits(32 << 20, 16, (100_000, 100_000));
    l.memory_swap_max = 0;
    let cg = cgroup::create("oom", &l);
    let fixture = Fixture::new("oom");
    let p = run_probe_in(
        "oom",
        ids(0, 0),
        &[("BONELI_PROBE_SIZE", &(64u64 << 20).to_string())],
        fixture.root(),
        &cg,
    );
    assert_eq!(
        p.status,
        ExitStatus::Signaled(libc::SIGKILL),
        "PID 1 was not killed with its child: {}",
        p.raw
    );
    let events = read(&cg, "memory.events");
    assert!(keyed(&events, "oom_group_kill") >= 1, "{events}");
    assert!(keyed(&events, "oom_kill") >= 2, "both processes: {events}");
    cg.destroy().expect("destroy");
}

/// `Cgroup::oom_kills` counts the group kill and `Cgroup::memory_oom_events`
/// the cgroup's own limit that ran out, also after a workload took the
/// file's mode away (ADR-042, D8; ADR-132): nothing before, all three
/// counts after.
#[test]
#[ignore = "host: cgroup v2 delegation (memory), user namespaces"]
fn oom_count_survives_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let mut l = limits(32 << 20, 16, (100_000, 100_000));
    l.memory_swap_max = 0;
    let cg = cgroup::create("oom-count", &l);
    let none = OomKills {
        processes: 0,
        groups: 0,
    };
    assert_eq!(cg.oom_kills().expect("read the counts"), none);
    assert_eq!(cg.memory_oom_events().expect("read oom"), 0);
    std::fs::set_permissions(
        cg.path().join("memory.events"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("chmod memory.events");
    let by_name = std::fs::read(cg.path().join("memory.events"));
    assert_eq!(
        by_name.map_err(|e| e.raw_os_error()),
        Err(Some(libc::EACCES)),
        "only the held descriptor can read"
    );
    let fixture = Fixture::new("oom-count");
    // A run within the limit kills nothing.
    let p = run_probe_in("pids", ids(0, 0), &[], fixture.root(), &cg);
    p.assert_ok();
    assert_eq!(cg.oom_kills().expect("read the counts"), none);
    assert_eq!(cg.memory_oom_events().expect("read oom"), 0);
    let p = run_probe_in(
        "oom",
        ids(0, 0),
        &[("BONELI_PROBE_SIZE", &(64u64 << 20).to_string())],
        fixture.root(),
        &cg,
    );
    assert_eq!(p.status, ExitStatus::Signaled(libc::SIGKILL), "{}", p.raw);
    let first = cg.oom_kills().expect("read the counts");
    assert!(first.groups >= 1 && first.processes >= 2, "{first:?}");
    assert!(cg.memory_oom_events().expect("read oom") >= 1, "{first:?}");
    let again = cg.oom_kills().expect("read the counts again");
    assert_eq!(again, first, "a read changes nothing");
    cg.destroy().expect("destroy");
}

/// An OOM kill that took one process only is seen too: with
/// `memory.oom.group` back at 0, as a workload with a cgroup2 mount of its
/// own could set it, PID 1 survives its child and no group kill is counted
/// (review run 1 of part 5).
#[test]
#[ignore = "host: cgroup v2 delegation (memory), user namespaces"]
fn oom_kill_without_the_group_is_seen() {
    let mut l = limits(32 << 20, 16, (100_000, 100_000));
    l.memory_swap_max = 0;
    let cg = cgroup::create("oom-no-group", &l);
    let before = cg.oom_kills().expect("read the counts");
    let oom_before = cg.memory_oom_events().expect("read the oom count");
    std::fs::write(cg.path().join("memory.oom.group"), "0").expect("memory.oom.group 0");
    let fixture = Fixture::new("oom-no-group");
    let p = run_probe_in(
        "oom",
        ids(0, 0),
        &[("BONELI_PROBE_SIZE", &(64u64 << 20).to_string())],
        fixture.root(),
        &cg,
    );
    let events = read(&cg, "memory.events");
    assert_eq!(keyed(&events, "oom_group_kill"), 0, "{events}");
    assert!(keyed(&events, "oom_kill") >= 1, "{events}\n{}", p.raw);
    let after = cg.oom_kills().expect("read the counts");
    assert_ne!(after, before, "the kill is not seen: {events}");
    assert_eq!(after.groups, 0, "{events}");
    // The limit that refused the charge was this cgroup's own (ADR-087,
    // D2).
    let oom_after = cg.memory_oom_events().expect("read the oom count");
    assert!(oom_after > oom_before, "{oom_before} {oom_after}: {events}");
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: cgroup v2 delegation (pids), user namespaces"]
fn pids_limit_exact() {
    let cg = cgroup::create("pids", &limits(256 << 20, 8, (100_000, 100_000)));
    let fixture = Fixture::new("pids");
    let p = run_probe_in("pids", ids(0, 0), &[], fixture.root(), &cg);
    p.assert_ok();
    // pids.max counts tasks, and libtest may run the probe on a thread.
    let threads: u64 = p.get("threads").parse().expect("threads");
    assert!((1..8).contains(&threads), "{}", p.raw);
    assert_eq!(
        p.get("children"),
        (8 - threads).to_string(),
        "exactly 8 - T children: {}",
        p.raw
    );
    assert_eq!(p.get("fork_errno"), libc::EAGAIN.to_string(), "{}", p.raw);
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu), user namespaces"]
fn cpu_limit_throttles() {
    // CPU_QUOTA_US per CPU_PERIOD_US, four spinning threads, judged from
    // the host by the kernel's own count of periods, not by a wall time
    // (#165). The kernel refills the quota only where it counts a period
    // (`nr_periods`), so the usage stays within one quota per counted
    // period plus the one the group started with, at any host load; without
    // a limit it counts none. The bound is checked at every poll, so a
    // limit that does not hold fails at once. The periods and the throttled
    // ones that decide are counted from the moment the spinners run, so the
    // setup, which runs on debt, cannot supply them.
    //
    // The quota used to be half a CPU, which the group never reached where
    // its share of a busy host was smaller (0.12 to 0.22 CPU, measured), so
    // the limit was not tested. This one is 0.05 CPU.
    //
    // What a pass shows depends on the host. It always shows that a limit
    // is in force (the kernel counted periods and throttled the spinners)
    // and that the group stayed within the bound. Every period allows one
    // more quota, used or not, so a wrong quota, twice the value for
    // example, is seen only where the group gets the CPU to use it: an idle
    // host, not one that starves it. That the value written is the one
    // asked for is pinned by the read-backs, `limit_files_render_and_read_back`
    // and `limits_written_before_entry`, at any load. A host that never lets
    // the spinners use up one quota fails the test with "host starved the
    // probe".
    //
    // The run excludes the other sandbox runs of this binary.
    let _alone = support::exclusive();
    // Declared before the cgroup, as in destroy_lifts_cpu_throttle: a panic
    // drops the cgroup first, which lifts cpu.max, then reaps the child.
    let mut spinner = None;
    let cg = cgroup::create("cpu", &limits(256 << 20, 16, (CPU_QUOTA_US, CPU_PERIOD_US)));
    let fixture = Fixture::new("cpu");
    let s = spin_spec(&fixture, &cg);
    let start = Instant::now();
    let child = spinner.insert(spawn(&s).expect("spawn the spinner"));
    let spawned = start.elapsed();
    drop(s);
    let pid = child.pid();
    let spinning = wait_for_cpu("the spinners to start", || {
        assert_ne!(populated(&cg), 0, "the probe ended before its spin");
        let n = spinners(pid);
        (n == SPINNERS).then_some(()).ok_or(format!(
            "host starved the probe before its spin, {n} spinners"
        ))
    });
    let spun = Instant::now();
    let base = CpuStat::read(&cg);
    let mut throttled_after = None;
    let mut last = String::new();
    let held = wait_for_cpu("the CPU limit to show", || {
        assert_ne!(populated(&cg), 0, "the probe ended in its spin");
        let now = CpuStat::read(&cg);
        let (periods, throttled) = now.since(&base);
        if throttled >= 1 {
            throttled_after.get_or_insert_with(|| spun.elapsed());
        }
        last = format!(
            "{now:?} (bound {}), of those before the spin {base:?}",
            cpu_bound(now.nr_periods)
        );
        match cpu_verdict(&base, &now) {
            CpuVerdict::Held => Ok(()),
            CpuVerdict::Undecided => Err(format!("{}: {last}", cpu_undecided(periods, throttled))),
            CpuVerdict::Exceeded => panic!(
                "the CPU limit does not hold: {last} after {:?}",
                start.elapsed()
            ),
        }
    });
    report(&format!(
        "cpu_limit_throttles: spawn took {spawned:?}, {SPINNERS} spinners after {spinning:?}, throttled {throttled_after:?} and decided {held:?} after that: {last}"
    ));
    cg.destroy().expect("destroy");
    assert_eq!(
        wait_bounded(child, CPU_REAP),
        ExitStatus::Signaled(libc::SIGKILL),
        "the probe ended by itself"
    );
}

/// The quota of `cpu_limit_throttles` per [`CPU_PERIOD_US`]: 0.05 CPU, a
/// share that a starved group still gets. The setup runs under it too; it
/// used at most 24,097 us (measured for #151), five periods.
const CPU_QUOTA_US: u64 = 5_000;
/// Its period, the kernel's default.
const CPU_PERIOD_US: u64 = 100_000;
/// What the group may use over the refilled quota: the kernel work of the
/// setup runs on debt (24,097 us, the largest setup measured for #151), and
/// each of the probe's six tasks (main, libtest's thread, four spinners)
/// can run until the next tick (4 ms at HZ 250) before it is throttled:
/// 24,097 + 6 x 4,000 = 48,097, rounded up.
const CPU_SLACK_US: u64 = 50_000;
/// The periods of the spin the test waits for. A group that gets twice its
/// quota in every period is over the bound from
/// P > 1 + CPU_SLACK_US / CPU_QUOTA_US = 11 periods on; at 20 it used
/// 200,000 us against 155,000.
const CPU_PERIODS: u64 = 20;

/// The counters of a group's `cpu.stat`. The kernel prints the usage before
/// the periods, so a period that ends in between only raises the bound.
#[derive(Debug, Clone, Copy)]
struct CpuStat {
    usage_usec: u64,
    nr_periods: u64,
    nr_throttled: u64,
}

impl CpuStat {
    fn read(cg: &Cgroup) -> CpuStat {
        let stat = read(cg, "cpu.stat");
        CpuStat {
            usage_usec: keyed(&stat, "usage_usec"),
            nr_periods: keyed(&stat, "nr_periods"),
            nr_throttled: keyed(&stat, "nr_throttled"),
        }
    }

    /// The periods and the throttled periods since `base`.
    fn since(&self, base: &CpuStat) -> (u64, u64) {
        (
            self.nr_periods.saturating_sub(base.nr_periods),
            self.nr_throttled.saturating_sub(base.nr_throttled),
        )
    }
}

/// What the group's `cpu.stat` shows so far.
#[derive(Debug, PartialEq, Eq)]
enum CpuVerdict {
    /// [`CPU_PERIODS`] periods of the spin, at least one throttled, within
    /// the bound: a limit is in force and was not exceeded.
    Held,
    /// Over the bound: the limit does not hold.
    Exceeded,
    /// Within the bound and not decided yet.
    Undecided,
}

/// The most CPU time the group may have used after `nr_periods` periods:
/// the quota it started with, one per refill, and [`CPU_SLACK_US`]. Over the
/// group's whole life, the setup included: what the group had not used of
/// earlier quotas when the spin began has no bound of its own that holds on
/// any number of CPUs (the kernel leaves up to 1 ms on each CPU that went
/// idle and up to one 5 ms slice on each that still has a runnable task).
fn cpu_bound(nr_periods: u64) -> u64 {
    CPU_QUOTA_US
        .saturating_mul(nr_periods.saturating_add(1))
        .saturating_add(CPU_SLACK_US)
}

/// `base`: the counters when the spin began.
fn cpu_verdict(base: &CpuStat, now: &CpuStat) -> CpuVerdict {
    let (periods, throttled) = now.since(base);
    if now.usage_usec > cpu_bound(now.nr_periods) {
        CpuVerdict::Exceeded
    } else if periods >= CPU_PERIODS && throttled >= 1 {
        CpuVerdict::Held
    } else {
        CpuVerdict::Undecided
    }
}

/// Why a group did not decide within the hang bound, from the periods and
/// the throttled periods of its spin.
fn cpu_undecided(periods: u64, throttled: u64) -> &'static str {
    if periods == 0 {
        "no bandwidth limit is in force, or the spinners got no CPU at all: the kernel counted \
         no period"
    } else if throttled == 0 {
        "host starved the probe: it never used up its quota, so the limit was not tested; \
         rerun on a host with 0.05 CPU to spare"
    } else {
        "too few periods: the group was throttled, but the kernel counted fewer periods than \
         the test needs"
    }
}

#[test]
fn cpu_verdicts() {
    let stat = |(usage_usec, nr_periods, nr_throttled)| CpuStat {
        usage_usec,
        nr_periods,
        nr_throttled,
    };
    let at = |base, now| cpu_verdict(&stat(base), &stat(now));
    for (usage, periods, throttled, verdict) in [
        // 5,000 x 21 + 50,000, inclusive.
        (155_000, 20, 1, CpuVerdict::Held),
        (155_001, 20, 1, CpuVerdict::Exceeded),
        // Never throttled.
        (155_000, 20, 0, CpuVerdict::Undecided),
        (0, 20, 0, CpuVerdict::Undecided),
        // Too few periods, whatever the throttling.
        (110_000, 19, 19, CpuVerdict::Undecided),
        (150_000, 19, 1, CpuVerdict::Undecided),
        (150_001, 19, 1, CpuVerdict::Exceeded),
        // Before the first period: the first quota and the slack.
        (55_000, 0, 0, CpuVerdict::Undecided),
        (55_001, 0, 0, CpuVerdict::Exceeded),
        // A quota doubled in every period is over the bound from 12 periods
        // on, so it never reaches Held.
        (11 * 10_000, 11, 11, CpuVerdict::Undecided),
        (12 * 10_000, 12, 12, CpuVerdict::Exceeded),
        // No overflow.
        (u64::MAX, 20, 1, CpuVerdict::Exceeded),
        (u64::MAX, u64::MAX, 1, CpuVerdict::Held),
        (0, u64::MAX, u64::MAX, CpuVerdict::Held),
    ] {
        assert_eq!(
            at((0, 0, 0), (usage, periods, throttled)),
            verdict,
            "({usage}, {periods}, {throttled})"
        );
    }
    // The setup took 40 periods, 3 of them throttled: they decide nothing.
    let base = (30_000, 40, 3);
    assert_eq!(at(base, (30_000, 40, 3)), CpuVerdict::Undecided);
    assert_eq!(at(base, (90_000, 60, 3)), CpuVerdict::Undecided);
    assert_eq!(at(base, (90_000, 59, 4)), CpuVerdict::Undecided);
    assert_eq!(at(base, (90_000, 60, 4)), CpuVerdict::Held);
    // The bound is the whole life's: 5,000 x 61 + 50,000.
    assert_eq!(at(base, (355_000, 60, 4)), CpuVerdict::Held);
    assert_eq!(at(base, (355_001, 60, 4)), CpuVerdict::Exceeded);
    // Counters that went back read as none.
    assert_eq!(at(base, (0, 0, 0)), CpuVerdict::Undecided);
}

#[test]
fn cpu_starved_messages() {
    for (periods, throttled, message) in [
        (0, 0, "no bandwidth limit is in force"),
        (1, 0, "host starved the probe"),
        (u64::MAX, 0, "host starved the probe"),
        (1, 1, "too few periods"),
        (CPU_PERIODS - 1, CPU_PERIODS - 1, "too few periods"),
    ] {
        let m = cpu_undecided(periods, throttled);
        assert!(m.starts_with(message), "({periods}, {throttled}): {m}");
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (memory), a block device behind the target dir"]
fn buffered_writes_at_floor_are_not_killed() {
    // The keeper's floor F = 64 MiB, the smallest memory.max its period
    // protects (ADR-007 D8), 2F written, retried like the test below.
    let _alone = support::exclusive();
    buffered_assert_retrying("buffered_writes_at_floor_are_not_killed", || {
        buffered_case(KEEPER_FLOOR, 2 * KEEPER_FLOOR)
    });
}

#[test]
#[ignore = "host: cgroup v2 delegation (memory), a block device behind the target dir"]
fn buffered_writes_without_io_max_are_not_killed() {
    // 256 MiB, 512 MiB buffered. The probe writes without a sync in its
    // loop, so only the kernel writes the data back. Without reads of
    // memory.stat the 7.0 kernels of CI killed it in 47 of 54 runs, because
    // dirty throttling judged it by stale memcg statistics (#54, ADR-007
    // D8: M1, N0); the sandbox's statistics keeper keeps them fresh. The
    // name is from when a sandbox could have an io.max limit (ADR-007 cites
    // it); none has now (ADR-046). Nothing limits the rate, so there is no
    // time bound, and the write can drain before the loop's statistics are
    // read, which makes a run inconclusive ([`buffered_inconclusive`]); it
    // is then retried with a fresh cgroup and keeper (#142).
    let _alone = support::exclusive();
    buffered_assert_retrying("buffered_writes_without_io_max_are_not_killed", || {
        buffered_case(IO_BUF_MEMORY_MAX, IO_BUF_SIZE)
    });
}

/// What `buffered_writes_without_io_max_are_not_killed` writes: 512 MiB.
const IO_BUF_SIZE: u64 = 512 << 20;
/// Its `memory.max`: 256 MiB, the harness's `MEMORY_MAX`.
const IO_BUF_MEMORY_MAX: u64 = 256 << 20;
/// The smallest `memory.max` the statistics keeper protects (ADR-007 D8,
/// #54 M3, rule R-S1).
const KEEPER_FLOOR: u64 = 64 << 20;
/// Hang bound of the buffered writer in its own time
/// ([`support::wait_own`]): 24 times its slowest measured run (5 s, on an
/// idle host, where own time is about wall time). In wall time a starved
/// host stretched its loop to 88 s and the run past 120 s at 100 %/16×2
/// (#165, #178); own time leaves out what the writer spent waiting for a
/// CPU, so the same run finishes. A hang still ends at the wall-clock
/// ceiling of 2.5 times this, 5 min ([`support::own_wait_ceiling`]).
const IO_BUF_HANG: Duration = Duration::from_secs(120);

/// Cap of the wait for the keeper's next read after the writer's end
/// ([`keeper_resume`]), in wall time: the wait ends at
/// [`KEEPER_RESUME_TICKS`] witness ticks, and this only stops a witness
/// that gets fewer than 200 / 120 = 1.67 ticks per second from holding the
/// test. A wait it ends judges nothing ([`resume_unjudged`]).
const KEEPER_RESUME_CAP: Duration = Duration::from_secs(120);

/// Whether files in `dir` are written back to a disk, else why not: on
/// tmpfs they are memory the sandbox is charged for, and the writer is
/// OOM-killed whatever the keeper does.
fn on_a_disk(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .dev();
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).expect("no NUL");
    // SAFETY: c is NUL-terminated and st is storage for one statfs.
    let rc = unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!("statfs {}: {e}", dir.display()));
    }
    // SAFETY: statfs succeeded, so it filled st.
    let magic = unsafe { st.assume_init() }.f_type as u64;
    if disk_backed(libc::major(dev), magic) {
        Ok(())
    } else {
        Err(format!(
            "{} is on device {}:{} with file system type {magic:#x}",
            dir.display(),
            libc::major(dev),
            libc::minor(dev)
        ))
    }
}

/// `BTRFS_SUPER_MAGIC`, `include/uapi/linux/magic.h`.
const BTRFS_MAGIC: u64 = 0x9123_683E;

/// A file system on a block device has that device's number; one with an
/// anonymous number (major 0) is on none, btrfs excepted.
fn disk_backed(major: u32, magic: u64) -> bool {
    major != 0 || magic == BTRFS_MAGIC
}

#[test]
fn buffered_tests_need_a_disk() {
    const TMPFS: u64 = 0x0102_1994;
    const EXT4: u64 = 0xEF53;
    assert!(disk_backed(8, EXT4));
    assert!(disk_backed(259, EXT4));
    assert!(disk_backed(0, BTRFS_MAGIC));
    assert!(!disk_backed(0, TMPFS));
    assert!(!disk_backed(0, EXT4));
    // procfs is on no disk anywhere.
    let why = on_a_disk(Path::new("/proc/self")).expect_err("no disk");
    assert!(why.contains("/proc/self is on device 0:"), "{why}");
    assert!(why.contains("file system type 0x9fa0"), "{why}");
    assert!(on_a_disk(Path::new("/no-such-dir")).is_err());
}

/// Runs the buffered writer in a cgroup with `memory_max` and gathers the
/// facts.
fn buffered_case(memory_max: u64, size: u64) -> BufferedFacts {
    let fixture = Fixture::new("io-buffered");
    if let Err(why) = on_a_disk(&fixture.workspace) {
        panic!("the buffered write tests need a target directory on a disk: {why}");
    }
    let cg = cgroup::create("io-buffered", &limits(memory_max, 16, (100_000, 100_000)));
    let run = buffered_writer_run(&fixture, &cg, size);
    let events = read(&cg, "memory.events");
    let f = buffered_facts(
        &run,
        BufferedSetup { size, memory_max },
        keyed(&events, "oom_kill"),
        keyed(&events, "max"),
        &read(&cg, "io.stat"),
        highest_wbytes_of(&cg),
    );
    let _ = cg.destroy();
    f
}

/// Attempts of a buffered write test while its runs are inconclusive
/// ([`buffered_inconclusive`]). Nothing slows the writeback, so the last MiB
/// can drain between the loop's end and its statistics read (one run on the
/// dev host left 1 MiB dirty, #142), which reads as
/// [`BufferedHold::NotBuffered`]; and a host can starve the witness for a
/// whole loop, which reads as [`BufferedHold::NoWitness`]. 0 of 24 loaded
/// runs were inconclusive (#142). For #165, at 100 %/16×2 (a child slice of
/// 100 % holding 16 scopes of 2 busy loops), 6 of 95 attempts were: 5
/// `NotBuffered`, 1 `NoWitness`, at most 2 in one test. At 6.3 %, if the
/// attempts were independent, five in a row would come about once in 10^6.
/// Each run has its own hang bound ([`IO_BUF_HANG`]). The precedent is
/// `CADENCE_ATTEMPTS` (ADR-007 D8).
const BUFFERED_ATTEMPTS: usize = 5;

/// Whether a buffered run says nothing about the keeper:
/// [`BufferedHold::NotBuffered`], the write was not buffered when the test
/// looked, and [`BufferedHold::NoWitness`], the host gave the witness no
/// tick in the whole loop, so nothing says how often the keeper could have
/// read. A dead keeper, a writer that syncs or a dead witness is
/// inconclusive or a keeper verdict on every attempt, so a retry cannot pass
/// it.
fn buffered_inconclusive(v: BufferedHold) -> bool {
    matches!(v, BufferedHold::NotBuffered | BufferedHold::NoWitness)
}

/// Runs `run` until a run is conclusive ([`buffered_inconclusive`]), at
/// most [`BUFFERED_ATTEMPTS`] times, reports every run, and fails unless
/// the conclusive run is [`BufferedHold::Held`]; every verdict but the
/// inconclusive ones (`NotBuffered`, `NoWitness`) decides at once, and an
/// inconclusive run on every attempt fails.
fn buffered_assert_retrying(name: &str, mut run: impl FnMut() -> BufferedFacts) {
    let mut inconclusive = std::collections::BTreeMap::new();
    let mut last = None;
    for attempt in 1..=BUFFERED_ATTEMPTS {
        let f = run();
        let v = buffered_verdict(&f);
        report(&format!(
            "{name}: attempt {attempt}: {v:?}: {}",
            buffered_text(&f)
        ));
        if !buffered_inconclusive(v) {
            assert!(
                v == BufferedHold::Held,
                "attempt {attempt}: {}",
                buffered_failure(v, &f)
            );
            return;
        }
        *inconclusive.entry(format!("{v:?}")).or_insert(0) += 1;
        last = Some((v, f));
    }
    let (v, f) = last.expect("BUFFERED_ATTEMPTS is at least 1");
    let kinds: Vec<String> = inconclusive
        .iter()
        .map(|(v, n)| format!("{n} {v}"))
        .collect();
    panic!(
        "{name}: inconclusive in all {BUFFERED_ATTEMPTS} attempts ({}), the last: {}",
        kinds.join(", "),
        buffered_failure(v, &f)
    );
}

/// One run of the buffered writer: its output, the keeper's report before
/// the spawn, when the loop ended and once the writer ended, what the
/// [`Witness`] ticked over the same spans, and the run's wall time from the
/// spawn to the writer's end.
struct BufferedRun {
    probe: support::Probe,
    keeper_before: KeeperReport,
    keeper_at_loop_end: Option<KeeperReport>,
    keeper_after: KeeperReport,
    /// What the witness counted from `keeper_before` to
    /// `keeper_at_loop_end`.
    witness_loop: Option<WitnessCount>,
    /// The same to `keeper_after`.
    witness_run: WitnessCount,
    run_ms: u64,
    /// The wait for the writer's end, in wall and own time.
    wait: support::OwnWait,
    /// What [`keeper_resume`] saw after `keeper_after`.
    resume: KeeperResume,
}

/// What a [`Witness`] counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct WitnessCount {
    /// How often it woke.
    ticks: u64,
    /// The most wake-ups in a row over which the keeper did not read: the
    /// keeper's largest gap, counted in the witness's ticks. The gap still
    /// open counts.
    silent: u64,
}

impl WitnessCount {
    /// The same count from `before` ticks on.
    fn since(self, before: u64) -> WitnessCount {
        WitnessCount {
            ticks: self.ticks.saturating_sub(before),
            ..self
        }
    }
}

/// The state behind a [`WitnessCount`].
#[derive(Debug, Default)]
struct WitnessState {
    count: WitnessCount,
    /// The keeper's reads at the last wake-up.
    reads: u64,
    /// Wake-ups since the keeper's reads last rose.
    silent_now: u64,
}

impl WitnessState {
    /// One wake-up, with the keeper's reads so far.
    fn tick(&mut self, reads: u64) {
        self.count.ticks = self.count.ticks.saturating_add(1);
        self.silent_now = if reads > self.reads {
            0
        } else {
            self.silent_now.saturating_add(1)
        };
        self.reads = reads;
        self.count.silent = self.count.silent.max(self.silent_now);
    }
}

/// A thread of the test process that waits one keeper period and counts,
/// again and again, until it is dropped (stopped and joined). It shows how
/// often a thread on the keeper's schedule could run: on a starved host
/// neither can wake once per 5 ms of wall time, however well the keeper
/// works (#165). It waits by itself, so a keeper that reads too seldom does
/// not slow it; it only looks at the keeper's reads, to count the keeper's
/// largest gap in its own ticks.
struct Witness<'scope> {
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<WitnessState>>,
    thread: Option<std::thread::ScopedJoinHandle<'scope, ()>>,
}

impl<'scope> Witness<'scope> {
    fn start(
        scope: &'scope std::thread::Scope<'scope, '_>,
        reads: impl Fn() -> u64 + Send + 'scope,
    ) -> Witness<'scope> {
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(WitnessState::default()));
        let (stopped, counter) = (stop.clone(), state.clone());
        let thread = std::thread::Builder::new()
            .name("keeper-witness".to_string())
            .spawn_scoped(scope, move || {
                while !stopped.load(Ordering::Relaxed) {
                    std::thread::sleep(STATS_KEEPER_PERIOD);
                    let reads = reads();
                    lock(&counter).tick(reads);
                }
            })
            .expect("start the witness thread");
        Witness {
            stop,
            state,
            thread: Some(thread),
        }
    }

    fn count(&self) -> WitnessCount {
        lock(&self.state).count
    }
}

fn lock(state: &Mutex<WitnessState>) -> std::sync::MutexGuard<'_, WitnessState> {
    state.lock().unwrap_or_else(|p| p.into_inner())
}

impl Drop for Witness<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // A panic of the thread would end it, and the scope reports it.
            let _ = thread.join();
        }
    }
}

/// How many [`Witness`] ticks a buffered case waits after the writer's end
/// for the keeper's next read: 200 periods of 5 ms. A keeper that reads at
/// all reads again within one or a few wake-ups of a thread on its
/// schedule; one that stopped never does. Counted in ticks, not in wall
/// time, because a starved host held honest keepers for up to 17.7 s
/// (measured, #165). A stop shows nowhere else: `max_gap` grows only when
/// the next read lands, and the read counts run from before the spawn (#78
/// review, run 2).
const KEEPER_RESUME_TICKS: u64 = 200;

/// What the wait for the keeper's next read after the writer's end saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeeperResume {
    /// The report once the keeper read again, or failed, or the wait ended
    /// without either.
    settled: KeeperReport,
    /// When the next read was seen, if it was.
    read_ms: Option<u64>,
    /// The witness ticks waited.
    ticks: u64,
}

/// Waits for a read after `after` or a failure until the witness has ticked
/// [`KEEPER_RESUME_TICKS`] times, at most `hang`. The ticks are read before
/// the report, so a read within the last tick counts.
fn keeper_resume(
    after: KeeperReport,
    hang: Duration,
    mut report: impl FnMut() -> KeeperReport,
    mut ticks: impl FnMut() -> u64,
) -> KeeperResume {
    let start = Instant::now();
    let first = ticks();
    loop {
        let waited = start.elapsed();
        let ticks = ticks().saturating_sub(first);
        let settled = report();
        let read = settled.reads > after.reads;
        if read || settled.failed.is_some() || ticks >= KEEPER_RESUME_TICKS || waited >= hang {
            return KeeperResume {
                settled,
                read_ms: read.then(|| u64::try_from(waited.as_millis()).unwrap_or(u64::MAX)),
                ticks,
            };
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs the buffered writer in `cg` on `fixture` and waits for it within
/// [`IO_BUF_HANG`] of its own time. Its output goes through pipes read on threads, so the
/// hang bound starts at once: `run_in` reads the pipes to EOF before its
/// hang bound starts, so a stuck writer would hold the job until its
/// timeout. Not files: the probe's output written to a file is a dirty
/// page charged to the sandbox, which hid a loop that synced every write
/// from the not-buffered guard (mutant MD, measured: 4,096 bytes). The
/// stdout reader takes the keeper's report and the witness's count as the
/// `loop_ms` line arrives; a writer killed in its loop prints none, so the
/// report after the writer's end is what shows whether the keeper read
/// during such a run (#54 review).
fn buffered_writer_run(fixture: &Fixture, cg: &Cgroup, size: u64) -> BufferedRun {
    let _runs = support::shared();
    let (out_r, out_w) = support::pipe();
    let (err_r, err_w) = support::pipe();
    let mut s = spec(
        root_with_cgroup(fixture),
        cg,
        crate::support::rootfs::PROBE,
        &["--exact", "probe", "--nocapture", "--quiet"],
    );
    s.stdio.stdout = out_w;
    s.stdio.stderr = err_w;
    let size = size.to_string();
    s.env = [
        (support::probe::ACTION_VAR, "io-write"),
        ("BONELI_PROBE_FILE", "/workspace/buffered"),
        ("BONELI_PROBE_SIZE", size.as_str()),
    ]
    .iter()
    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
    .collect();
    std::thread::scope(|scope| {
        // The witness is read inside each pair of keeper reports, so a
        // thread frozen between the two reads makes its span shorter than
        // the keeper's, never longer.
        let witness = Witness::start(scope, || cg.stats_keeper().reads);
        let keeper_before = cg.stats_keeper();
        let ticks_before = witness.count().ticks;
        let started = Instant::now();
        let mut child = spawn(&s).expect("spawn the buffered writer");
        // The write ends live in the spec; dropping it leaves the child as
        // the only writer, so the reads end when it exits.
        drop(s);
        let state = witness.state.clone();
        let out = scope.spawn(move || {
            use std::io::BufRead;
            let mut r = std::io::BufReader::new(std::fs::File::from(out_r));
            let mut text = String::new();
            let mut at_loop_end = None;
            loop {
                let n = r
                    .read_line(&mut text)
                    .expect("read the buffered writer's stdout");
                if n == 0 {
                    break;
                }
                if at_loop_end.is_none() && text.contains("BONELI_PROBE loop_ms=") {
                    let count = lock(&state).count.since(ticks_before);
                    at_loop_end = Some((count, cg.stats_keeper()));
                }
            }
            (text, at_loop_end)
        });
        let err = scope.spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::fs::File::from(err_r), &mut buf)
                .expect("read the buffered writer's stderr");
            String::from_utf8_lossy(&buf).into_owned()
        });
        let (status, wait) = support::wait_own(&mut child, IO_BUF_HANG);
        // The keeper runs until the cgroup is destroyed, so this report
        // covers the whole run, a killed one too.
        let witness_run = witness.count().since(ticks_before);
        let keeper_after = cg.stats_keeper();
        let run_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let resume = keeper_resume(
            keeper_after,
            KEEPER_RESUME_CAP,
            || cg.stats_keeper(),
            || witness.count().ticks,
        );
        // The reader may take its counts late, on a starved host after the
        // writer's end; they are complete once it is joined.
        let (stdout, at_loop_end) = out.join().expect("the stdout reader");
        let stderr = err.join().expect("the stderr reader");
        BufferedRun {
            probe: support::parse_probe(support::Output {
                status,
                stdout,
                stderr,
                denials: Default::default(),
            }),
            keeper_before,
            keeper_at_loop_end: at_loop_end.map(|(_, report)| report),
            keeper_after,
            witness_loop: at_loop_end.map(|(count, _)| count),
            witness_run,
            run_ms,
            wait,
            resume,
        }
    })
}

/// A buffered case's sizes.
#[derive(Debug, Clone, Copy)]
struct BufferedSetup {
    size: u64,
    memory_max: u64,
}

/// What a buffered case measured.
#[derive(Debug, Clone)]
struct BufferedFacts {
    setup: BufferedSetup,
    kernel: String,
    status: ExitStatus,
    oom_kill: u64,
    max_events: u64,
    loop_start: bool,
    loop_ms: Option<u64>,
    elapsed_ms: Option<u64>,
    last_progress: Option<String>,
    loop_wbytes: u64,
    loop_file_dirty: u64,
    loop_file_writeback: u64,
    /// The cgroup's `io.stat` after the run, every line.
    io_stat: String,
    /// The most bytes any disk counted ([`highest_wbytes`]), after the run.
    wbytes: u64,
    keeper_before: KeeperReport,
    keeper_at_loop_end: Option<KeeperReport>,
    /// The keeper's report once the writer ended.
    keeper_after: KeeperReport,
    /// What the witness counted from before the spawn to the loop's end;
    /// `None`: the writer printed no loop end.
    witness_loop: Option<WitnessCount>,
    /// What it counted from before the spawn to the writer's end.
    witness_run: WitnessCount,
    /// From the spawn to the writer's end.
    run_ms: u64,
    /// The wait for the writer's end, in wall and own time.
    wait: support::OwnWait,
    /// What the wait for the keeper's next read after the run saw.
    resume: KeeperResume,
}

/// The facts from the probe's keys (a missing number reads 0, a missing
/// time `None`), the keeper's reports, the cgroup's files and the bytes
/// written by the end.
fn buffered_facts(
    run: &BufferedRun,
    setup: BufferedSetup,
    oom_kill: u64,
    max_events: u64,
    io_stat: &str,
    wbytes: u64,
) -> BufferedFacts {
    let p = &run.probe;
    let time = |k: &str| p.values.get(k).and_then(|v| v.parse().ok());
    let number = |k: &str| time(k).unwrap_or(0);
    let loop_stat = p
        .values
        .get("loop_io_stat")
        .map(|s| s.replace(';', "\n"))
        .unwrap_or_default();
    BufferedFacts {
        setup,
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_or_else(|e| format!("unreadable ({e})"), |k| k.trim().to_string()),
        status: p.status,
        oom_kill,
        max_events,
        loop_start: p.values.get("loop_start").is_some_and(|v| v == "1"),
        loop_ms: time("loop_ms"),
        elapsed_ms: time("elapsed_ms"),
        last_progress: p.values.get("progress").cloned(),
        loop_wbytes: highest_wbytes(&loop_stat),
        loop_file_dirty: number("loop_file_dirty"),
        loop_file_writeback: number("loop_file_writeback"),
        io_stat: io_stat.to_string(),
        wbytes,
        keeper_before: run.keeper_before,
        keeper_at_loop_end: run.keeper_at_loop_end,
        keeper_after: run.keeper_after,
        witness_loop: run.witness_loop,
        witness_run: run.witness_run,
        run_ms: run.run_ms,
        wait: run.wait,
        resume: run.resume,
    }
}

/// What one buffered run shows, in the order of precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BufferedHold {
    /// The sandbox's statistics keeper failed, before, during or after the
    /// run: nothing protected the writer, so nothing else is said.
    KeeperFailed,
    /// The keeper stopped: no read within [`KEEPER_RESUME_TICKS`] after the
    /// writer's end, in any run. Or an OOM kill while the keeper stalled:
    /// it read less than [`keeper_need`] asks for the run, or paused longer
    /// than 10 periods. The keeper, not the kernel, is the first suspect
    /// (ADR-007 D8, "What could still defeat it" (4)).
    KeeperStalled,
    /// An OOM kill although the keeper kept reading: dirty throttling did
    /// not slow the writer in time, so a read of `memory.stat` may no
    /// longer flush (ADR-007 D8, "What could still defeat it" (3)).
    OomKilled,
    /// The writer did not exit 0 or printed no `loop_start`, `loop_ms` or
    /// `elapsed_ms`.
    WriterFailed,
    /// No dirty data at the loop's end, or a disk had counted every
    /// byte by then: not a buffered write. A buffered loop leaves at least
    /// its last write in the page cache when it ends; a loop that synced
    /// every write showed `file_writeback` 1 MiB in statistics read right
    /// after it (mutant MD, dev host), so dirty data alone does not tell.
    NotBuffered,
    /// No disk saw every byte.
    OffDevice,
    /// The host starved the witness, an inconclusive run
    /// ([`buffered_inconclusive`]): it did not tick once during the loop,
    /// so nothing says how often the keeper could have read; or, in a run
    /// that would otherwise be [`BufferedHold::Held`], it ticked fewer than
    /// [`KEEPER_RESUME_TICKS`] times before the wait for the keeper's next
    /// read reached its cap ([`resume_unjudged`]), so nothing says whether
    /// the keeper stopped (#178).
    NoWitness,
    /// The keeper did not read at least once per 10 witness ticks of the
    /// loop, its largest gap left out ([`keeper_need`]).
    KeeperIdle,
    /// Written through the page cache, not killed.
    Held,
}

/// The least reads a keeper must have done while the witness counted `w`:
/// one per 10 ticks, at least one. A tenth of what it should read: a keeper
/// that reads at all reads about as often as the witness ticks, one at 20
/// periods (K20) showed 0.05 of it (measured, #165).
///
/// The keeper's largest gap is left out when the ticks outside it are at
/// least [`GAP_LEFT_OUT_FROM`], because nothing pairs the two threads: on a
/// host that starves single threads an honest keeper paused 17.7 s of a
/// 49.7 s loop (measured, #165; that it had no CPU is inferred). Such a
/// pause says nothing about the keeper's schedule; that the keeper did not
/// stop in it is [`keeper_stopped`]'s, and a pause that matters shows as an
/// OOM kill. Below that the whole span is judged, so one long pause over
/// most of a short span can fail an honest keeper (none of the 65 Held loops
/// measured for #165 would have; the span was 3 to 634 ticks).
fn keeper_need(w: WitnessCount) -> u64 {
    let rest = w.ticks.saturating_sub(w.silent);
    let judged = if rest >= GAP_LEFT_OUT_FROM {
        rest
    } else {
        w.ticks
    };
    (judged / 10).max(1)
}

/// From how many ticks outside the keeper's largest gap that gap is left
/// out: the least at which leaving it out still fails K20 (one read per 20
/// ticks) in every phase. Over T ticks such a keeper reads at most
/// ⌊T/20⌋ + 1 times and its largest gap holds at most 19 ticks, so with R
/// ticks outside it T ≤ R + 19, and it fails where ⌊(R + 19)/20⌋ + 1 <
/// ⌊R/10⌋. That holds for R = 40 and for every R from 50 on, not for 41
/// to 49 (at 49: 4 reads, need 4), so 50. A slower keeper has a longer
/// gap; it is then judged on the whole span or, outside it, on at least 50
/// ticks, where it needs 5 reads and has at most ⌊(50 + gap)/n⌋ + 1.
/// Whether K20 is seen at all depends on the span, not on this: judged whole
/// it fails in every phase from 30 ticks on (⌊T/20⌋ + 1 < ⌊T/10⌋), under
/// any rule of a tenth. A fast host's floor test loop can be shorter: on an
/// idle dev host K20 passed it in 4 of 6 runs at 13 to 18 ticks and failed
/// at 40, while `buffered_writes_without_io_max_are_not_killed` failed it
/// in 6 of 6 at 72 to 212 ticks (measured, #165).
const GAP_LEFT_OUT_FROM: u64 = 50;

/// The keeper's reads from before the spawn to the loop's end, and the
/// least it must have done ([`keeper_need`]). Without a tick the need is 1
/// and [`BufferedHold::NoWitness`] decides.
fn keeper_reads(f: &BufferedFacts) -> (u64, u64) {
    let done = f
        .keeper_at_loop_end
        .map_or(0, |r| r.reads.saturating_sub(f.keeper_before.reads));
    (done, keeper_need(f.witness_loop.unwrap_or_default()))
}

/// The keeper's reads from before the spawn to the writer's end, and the
/// least it must have done (the measure of [`keeper_reads`], over the whole
/// run).
fn keeper_run_reads(f: &BufferedFacts) -> (u64, u64) {
    let done = f.keeper_after.reads.saturating_sub(f.keeper_before.reads);
    (done, keeper_need(f.witness_run))
}

/// The keeper read less than [`keeper_run_reads`] asks, or its largest gap
/// between two reads, over its whole life, is over 10 periods, or it
/// stopped ([`keeper_stopped`]). It only names the suspect of a run that
/// fails anyway, so the gap stays a wall time.
fn keeper_stalled(f: &BufferedFacts) -> bool {
    let (done, need) = keeper_run_reads(f);
    done < need || f.keeper_after.max_gap > 10 * STATS_KEEPER_PERIOD || keeper_stopped(f)
}

/// No read within [`KEEPER_RESUME_TICKS`] after the writer's end: the gap
/// still open when the run was judged. A wait that its cap ended before
/// that many ticks judged nothing ([`resume_unjudged`]).
fn keeper_stopped(f: &BufferedFacts) -> bool {
    f.resume.settled.reads <= f.keeper_after.reads && f.resume.ticks >= KEEPER_RESUME_TICKS
}

/// The wait for the keeper's next read ended at its cap
/// ([`KEEPER_RESUME_CAP`]) before the witness ticked
/// [`KEEPER_RESUME_TICKS`] times, with no read and no failure: the host
/// starved the witness, so the run does not show whether the keeper stopped.
fn resume_unjudged(f: &BufferedFacts) -> bool {
    f.resume.settled.reads <= f.keeper_after.reads
        && f.resume.settled.failed.is_none()
        && f.resume.ticks < KEEPER_RESUME_TICKS
}

/// The first `errno` a keeper report shows, before, at the loop's end or
/// after the run.
fn keeper_failure(f: &BufferedFacts) -> Option<i32> {
    [
        Some(f.keeper_before),
        f.keeper_at_loop_end,
        Some(f.keeper_after),
        Some(f.resume.settled),
    ]
    .into_iter()
    .flatten()
    .find_map(|r| r.failed)
}

fn buffered_verdict(f: &BufferedFacts) -> BufferedHold {
    if keeper_failure(f).is_some() {
        return BufferedHold::KeeperFailed;
    }
    if keeper_stopped(f) {
        return BufferedHold::KeeperStalled;
    }
    if f.oom_kill >= 1 {
        return if keeper_stalled(f) {
            BufferedHold::KeeperStalled
        } else {
            BufferedHold::OomKilled
        };
    }
    let (Some(_), Some(_), true, ExitStatus::Exited(0)) =
        (f.loop_ms, f.elapsed_ms, f.loop_start, f.status)
    else {
        return BufferedHold::WriterFailed;
    };
    let (done, need) = keeper_reads(f);
    if f.loop_file_dirty.saturating_add(f.loop_file_writeback) == 0 || f.loop_wbytes >= f.setup.size
    {
        BufferedHold::NotBuffered
    } else if f.wbytes < f.setup.size {
        BufferedHold::OffDevice
    } else if f.witness_loop.unwrap_or_default().ticks == 0 {
        BufferedHold::NoWitness
    } else if done < need {
        BufferedHold::KeeperIdle
    } else if resume_unjudged(f) {
        // Only a run that would be Held: the wait says nothing about the
        // loop's reads or the bytes on the disk.
        BufferedHold::NoWitness
    } else {
        BufferedHold::Held
    }
}

fn opt_number(v: Option<u64>) -> String {
    v.map_or("none".to_string(), |v| v.to_string())
}

fn keeper_text(r: Option<KeeperReport>) -> String {
    r.map_or("none".to_string(), |r| {
        format!(
            "reads {} late {} max_gap {:?} max_read {:?} cpu {:?} failed {:?}",
            r.reads, r.late, r.max_gap, r.max_read, r.cpu, r.failed
        )
    })
}

/// The facts of a buffered case, for its report line and every message.
fn buffered_text(f: &BufferedFacts) -> String {
    let (done, need) = keeper_reads(f);
    let (run_done, run_need) = keeper_run_reads(f);
    format!(
        "kernel {}, status {:?}, oom_kill {}, memory.events max {}, \
         loop_start {}, loop_ms {}, elapsed_ms {}, \
         last progress {}, loop wbytes {}, loop file_dirty {}, loop file_writeback {}, \
         wbytes {} after fdatasync, io.stat [{}], size {}, memory.max {}, \
         keeper reads in the loop {done} (need {need}), in the run {run_done} (need {run_need}) \
         over run_ms {}, writer wait {} ms, own_ms {}, writer run delay {}, \
         witness ticks in the loop {}, in the run {}, \
         keeper before [{}], at the loop's end [{}], after the run [{}], \
         next read after the run {}, settled [{}], period {:?}",
        f.kernel,
        f.status,
        f.oom_kill,
        f.max_events,
        f.loop_start,
        opt_number(f.loop_ms),
        opt_number(f.elapsed_ms),
        f.last_progress.as_deref().unwrap_or("none"),
        f.loop_wbytes,
        f.loop_file_dirty,
        f.loop_file_writeback,
        f.wbytes,
        f.io_stat.lines().collect::<Vec<_>>().join("; "),
        f.setup.size,
        f.setup.memory_max,
        f.run_ms,
        f.wait.wall.as_millis(),
        f.wait.own.as_millis(),
        f.wait
            .delay
            .map_or("none".to_string(), |d| format!("{d:?}")),
        witness_text(f.witness_loop),
        witness_text(Some(f.witness_run)),
        keeper_text(Some(f.keeper_before)),
        keeper_text(f.keeper_at_loop_end),
        keeper_text(Some(f.keeper_after)),
        resumed_text(f.resume),
        keeper_text(Some(f.resume.settled)),
        boneli_sys::STATS_KEEPER_PERIOD,
    )
}

/// The witness's ticks and how many of them the keeper's largest gap took.
fn witness_text(w: Option<WitnessCount>) -> String {
    w.map_or("none".to_string(), |w| {
        format!("{} ({} in the keeper's largest gap)", w.ticks, w.silent)
    })
}

/// When the keeper's next read after the run came.
fn resumed_text(r: KeeperResume) -> String {
    r.read_ms.map_or_else(
        || format!("none within {} witness ticks", r.ticks),
        |ms| format!("{ms} ms ({} witness ticks)", r.ticks),
    )
}

fn buffered_failure(v: BufferedHold, f: &BufferedFacts) -> String {
    let why = match v {
        BufferedHold::KeeperFailed => format!(
            "the sandbox's memory statistics keeper failed (errno {}), so nothing kept the \
             statistics fresh (ADR-007 D8)",
            keeper_failure(f).unwrap_or(0)
        ),
        BufferedHold::KeeperStalled => {
            let (done, need) = keeper_run_reads(f);
            let killed = if f.oom_kill >= 1 {
                format!(
                    "the buffered writer was OOM-killed (memory.events oom_kill {}) while the \
                     statistics keeper stalled",
                    f.oom_kill
                )
            } else {
                "the statistics keeper stopped".to_string()
            };
            format!(
                "{killed}: {done} reads in the run's {} ms (need {need}, one per 10 witness \
                 ticks ({}), the largest gap left out from 50 others), largest gap {:?} (bound {:?}), next read after the run {}; \
                 suspect the keeper first (ADR-007 D8)",
                f.run_ms,
                witness_text(Some(f.witness_run)),
                f.keeper_after.max_gap,
                10 * STATS_KEEPER_PERIOD,
                resumed_text(f.resume)
            )
        }
        BufferedHold::OomKilled => {
            let (done, need) = keeper_run_reads(f);
            format!(
                "the buffered writer was OOM-killed (memory.events oom_kill {}) although the \
                 statistics keeper read {done} times in the run's {} ms (need {need}, one per 10 \
                 witness ticks ({}), the largest gap left out from 50 others), largest gap {:?}: dirty throttling did not slow it in time, so a read of memory.stat \
                 may no longer flush the statistics (ADR-007 D8)",
                f.oom_kill,
                f.run_ms,
                witness_text(Some(f.witness_run)),
                f.keeper_after.max_gap
            )
        }
        BufferedHold::WriterFailed => "the buffered writer failed".to_string(),
        BufferedHold::NotBuffered => format!(
            "the write loop left no dirty data, or a disk had counted all {} bytes \
             ({} by the loop's end), so it was not a buffered write and the test did not \
             cover the kernel's writeback",
            f.setup.size, f.loop_wbytes
        ),
        BufferedHold::OffDevice => format!(
            "the buffered bytes reached no disk: {} after fdatasync on the io.stat line with \
             the most, under the {} bytes written",
            f.wbytes, f.setup.size
        ),
        BufferedHold::NoWitness
            if f.witness_loop.unwrap_or_default().ticks > 0 && resume_unjudged(f) =>
        {
            format!(
                "the witness thread ticked {} of {KEEPER_RESUME_TICKS} times before the wait for the \
             keeper's next read ended at its cap of {KEEPER_RESUME_CAP:?}, so the run does not \
             show whether the statistics keeper stopped",
                f.resume.ticks
            )
        }
        BufferedHold::NoWitness => format!(
            "the witness thread did not tick during the loop's {} ms, so the run does not show \
             how often the statistics keeper could have read",
            opt_number(f.loop_ms)
        ),
        BufferedHold::KeeperIdle => {
            let (done, need) = keeper_reads(f);
            format!(
                "the statistics keeper read {done} times during the loop, under the {need} \
                 (one per 10 witness ticks ({}), the largest gap left out from 50 others): it ran \
                 but did not read",
                witness_text(f.witness_loop)
            )
        }
        BufferedHold::Held => "the buffered write was held".to_string(),
    };
    format!("{why}: {}", buffered_text(f))
}

/// A witness that woke `ticks` times, each time after another read.
fn ticks(ticks: u64) -> WitnessCount {
    WitnessCount { ticks, silent: 0 }
}

/// A held run at 512 MiB and 256 MiB with `loop_ms` (measured shape: M1's
/// A3 runs); the run takes 200 ms more than the whole write, or 470 ms
/// without a loop time.
fn buffered_facts_for(loop_ms: Option<u64>) -> BufferedFacts {
    let run_ms = loop_ms.map_or(470, |l| l + 1_700);
    let keeper = |reads: u64| KeeperReport {
        reads,
        late: 0,
        max_gap: Duration::from_millis(11),
        max_read: Duration::from_micros(90),
        cpu: Duration::from_micros(70 * reads),
        failed: None,
    };
    BufferedFacts {
        setup: BufferedSetup {
            size: IO_BUF_SIZE,
            memory_max: IO_BUF_MEMORY_MAX,
        },
        kernel: "7.0.0-1019-azure".to_string(),
        status: ExitStatus::Exited(0),
        oom_kill: 0,
        max_events: 1044,
        loop_start: true,
        loop_ms,
        elapsed_ms: loop_ms.map(|l| l + 1_500),
        last_progress: Some("512:14600:230000".to_string()),
        loop_wbytes: 480_000_000,
        loop_file_dirty: 30_000_000,
        loop_file_writeback: 3_000_000,
        io_stat: "259:0 rbytes=0 wbytes=536870912 rios=0 wios=4096 dbytes=0 dios=0\n8:0 rbytes=4096 wbytes=0 rios=1 wios=0 dbytes=0 dios=0".to_string(),
        wbytes: IO_BUF_SIZE,
        keeper_before: keeper(100),
        keeper_at_loop_end: Some(keeper(100 + loop_ms.unwrap_or(0) / 10)),
        // A keeper that read every period of the run.
        keeper_after: keeper(100 + run_ms / STATS_KEEPER_PERIOD.as_millis() as u64),
        // A witness that ticked every period too.
        witness_loop: loop_ms.map(|l| ticks(l / STATS_KEEPER_PERIOD.as_millis() as u64)),
        witness_run: ticks(run_ms / STATS_KEEPER_PERIOD.as_millis() as u64),
        run_ms,
        // A writer that waited for no CPU.
        wait: support::OwnWait {
            wall: Duration::from_millis(run_ms),
            own: Duration::from_millis(run_ms),
            delay: Some(Duration::ZERO),
        },
        // It read again one period after the run.
        resume: KeeperResume {
            settled: keeper(101 + run_ms / STATS_KEEPER_PERIOD.as_millis() as u64),
            read_ms: Some(STATS_KEEPER_PERIOD.as_millis() as u64),
            ticks: 1,
        },
    }
}

#[test]
fn buffered_verdicts() {
    let f = buffered_facts_for;
    assert_eq!(buffered_verdict(&f(Some(14_600))), BufferedHold::Held);
    // wbytes, inclusive.
    let mut g = f(Some(14_600));
    g.wbytes = 536_870_911;
    assert_eq!(buffered_verdict(&g), BufferedHold::OffDevice);
    g.wbytes = 536_870_912;
    assert_eq!(buffered_verdict(&g), BufferedHold::Held);
    // The keeper's reads during the loop: one per 10 witness ticks, at
    // least one, whatever the loop's time.
    let with = |loop_ms: u64, reads: u64, witness: Option<WitnessCount>| {
        let mut g = f(Some(loop_ms));
        g.elapsed_ms = Some(loop_ms + 8_500);
        let mut at_end = g.keeper_before;
        at_end.reads += reads;
        g.keeper_at_loop_end = Some(at_end);
        g.witness_loop = witness;
        g
    };
    let judge = |loop_ms, reads, n, silent| {
        buffered_verdict(&with(
            loop_ms,
            reads,
            Some(WitnessCount { ticks: n, silent }),
        ))
    };
    assert_eq!(judge(7500, 150, 1500, 0), BufferedHold::Held);
    assert_eq!(judge(7500, 149, 1500, 0), BufferedHold::KeeperIdle);
    assert_eq!(judge(7500, 149, 1499, 0), BufferedHold::Held);
    // A short loop needs 1.
    assert_eq!(judge(40, 0, 8, 8), BufferedHold::KeeperIdle);
    assert_eq!(judge(40, 1, 8, 0), BufferedHold::Held);
    // A starved host: 203 reads in 15,100 ms, where a thread on the keeper's
    // schedule woke 213 times (measured, #165; the wall clock would ask for
    // 302).
    assert_eq!(judge(15_100, 203, 213, 0), BufferedHold::Held);
    // One starved thread (#165, review run 1). A pause of 17.7 s in a loop
    // of 49.7 s (reads and ticks measured, the pause's ticks computed from
    // the mean): 142 ticks outside it, so it is left out.
    assert_eq!(judge(49_700, 68, 220, 78), BufferedHold::Held);
    // The gap is left out from 50 ticks outside it on, not from 49: then
    // the whole span is judged.
    assert_eq!(judge(16_000, 5, 128, 78), BufferedHold::Held);
    assert_eq!(judge(16_000, 4, 128, 78), BufferedHold::KeeperIdle);
    assert_eq!(judge(16_000, 5, 127, 78), BufferedHold::KeeperIdle);
    assert_eq!(judge(16_000, 12, 127, 78), BufferedHold::Held);
    // The known limit: a pause over most of a short span is judged with it
    // (6 reads before a pause of 65 of 78 ticks, computed).
    assert_eq!(judge(16_000, 6, 78, 65), BufferedHold::KeeperIdle);
    assert_eq!(judge(16_000, 7, 78, 65), BufferedHold::Held);
    // A keeper at 20 periods (reads and ticks measured, #165, on the floor
    // test of the time, which had an io.max, and on the test without one;
    // its gap is 20 ticks).
    assert_eq!(judge(11_050, 111, 2215, 20), BufferedHold::KeeperIdle);
    assert_eq!(judge(7500, 5, 97, 20), BufferedHold::KeeperIdle);
    assert_eq!(judge(450, 5, 97, 20), BufferedHold::KeeperIdle);
    // A keeper that never read, and one that read in one burst of 10 ticks.
    assert_eq!(judge(7500, 0, 1500, 1500), BufferedHold::KeeperIdle);
    assert_eq!(judge(7500, 10, 2000, 1490), BufferedHold::KeeperIdle);
    // A keeper that stopped for good after 300 reads keeps the rule: the
    // wait for its next read sees it.
    let mut g = with(
        14_600,
        300,
        Some(WitnessCount {
            ticks: 2900,
            silent: 2600,
        }),
    );
    assert_eq!(buffered_verdict(&g), BufferedHold::Held);
    g.keeper_after = g.keeper_at_loop_end.expect("a report");
    g.resume = no_resume(&g);
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperStalled);
    // A witness that never ticked decides nothing, whatever the keeper read.
    for reads in [0, 1, 1500] {
        assert_eq!(judge(7500, reads, 0, 0), BufferedHold::NoWitness);
        assert_eq!(
            buffered_verdict(&with(7500, reads, None)),
            BufferedHold::NoWitness
        );
    }
    // No report at the loop's end: no reads counted.
    let mut g = with(40, 1, Some(ticks(8)));
    g.keeper_at_loop_end = None;
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperIdle);
    // No loop end printed: no witness at the loop's end either, and the
    // verdict is the writer's or the OOM kill's.
    let mut g = f(None);
    g.keeper_at_loop_end = None;
    assert_eq!(g.witness_loop, None);
    assert_eq!(buffered_verdict(&g), BufferedHold::WriterFailed);
    g.oom_kill = 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::OomKilled);

    // Precedence: KeeperFailed > KeeperStalled > OomKilled > WriterFailed >
    // NotBuffered > OffDevice > NoWitness > KeeperIdle > Held, each over
    // everything after.
    let mut all = f(None);
    all.status = ExitStatus::Signaled(9);
    all.oom_kill = 1;
    all.loop_start = false;
    all.loop_file_dirty = 0;
    all.loop_file_writeback = 0;
    all.wbytes = 0;
    all.keeper_at_loop_end = None;
    all.keeper_before.failed = Some(libc::ENODEV);
    assert_eq!(buffered_verdict(&all), BufferedHold::KeeperFailed);
    // A failure at the loop's end counts too.
    let mut g = f(Some(14_600));
    let mut at_end = g.keeper_at_loop_end.expect("a report");
    at_end.failed = Some(libc::ENODEV);
    g.keeper_at_loop_end = Some(at_end);
    g.oom_kill = 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperFailed);
    // A failure only in the report after the run counts too: a writer
    // killed in its loop prints no loop_ms, so there is no loop-end report
    // (#54 review, finding 1).
    let mut g = f(None);
    g.oom_kill = 1;
    g.keeper_at_loop_end = None;
    g.keeper_after.failed = Some(libc::EIO);
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperFailed);
    all.keeper_before.failed = None;
    all.keeper_after.reads = all.keeper_before.reads;
    assert_eq!(buffered_verdict(&all), BufferedHold::KeeperStalled);
    all.keeper_after = f(None).keeper_after;
    assert_eq!(buffered_verdict(&all), BufferedHold::OomKilled);
    let mut g = f(Some(14_600));
    g.oom_kill = 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::OomKilled);
    all.oom_kill = 0;
    assert_eq!(buffered_verdict(&all), BufferedHold::WriterFailed);
    for (status, loop_ms, elapsed, start) in [
        (ExitStatus::Exited(101), Some(14_600), Some(16_100), true),
        (ExitStatus::Signaled(9), Some(14_600), Some(16_100), true),
        (ExitStatus::Exited(0), None, Some(16_100), true),
        (ExitStatus::Exited(0), Some(14_600), None, true),
        (ExitStatus::Exited(0), Some(14_600), Some(16_100), false),
    ] {
        let mut g = f(loop_ms);
        g.status = status;
        g.elapsed_ms = elapsed;
        g.loop_start = start;
        assert_eq!(
            buffered_verdict(&g),
            BufferedHold::WriterFailed,
            "{status:?} {loop_ms:?} {elapsed:?} {start}"
        );
    }
    let mut g = f(Some(10));
    g.elapsed_ms = Some(20);
    g.loop_file_dirty = 0;
    g.loop_file_writeback = 0;
    g.wbytes = 0;
    g.keeper_at_loop_end = None;
    g.witness_loop = Some(ticks(0));
    assert_eq!(buffered_verdict(&g), BufferedHold::NotBuffered);
    g.loop_file_writeback = 4096;
    assert_eq!(buffered_verdict(&g), BufferedHold::OffDevice);
    g.wbytes = IO_BUF_SIZE;
    assert_eq!(buffered_verdict(&g), BufferedHold::NoWitness);
    g.witness_loop = Some(ticks(1));
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperIdle);
    // A disk counted every byte by the loop's end: the loop synced
    // (mutant MD), whatever the statistics still show. One byte short is
    // still buffered.
    let mut g = f(Some(14_600));
    g.loop_wbytes = IO_BUF_SIZE - 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::Held);
    g.loop_wbytes = IO_BUF_SIZE;
    assert_eq!(buffered_verdict(&g), BufferedHold::NotBuffered);
    g.oom_kill = 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::OomKilled);
    // Dirty plus writeback saturates.
    let mut g = f(Some(14_600));
    g.loop_file_dirty = u64::MAX;
    g.loop_file_writeback = 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::Held);

    // A resume wait its cap ended before 200 ticks (#178). An OOM kill is
    // never retried: the keeper's reads in the run decide, as when it read
    // again; one less than the need is the keeper's.
    let killed = |reads: u64| {
        let mut g = f(None);
        g.oom_kill = 1;
        g.keeper_at_loop_end = None;
        g.witness_run = ticks(94);
        g.keeper_after = g.keeper_before;
        g.keeper_after.reads += reads;
        g.resume = unjudged(&g);
        assert!(resume_unjudged(&g));
        buffered_verdict(&g)
    };
    assert_eq!(killed(9), BufferedHold::OomKilled);
    assert_eq!(killed(8), BufferedHold::KeeperStalled);
    // A writer that failed is that, not inconclusive.
    let mut g = f(Some(14_600));
    g.status = ExitStatus::Exited(1);
    g.resume = unjudged(&g);
    assert_eq!(buffered_verdict(&g), BufferedHold::WriterFailed);
    // A run that would be Held is NoWitness instead.
    g.status = ExitStatus::Exited(0);
    assert_eq!(buffered_verdict(&g), BufferedHold::NoWitness);
    // The loop's verdicts come first (#184 review, run 1): the resume wait
    // says only whether the keeper stopped after the run, nothing about the
    // loop's reads or the bytes on the disk. A keeper that read 149 times
    // where 1,500 witness ticks ask for 150 is idle, capped wait or not;
    // and so is a run whose bytes reached no disk off the device.
    let mut idle = with(7500, 149, Some(ticks(1500)));
    assert_eq!(buffered_verdict(&idle), BufferedHold::KeeperIdle);
    idle.resume = unjudged(&idle);
    assert!(resume_unjudged(&idle));
    assert_eq!(buffered_verdict(&idle), BufferedHold::KeeperIdle);
    let mut off = f(Some(14_600));
    off.wbytes = IO_BUF_SIZE - 1;
    off.resume = unjudged(&off);
    assert_eq!(buffered_verdict(&off), BufferedHold::OffDevice);
    // The inconclusive ones stay inconclusive, under their own name.
    let mut g = f(Some(14_600));
    g.resume = unjudged(&g);
    g.loop_file_dirty = 0;
    g.loop_file_writeback = 0;
    assert_eq!(buffered_verdict(&g), BufferedHold::NotBuffered);
    let mut g = f(Some(14_600));
    g.resume = unjudged(&g);
    g.witness_loop = Some(ticks(0));
    assert_eq!(buffered_verdict(&g), BufferedHold::NoWitness);
    assert!(
        buffered_failure(BufferedHold::NoWitness, &g)
            .starts_with("the witness thread did not tick during the loop's 14600 ms"),
        "{}",
        buffered_failure(BufferedHold::NoWitness, &g)
    );
}

/// The wait after the run that its cap ended at tick 7, with no read.
fn unjudged(f: &BufferedFacts) -> KeeperResume {
    KeeperResume {
        settled: f.keeper_after,
        read_ms: None,
        ticks: 7,
    }
}

/// Runs [`buffered_assert_retrying`] over `script`, one entry per run,
/// and returns its panic message, if it failed, and how many runs it made.
fn retried(script: Vec<BufferedFacts>) -> (Option<String>, usize) {
    let runs = std::cell::Cell::new(0);
    let mut script = script.into_iter();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        buffered_assert_retrying("buffered_retry", || {
            runs.set(runs.get() + 1);
            script.next().expect("a scripted run")
        });
    }));
    let message = outcome.err().map(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    });
    (message, runs.get())
}

/// The wait after the run that saw no further read of the keeper.
fn no_resume(f: &BufferedFacts) -> KeeperResume {
    KeeperResume {
        settled: f.keeper_after,
        read_ms: None,
        ticks: KEEPER_RESUME_TICKS,
    }
}

#[test]
fn buffered_retry() {
    let held = || buffered_facts_for(Some(14_600));
    let not_buffered = || {
        let mut g = held();
        g.loop_file_dirty = 0;
        g.loop_file_writeback = 0;
        g
    };
    assert_eq!(buffered_verdict(&not_buffered()), BufferedHold::NotBuffered);
    // Inconclusive four times, then held: passes on the fifth run.
    let mut script: Vec<_> = (0..4).map(|_| not_buffered()).collect();
    script.push(held());
    assert_eq!(retried(script), (None, 5));
    // Held at once: one run.
    assert_eq!(retried(vec![held()]), (None, 1));
    // Inconclusive in every attempt: fails after the last, never a sixth.
    let (m, runs) = retried((0..6).map(|_| not_buffered()).collect());
    assert_eq!(runs, BUFFERED_ATTEMPTS);
    assert_eq!(runs, 5);
    let m = m.expect("five inconclusive runs fail");
    assert!(
        m.contains("inconclusive in all 5 attempts (5 NotBuffered), the last: "),
        "{m}"
    );
    assert!(m.contains("not a buffered write"), "{m}");
    // A witness that got no tick is inconclusive too: retried, and failing
    // only when every attempt is inconclusive; the message counts each kind
    // by name and names the last attempt's reason.
    let no_witness = || {
        let mut g = held();
        g.witness_loop = Some(ticks(0));
        g
    };
    assert_eq!(buffered_verdict(&no_witness()), BufferedHold::NoWitness);
    assert_eq!(retried(vec![no_witness(), held()]), (None, 2));
    let (m, runs) = retried((0..6).map(|_| no_witness()).collect());
    assert_eq!(runs, 5);
    let m = m.expect("a dead witness fails");
    assert!(m.contains("inconclusive in all 5 attempts (5 NoWitness), the last: the witness thread did not tick"), "{m}");
    let mixed = vec![
        not_buffered(),
        no_witness(),
        not_buffered(),
        not_buffered(),
        no_witness(),
    ];
    let (m, runs) = retried(mixed);
    assert_eq!(runs, 5);
    let m = m.expect("five inconclusive runs fail");
    assert!(
        m.contains("(2 NoWitness, 3 NotBuffered), the last: the witness thread did not tick"),
        "{m}"
    );
    // A deciding verdict after an inconclusive one fails at once.
    let mut oom = held();
    oom.oom_kill = 1;
    assert_eq!(buffered_verdict(&oom), BufferedHold::OomKilled);
    let (m, runs) = retried(vec![not_buffered(), oom.clone(), held()]);
    assert_eq!(runs, 2);
    assert!(m.expect("an OOM kill fails").contains("OOM-killed"));
    // Every other verdict fails on the first attempt, without a rerun.
    let mut idle = held();
    idle.keeper_at_loop_end = None;
    let mut off = held();
    off.wbytes = IO_BUF_SIZE - 1;
    let mut stalled = held();
    stalled.resume = no_resume(&stalled);
    let mut failed = held();
    failed.keeper_after.failed = Some(libc::EIO);
    let mut writer = held();
    writer.status = ExitStatus::Exited(101);
    for (g, v) in [
        (idle, BufferedHold::KeeperIdle),
        (off, BufferedHold::OffDevice),
        (stalled, BufferedHold::KeeperStalled),
        (failed, BufferedHold::KeeperFailed),
        (writer, BufferedHold::WriterFailed),
        (oom, BufferedHold::OomKilled),
    ] {
        assert_eq!(buffered_verdict(&g), v);
        let (m, runs) = retried(vec![g, held()]);
        assert_eq!(runs, 1, "{v:?} was retried");
        assert!(m.is_some(), "{v:?} passed");
    }
    // Only NotBuffered and NoWitness are inconclusive.
    for v in [
        BufferedHold::KeeperFailed,
        BufferedHold::KeeperStalled,
        BufferedHold::OomKilled,
        BufferedHold::WriterFailed,
        BufferedHold::OffDevice,
        BufferedHold::KeeperIdle,
        BufferedHold::Held,
    ] {
        assert!(!buffered_inconclusive(v), "{v:?}");
    }
    assert!(buffered_inconclusive(BufferedHold::NotBuffered));
    assert!(buffered_inconclusive(BufferedHold::NoWitness));
    // A resume wait its cap ended is retried (#178), and five fail with
    // that reason.
    let capped = || {
        let mut g = held();
        g.resume = unjudged(&g);
        g
    };
    assert_eq!(retried(vec![capped(), held()]), (None, 2));
    let (m, runs) = retried((0..6).map(|_| capped()).collect());
    assert_eq!(runs, 5);
    let m = m.expect("five capped waits fail");
    assert!(
        m.contains(
            "inconclusive in all 5 attempts (5 NoWitness), the last: the witness thread ticked \
             7 of 200 times before the wait for the keeper's next read ended at its cap of 120s"
        ),
        "{m}"
    );
}

#[test]
fn buffered_keeper_stalled() {
    // An OOM kill is the keeper's (KeeperStalled) when it read less than
    // once per 10 witness ticks of the run or paused longer than 10
    // periods, and the kernel's (OomKilled) otherwise (#54 review, finding
    // 1).
    let ten = 10 * STATS_KEEPER_PERIOD;
    let killed = |n: u64, reads: u64, max_gap: Duration| {
        let mut g = buffered_facts_for(None);
        g.oom_kill = 1;
        g.keeper_at_loop_end = None;
        g.witness_run = ticks(n);
        g.keeper_after = g.keeper_before;
        g.keeper_after.reads += reads;
        g.keeper_after.max_gap = max_gap;
        // It read again after the run.
        g.resume.settled = g.keeper_after;
        g.resume.settled.reads += 1;
        buffered_verdict(&g)
    };
    let gap = Duration::from_millis(6);
    // Reads: one per 10 witness ticks of the run, inclusive.
    assert_eq!(killed(94, 9, gap), BufferedHold::OomKilled);
    assert_eq!(killed(94, 8, gap), BufferedHold::KeeperStalled);
    // At least one, also for a run of fewer than 10 ticks, and of none.
    assert_eq!(killed(9, 1, gap), BufferedHold::OomKilled);
    assert_eq!(killed(0, 1, gap), BufferedHold::OomKilled);
    assert_eq!(killed(0, 0, gap), BufferedHold::KeeperStalled);
    // The keeper that stopped reading at the spawn.
    assert_eq!(killed(94, 0, gap), BufferedHold::KeeperStalled);
    // The largest gap, inclusive at 10 periods.
    assert_eq!(killed(94, 94, ten), BufferedHold::OomKilled);
    assert_eq!(
        killed(94, 94, ten + Duration::from_nanos(1)),
        BufferedHold::KeeperStalled
    );
    // No OOM kill: a stalled keeper is not a verdict of its own there
    // (KeeperIdle judges the loop's reads).
    let mut g = buffered_facts_for(Some(14_600));
    g.keeper_after = g.keeper_before;
    g.keeper_after.max_gap = Duration::from_secs(1);
    assert_eq!(buffered_verdict(&g), BufferedHold::Held);
    // A keeper that stopped, whatever it read before: no read within
    // KEEPER_RESUME_TICKS after the writer's end (#78 review, run 2: a keeper
    // hung after 300 reads read 299 in a 2,814 ms run, largest gap 6 ms).
    let stopped = |mut g: BufferedFacts| {
        g.resume = no_resume(&g);
        g
    };
    let mut g = buffered_facts_for(None);
    g.oom_kill = 1;
    g.keeper_at_loop_end = None;
    g.run_ms = 2814;
    g.witness_run = ticks(2814 / 5);
    g.keeper_after = g.keeper_before;
    g.keeper_after.reads += 299;
    g.keeper_after.max_gap = Duration::from_micros(6256);
    g.resume.settled = g.keeper_after;
    g.resume.settled.reads += 1;
    assert_eq!(buffered_verdict(&g), BufferedHold::OomKilled);
    let g = stopped(g);
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperStalled);
    let m = buffered_failure(BufferedHold::KeeperStalled, &g);
    assert!(
        m.starts_with(
            "the buffered writer was OOM-killed (memory.events oom_kill 1) while the statistics \
             keeper stalled: 299 reads"
        ),
        "{m}"
    );
    assert!(
        m.contains("next read after the run none within 200 witness ticks"),
        "{m}"
    );
    // Also without an OOM kill: a held run with a stopped keeper is not Held.
    let g = stopped(buffered_facts_for(Some(14_600)));
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperStalled);
    let m = buffered_failure(BufferedHold::KeeperStalled, &g);
    assert!(m.starts_with("the statistics keeper stopped: "), "{m}");
    // One more read is enough, however late within the bound.
    let mut g = stopped(buffered_facts_for(Some(14_600)));
    g.resume.settled.reads += 1;
    g.resume.read_ms = Some(2_700);
    assert_eq!(buffered_verdict(&g), BufferedHold::Held);
    // A failure seen while waiting for that read is a failure.
    let mut g = stopped(buffered_facts_for(Some(14_600)));
    g.resume.settled.failed = Some(libc::EIO);
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperFailed);

    // A failure wins over a stall.
    let mut g = buffered_facts_for(None);
    g.oom_kill = 1;
    g.keeper_after = g.keeper_before;
    g.keeper_after.failed = Some(libc::ENODEV);
    assert_eq!(buffered_verdict(&g), BufferedHold::KeeperFailed);
    assert!(
        buffered_failure(BufferedHold::KeeperFailed, &g).contains("failed (errno 19)"),
        "{}",
        buffered_failure(BufferedHold::KeeperFailed, &g)
    );
}

#[test]
fn keeper_need_follows_the_witness() {
    for (n, silent, need) in [
        (0, 0, 1),
        (1, 0, 1),
        (9, 0, 1),
        (10, 0, 1),
        (19, 0, 1),
        (20, 0, 2),
        (20, 1, 2),
        (69, 19, 5),
        (69, 20, 6),
        (2662, 0, 266),
        (2662, 662, 200),
        (2662, 2612, 5),
        (2662, 2613, 266),
        (2662, 2662, 266),
        (u64::MAX, 0, u64::MAX / 10),
        (1, u64::MAX, 1),
    ] {
        let w = WitnessCount { ticks: n, silent };
        assert_eq!(keeper_need(w), need, "{w:?}");
        // Both spans use it, each with its own ticks, whatever the times.
        let mut f = buffered_facts_for(Some(14_600));
        f.witness_loop = Some(w);
        f.witness_run = ticks(7);
        assert_eq!((keeper_reads(&f).1, keeper_run_reads(&f).1), (need, 1));
        f.witness_loop = Some(ticks(7));
        f.witness_run = w;
        assert_eq!((keeper_reads(&f).1, keeper_run_reads(&f).1), (1, need));
        if n == 0 {
            f.witness_loop = Some(w);
            assert_eq!(buffered_verdict(&f), BufferedHold::NoWitness);
            continue;
        }
        // Reads equal to the need are Held, one less is KeeperIdle.
        let mut f = buffered_facts_for(Some(14_600));
        f.witness_loop = Some(w);
        f.keeper_before.reads = 0;
        for (reads, verdict) in [
            (need, BufferedHold::Held),
            (need - 1, BufferedHold::KeeperIdle),
        ] {
            f.keeper_at_loop_end = Some(KeeperReport {
                reads,
                ..f.keeper_before
            });
            assert_eq!(buffered_verdict(&f), verdict, "{reads} of {w:?}");
        }
    }
}

/// [`keeper_resume`] with a witness that ticks once per look, and a keeper
/// that shows `reads` reads (or `failed`) from tick `at` on.
fn resume_at(at: u64, reads: u64, failed: Option<i32>) -> KeeperResume {
    let after = buffered_facts_for(None).keeper_after;
    let tick = std::cell::Cell::new(1000);
    keeper_resume(
        after,
        KEEPER_RESUME_CAP,
        || {
            // The last look was one tick ago.
            let now = tick.get() - 1 - 1000;
            let mut r = after;
            if now >= at {
                r.reads += reads;
                r.failed = failed;
            }
            r
        },
        || tick.replace(tick.get() + 1),
    )
}

#[test]
fn keeper_resume_counts_witness_ticks() {
    // A read at tick 199 and at 200 is seen, at once.
    for at in [1, 199, 200] {
        let r = resume_at(at, 1, None);
        assert!(r.read_ms.is_some(), "{at}: {r:?}");
        assert_eq!(r.ticks, at, "{r:?}");
    }
    // None at 200: stopped, and the wait ends there.
    for at in [201, u64::MAX] {
        let r = resume_at(at, 1, None);
        assert_eq!((r.read_ms, r.ticks), (None, 200), "{at}");
        let mut f = buffered_facts_for(Some(14_600));
        f.keeper_after = r.settled;
        f.resume = r;
        assert_eq!(buffered_verdict(&f), BufferedHold::KeeperStalled);
    }
    // A failure while waiting ends the wait.
    let r = resume_at(3, 0, Some(libc::EIO));
    assert_eq!((r.read_ms, r.ticks), (None, 3));
    assert_eq!(r.settled.failed, Some(libc::EIO));
    let mut f = buffered_facts_for(Some(14_600));
    f.resume = r;
    assert_eq!(buffered_verdict(&f), BufferedHold::KeeperFailed);
    // A witness that never ticks does not hold the wait beyond its hang
    // bound, and time alone does not end it before.
    let after = buffered_facts_for(None).keeper_after;
    let hang = Duration::from_millis(20);
    let start = Instant::now();
    let r = keeper_resume(after, hang, || after, || 7);
    assert!(start.elapsed() >= hang);
    assert_eq!((r.read_ms, r.ticks, r.settled), (None, 0, after));
    // The cap ended that wait, not the ticks: nothing is judged, and the
    // run is retried (#178; it was KeeperStalled).
    let mut f = buffered_facts_for(Some(14_600));
    f.keeper_after = after;
    f.resume = r;
    assert!(resume_unjudged(&f));
    assert_eq!(buffered_verdict(&f), BufferedHold::NoWitness);
    // The same at tick 7.
    let first = std::cell::Cell::new(true);
    let r = keeper_resume(
        after,
        hang,
        || after,
        || if first.replace(false) { 0 } else { 7 },
    );
    assert_eq!((r.read_ms, r.ticks), (None, 7));
    f.resume = r;
    assert!(resume_unjudged(&f));
    assert_eq!(buffered_verdict(&f), BufferedHold::NoWitness);
    // 200 ticks without a read is a stop, a read at tick 200 is seen, a
    // failure at tick 3 is a failure: none of them is unjudged.
    let r = resume_at(201, 1, None);
    f.resume = r;
    assert!(!resume_unjudged(&f));
    assert_eq!(buffered_verdict(&f), BufferedHold::KeeperStalled);
    f.resume = resume_at(200, 1, None);
    assert!(!resume_unjudged(&f));
    assert_eq!(buffered_verdict(&f), BufferedHold::Held);
    f.resume = resume_at(3, 0, Some(libc::EIO));
    assert!(!resume_unjudged(&f));
    assert_eq!(buffered_verdict(&f), BufferedHold::KeeperFailed);
}

#[test]
fn witness_stops_on_drop() {
    // It ticks, and it is gone with its counter once dropped. A thread that
    // does not stop holds the join, and this test, for good; one that is
    // not joined still holds its counter. The drop runs also when a spawn
    // in the witness's scope panics.
    let wait_for_tick = |w: &Witness<'_>| {
        let start = Instant::now();
        while w.count().ticks < 2 {
            assert!(
                start.elapsed() < KEEPER_RESUME_CAP,
                "the witness does not tick"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    // Reads that never rise: every tick is in the keeper's gap.
    let state = std::thread::scope(|scope| {
        let w = Witness::start(scope, || 0);
        wait_for_tick(&w);
        let WitnessCount { ticks, silent } = w.count();
        assert_eq!(ticks, silent);
        let state = w.state.clone();
        drop(w);
        assert_eq!(Arc::strong_count(&state), 1, "the thread is gone");
        state
    });
    let stopped = lock(&state).count;
    std::thread::sleep(2 * STATS_KEEPER_PERIOD);
    assert_eq!(lock(&state).count, stopped);
    // Reads that rise every time: no tick is.
    let mut state = None;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        std::thread::scope(|scope| {
            let reads = std::sync::atomic::AtomicU64::new(1);
            let w = Witness::start(scope, move || reads.fetch_add(1, Ordering::Relaxed));
            state = Some(w.state.clone());
            wait_for_tick(&w);
            assert_eq!(w.count().silent, 0);
            panic!("the spawn failed (expected)");
        })
    }));
    let message = panicked.expect_err("the panic goes on");
    assert_eq!(
        message.downcast_ref::<&str>(),
        Some(&"the spawn failed (expected)")
    );
    let state = state.expect("the witness started");
    assert_eq!(Arc::strong_count(&state), 1, "the thread is gone");
}

/// What a keeper that reads once per `n` ticks shows over `span` ticks when
/// its first read in the span comes at tick `phase` (0-based): its reads
/// and the witness's count, as the test takes them.
fn slow_keeper(n: u64, span: u64, phase: u64) -> (u64, WitnessCount) {
    let mut w = WitnessState::default();
    // The keeper read before the span, as it does before the spawn.
    let mut reads = 100;
    w.tick(reads);
    let first = w.count.ticks;
    let mut done = 0;
    for t in 0..span {
        if t % n == phase {
            reads += 1;
            done += 1;
        }
        w.tick(reads);
    }
    (done, w.count.since(first))
}

#[test]
fn slow_keepers_fail_in_every_phase() {
    // K20, the plan's mutant, fails at the 6.1 floor's span (69 ticks), at
    // every span from 30 ticks on, and in every phase; so do keepers 50 and
    // 200 times too slow at 20 ticks and more.
    for (n, from) in [(20, 30), (50, 20), (200, 20)] {
        for span in (from..=700).chain([69, 228]) {
            for phase in 0..n {
                let (done, w) = slow_keeper(n, span, phase);
                assert!(
                    done < keeper_need(w),
                    "K{n} over {span} ticks, phase {phase}: {done} reads, {w:?}, need {}",
                    keeper_need(w)
                );
            }
        }
    }
    // Below 30 ticks K20 can pass in some phase, with or without the gap
    // left out: the rule of a tenth cannot see it there.
    let passes = |span| {
        (0..20).any(|p| {
            let (done, w) = slow_keeper(20, span, p);
            done >= keeper_need(w)
        })
    };
    assert!(passes(29));
    // With the gap always left out, K20 passed the floor test on an idle
    // host at 39 ticks with 2 reads (review run 2 of PR 168, measured); in
    // the same phases it fails now.
    let always = |w: WitnessCount| (w.ticks.saturating_sub(w.silent) / 10).max(1);
    let phases = |need: &dyn Fn(WitnessCount) -> u64| {
        (0..20)
            .filter(|&p| {
                let (done, w) = slow_keeper(20, 39, p);
                done >= need(w)
            })
            .count()
    };
    assert!(phases(&always) > 0);
    assert_eq!(phases(&keeper_need), 0);
}

/// The keeper's largest gap in ticks: the longest run of wake-ups without a
/// new read, the open one included, and the span's start cut off the ticks
/// only.
#[test]
fn witness_counts_the_largest_gap() {
    let mut w = WitnessState::default();
    let mut seen = Vec::new();
    for reads in [3, 3, 3, 4, 4, 4, 4, 9, 9] {
        w.tick(reads);
        seen.push((w.count.ticks, w.count.silent));
    }
    assert_eq!(
        seen,
        [
            (1, 0),
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 2),
            (6, 2),
            (7, 3),
            (8, 3),
            (9, 3)
        ]
    );
    // Open at the end, and longer than any before.
    for _ in 0..3 {
        w.tick(9);
    }
    let silent = 4;
    assert_eq!(w.count, WitnessCount { ticks: 12, silent });
    assert_eq!(w.count.since(2), WitnessCount { ticks: 10, silent });
    assert_eq!(w.count.since(20), WitnessCount { ticks: 0, silent });
    // A keeper at 20 periods beside a witness at one.
    let mut w = WitnessState::default();
    for n in 0..400u64 {
        w.tick(n / 20);
    }
    assert_eq!(w.count.ticks, 400);
    assert!((19..=20).contains(&w.count.silent), "{w:?}");
    assert_eq!(keeper_need(w.count), 38);
}

#[test]
fn buffered_failure_messages() {
    let f = buffered_facts_for;
    let mut failed_keeper = f(Some(14_600));
    failed_keeper.keeper_before.failed = Some(libc::ENODEV);
    // A writer OOM-killed mid-loop: loop_start and its last progress key
    // stay, from a partial output parsed like a real one.
    let partial = support::parse_probe(support::Output {
        status: ExitStatus::Signaled(9),
        stdout: "BONELI_PROBE loop_start=1\nBONELI_PROBE progress=16:3:389\n\
                 BONELI_PROBE progress=48:12:470\n"
            .to_string(),
        stderr: String::new(),
        denials: Default::default(),
    });
    let before = f(None).keeper_before;
    let mut oom = buffered_facts(
        &BufferedRun {
            probe: partial,
            keeper_before: before,
            keeper_at_loop_end: None,
            keeper_after: f(None).keeper_after,
            witness_loop: None,
            witness_run: ticks(94),
            run_ms: 470,
            wait: f(None).wait,
            resume: f(None).resume,
        },
        f(None).setup,
        1,
        80,
        "259:0 rbytes=0 wbytes=1572864 rios=0 wios=12 dbytes=0 dios=0",
        1_572_864,
    );
    oom.kernel = "7.0.0-1019-azure".to_string();
    assert!(oom.loop_start);
    assert_eq!(oom.last_progress.as_deref(), Some("48:12:470"));
    assert_eq!((oom.loop_ms, oom.wbytes), (None, 1_572_864));
    let mut writer = f(Some(14_600));
    writer.status = ExitStatus::Exited(101);
    let mut not_buffered = f(Some(14_600));
    not_buffered.loop_file_dirty = 0;
    not_buffered.loop_file_writeback = 0;
    let mut off = f(Some(14_600));
    off.wbytes = 4096;
    let mut stalled = oom.clone();
    stalled.keeper_after = stalled.keeper_before;
    let mut idle = f(Some(14_600));
    idle.keeper_at_loop_end = Some(idle.keeper_before);
    idle.witness_loop = Some(ticks(2662));
    let mut no_witness = f(Some(14_600));
    no_witness.witness_loop = Some(ticks(0));
    let cases = [
        (
            BufferedHold::KeeperFailed,
            &failed_keeper,
            "the sandbox's memory statistics keeper failed",
        ),
        (
            BufferedHold::KeeperStalled,
            &stalled,
            "the buffered writer was OOM-killed (memory.events oom_kill 1) while the statistics keeper stalled: 0 reads in the run's 470 ms",
        ),
        (
            BufferedHold::OomKilled,
            &oom,
            "the buffered writer was OOM-killed (memory.events oom_kill 1) although the statistics keeper read",
        ),
        (
            BufferedHold::WriterFailed,
            &writer,
            "the buffered writer failed",
        ),
        (
            BufferedHold::NotBuffered,
            &not_buffered,
            "the write loop left no dirty data",
        ),
        (
            BufferedHold::OffDevice,
            &off,
            "the buffered bytes reached no disk: 4096 after fdatasync on the io.stat line with the most, under the 536870912 bytes written",
        ),
        (
            BufferedHold::NoWitness,
            &no_witness,
            "the witness thread did not tick during the loop's 14600 ms",
        ),
        (
            BufferedHold::KeeperIdle,
            &idle,
            "the statistics keeper read 0 times during the loop, under the 266 (one per 10 witness ticks (2662 (0 in the keeper's largest gap)), the largest gap left out from 50 others)",
        ),
    ];
    for (v, facts, prefix) in cases {
        let m = buffered_failure(v, facts);
        assert!(m.starts_with(prefix), "{v:?}: {m}");
        for part in [
            "kernel 7.0.0-1019-azure".to_string(),
            format!("status {:?}", facts.status),
            format!("oom_kill {}", facts.oom_kill),
            format!("loop_start {}", facts.loop_start),
            format!("loop_ms {}", opt_number(facts.loop_ms)),
            format!("elapsed_ms {}", opt_number(facts.elapsed_ms)),
            format!(
                "last progress {}",
                facts.last_progress.as_deref().unwrap_or("none")
            ),
            format!("loop file_dirty {}", facts.loop_file_dirty),
            format!("loop file_writeback {}", facts.loop_file_writeback),
            format!("wbytes {} after fdatasync", facts.wbytes),
            "size 536870912".to_string(),
            "memory.max 268435456".to_string(),
            format!("keeper before [{}]", keeper_text(Some(facts.keeper_before))),
            format!(
                "at the loop's end [{}]",
                keeper_text(facts.keeper_at_loop_end)
            ),
            format!("after the run [{}]", keeper_text(Some(facts.keeper_after))),
            format!("over run_ms {}", facts.run_ms),
            format!(
                "writer wait {} ms, own_ms {}, writer run delay 0ns",
                facts.wait.wall.as_millis(),
                facts.wait.own.as_millis()
            ),
            format!(
                "witness ticks in the loop {}, in the run {}",
                witness_text(facts.witness_loop),
                witness_text(Some(facts.witness_run))
            ),
            format!("next read after the run {}", resumed_text(facts.resume)),
            format!("settled [{}]", keeper_text(Some(facts.resume.settled))),
        ] {
            assert!(m.contains(&part), "{v:?}: {part:?} missing in {m}");
        }
        // Every io.stat line.
        for line in facts.io_stat.lines() {
            assert!(m.contains(line), "{v:?}: {line:?} missing in {m}");
        }
    }
    let m = buffered_failure(BufferedHold::OomKilled, &oom);
    assert!(m.contains("loop_ms none"), "{m}");
    assert!(m.contains("last progress 48:12:470"), "{m}");
    assert!(m.contains("at the loop's end [none]"), "{m}");
    assert!(
        m.contains("witness ticks in the loop none, in the run 94 (0 in the keeper's"),
        "{m}"
    );
    assert!(m.contains("reads 100 late 0"), "{m}");
    // A killed run still shows what the keeper did during it.
    let reads = 470 / STATS_KEEPER_PERIOD.as_millis();
    assert_eq!(buffered_verdict(&oom), BufferedHold::OomKilled);
    assert!(
        m.contains(&format!(
            "read {reads} times in the run's 470 ms (need 9, one per 10 witness ticks (94 (0 in"
        )),
        "{m}"
    );
    // A stopped or stalled keeper's message names the witness too.
    let s = buffered_failure(BufferedHold::KeeperStalled, &stalled);
    assert!(
        s.contains("(need 9, one per 10 witness ticks (94 (0 in"),
        "{s}"
    );
    assert!(
        m.contains(&format!("after the run [reads {}", 100 + reads)),
        "{m}"
    );
    assert_eq!(buffered_verdict(&stalled), BufferedHold::KeeperStalled);
}

#[test]
fn io_write_size_forms() {
    use crate::support::probe::{IO_WRITE_CHUNK, io_write_size};
    assert_eq!(IO_WRITE_CHUNK, 1_048_576);
    for (size, want) in [
        ("1048576", 1 << 20),
        ("16777216", 16 << 20),
        ("536870912", 512 << 20),
    ] {
        assert_eq!(io_write_size(size), Ok(want), "{size}");
    }
    // Whole writes only, and a plain number.
    for size in [
        "0",
        "1",
        "1048575",
        "1048577",
        "",
        "abc",
        " 1048576",
        "+1048576",
        "-1048576",
        "18446744073709551616",
    ] {
        assert!(io_write_size(size).is_err(), "size {size:?}");
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn cgroup_namespace_root_is_sandbox_cgroup() {
    // The child enters its cgroup at clone (CLONE_INTO_CGROUP) and creates
    // the cgroup namespace after it, so the namespace is rooted at the
    // sandbox's cgroup: its own path is `/`, and the cgroup2 mount shows
    // the sandbox's limits. A child left in the runner's cgroup (no
    // CLONE_INTO_CGROUP) sees both differ. A namespace created by clone3
    // together with CLONE_INTO_CGROUP is rooted at the sandbox's cgroup too
    // on the dev host's kernel (measured, ADR-007 D8), so this test cannot
    // tell the two orders apart there; `spawn_clone_flags` pins the order.
    let cg = cgroup::create("cgns", &limits(40 << 20, 16, (100_000, 100_000)));
    let fixture = Fixture::new("cgns");
    let p = run_probe_in(
        "read",
        ids(0, 0),
        &[(
            "BONELI_PROBE_FILES",
            "/proc/self/cgroup,/sys/fs/cgroup/memory.max",
        )],
        root_with_cgroup(&fixture),
        &cg,
    );
    p.assert_ok();
    assert_eq!(p.get("file:/proc/self/cgroup").trim(), "0::/", "{}", p.raw);
    assert_eq!(
        p.get("file:/sys/fs/cgroup/memory.max").trim(),
        (40u64 << 20).to_string(),
        "{}",
        p.raw
    );
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn sandbox_cannot_touch_own_limits() {
    // The sandbox's cgroup files belong to the host user the inside id
    // maps to, so only the read-only mount keeps them unwritable.
    for id in [0, 999] {
        let cg = cgroup::sandbox("own-limits");
        let fixture = Fixture::new("own-limits");
        let p = run_probe_in(
            "write",
            ids(id, id),
            &[(
                "BONELI_PROBE_WRITES",
                "/sys/fs/cgroup/memory.max=max,/sys/fs/cgroup/cgroup.kill=1,/sys/fs/cgroup/pids.max=max",
            )],
            root_with_cgroup(&fixture),
            &cg,
        );
        p.assert_ok();
        for file in ["memory.max", "cgroup.kill", "pids.max"] {
            assert_eq!(
                p.get(&format!("errno:/sys/fs/cgroup/{file}")),
                libc::EROFS.to_string(),
                "inside id {id}, {file}: {}",
                p.raw
            );
        }
        assert_eq!(
            read(&cg, "memory.max").trim(),
            cgroup::MEMORY_MAX.to_string()
        );
        cg.destroy().expect("destroy");
    }
}

/// A sub-cgroup of the harness parent with exactly `controllers` enabled
/// for its children, removed on drop.
struct SubParent {
    path: PathBuf,
}

impl SubParent {
    fn new(tag: &str, controllers: &[&str]) -> SubParent {
        SubParent::under(cgroup::parent().path(), tag, controllers)
    }

    /// The same below `dir`; dropped before the one it is in.
    fn under(dir: &Path, tag: &str, controllers: &[&str]) -> SubParent {
        let path = dir.join(cgroup::unique_name(tag));
        std::fs::create_dir(&path).expect("mkdir a sub-cgroup");
        let sp = SubParent { path };
        let enable: Vec<String> = controllers.iter().map(|c| format!("+{c}")).collect();
        if !enable.is_empty() {
            std::fs::write(sp.path.join("cgroup.subtree_control"), enable.join(" "))
                .expect("enable controllers");
        }
        sp
    }
}

impl Drop for SubParent {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(self.path.join("leaf"));
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids)"]
fn parent_without_controllers_rejected() {
    let all = ALL_CONTROLLERS;
    // Only pids: the first missing one in the order cpu, io, memory, pids.
    let sp = SubParent::new("ctl-pids", &["pids"]);
    assert!(
        matches!(Parent::open(&sp.path), Err(Error::ControllerMissing("cpu"))),
        "{:?}",
        Parent::open(&sp.path)
    );
    drop(sp);
    // Each controller alone missing is named.
    for missing in all {
        let rest: Vec<&str> = all.iter().copied().filter(|c| *c != missing).collect();
        let sp = SubParent::new("ctl", &rest);
        match Parent::open(&sp.path) {
            Err(Error::ControllerMissing(c)) => assert_eq!(c, missing),
            other => panic!("without {missing}: {other:?}"),
        }
    }
    let sp = SubParent::new("ctl-all", &all);
    Parent::open(&sp.path).expect("all four enabled");
    drop(sp);
    // Not a cgroup v2 directory at all.
    let tree = crate::support::rootfs::Tree::new("not-cgroup");
    assert!(
        matches!(Parent::open(tree.path()), Err(Error::NotCgroup2(_))),
        "{:?}",
        Parent::open(tree.path())
    );
}

/// The four controllers every sandbox parent has.
const ALL_CONTROLLERS: [&str; 4] = ["cpu", "io", "memory", "pids"];

/// Limits no disk reaches, so they hold nothing back: 2^40 bytes per
/// second, and 2^31 operations, since the kernel keeps operations in 32
/// bits, where 2^32 - 1 is no limit (`tg_set_limit`).
const UNREACHED: [&str; 4] = [
    "rbps=1099511627776",
    "riops=2147483648",
    "wbps=1099511627776",
    "wiops=2147483648",
];

/// An `io.max` line on a cgroup without processes, the only kind of
/// cgroup a test sets one on (ADR-046, D5).
struct IoMaxLine {
    file: PathBuf,
    dev: String,
}

impl IoMaxLine {
    /// Sets `limit` on the first whole disk that takes it, the smallest
    /// disk first: that one is the least likely to be in use.
    fn set(cgroup: &Path, limit: &str) -> IoMaxLine {
        let procs = std::fs::read_to_string(cgroup.join("cgroup.procs")).expect("cgroup.procs");
        assert_eq!(procs, "", "a limit on a cgroup with processes");
        let file = cgroup.join("io.max");
        let mut disks: Vec<(u64, String)> = std::fs::read_dir("/sys/block")
            .expect("list /sys/block")
            .filter_map(|d| {
                let d = d.ok()?.path();
                let number = |f: &str| std::fs::read_to_string(d.join(f)).ok();
                let size = number("size")?.trim().parse().ok()?;
                Some((size, number("dev")?.trim().to_string()))
            })
            .collect();
        disks.sort();
        for (_, dev) in &disks {
            if std::fs::write(&file, format!("{dev} {limit}")).is_ok() {
                let set = IoMaxLine {
                    file,
                    dev: dev.clone(),
                };
                let line = set.read();
                assert!(
                    line.starts_with(&format!("{dev} ")) && line.contains(limit),
                    "{line:?}"
                );
                return set;
            }
        }
        panic!("no disk takes {limit} in {}: {disks:?}", file.display());
    }

    fn read(&self) -> String {
        std::fs::read_to_string(&self.file).expect("read io.max")
    }

    fn lift(self) {
        let none = format!("{} rbps=max wbps=max riops=max wiops=max", self.dev);
        std::fs::write(&self.file, none).expect("lift the limit");
        assert_eq!(self.read().trim(), "", "lifted");
    }

    /// Fails unless `result` refuses exactly this limit.
    fn assert_refused<T: std::fmt::Debug>(&self, what: &str, result: Result<T, Error>) {
        match result {
            Err(Error::AncestorIoLimit { path, line }) => {
                assert_eq!(path.join("io.max"), self.file, "{what}");
                assert_eq!(line, self.read().trim_end(), "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), user namespaces"]
fn sandbox_cgroup_has_no_io_limit() {
    // A limit on a sandbox is a lever on the host: what the sandbox queues
    // under it keeps its file system locks for size / rate (ADR-046).
    let cg = cgroup::sandbox("no-io-limit");
    assert_eq!(read(&cg, "io.max"), "");
    let fixture = Fixture::new("no-io-limit");
    let p = run_probe_in(
        "read",
        ids(0, 0),
        &[("BONELI_PROBE_FILES", "/sys/fs/cgroup/io.max")],
        root_with_cgroup(&fixture),
        &cg,
    );
    p.assert_ok();
    assert_eq!(p.get("file:/sys/fs/cgroup/io.max"), "", "{}", p.raw);
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), a disk in /sys/block"]
fn parent_under_an_io_limit_rejected() {
    // On the parent itself and on its parent, each field alone: refused
    // before anything is moved, and accepted again once lifted.
    let top = SubParent::new("io-top", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-sub", &ALL_CONTROLLERS);
    let fresh = SubParent::under(&top.path, "io-fresh", &[]);
    for (parent, at) in [(&sub, &sub), (&sub, &top), (&fresh, &fresh), (&fresh, &top)] {
        for limit in UNREACHED {
            let set = IoMaxLine::set(&at.path, limit);
            if parent.path == sub.path {
                set.assert_refused(&format!("open, {limit}"), Parent::open(&parent.path));
            }
            set.assert_refused(
                &format!("vacate, {limit}"),
                Parent::vacate_and_delegate(&parent.path),
            );
            assert!(
                !parent.path.join("leaf").exists(),
                "{limit}: vacate changed the cgroup before the check"
            );
            set.lift();
        }
    }
    Parent::open(&sub.path).expect("no limit left");
    Parent::vacate_and_delegate(&fresh.path).expect("no limit left");
    assert!(fresh.path.join("leaf").exists());
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), a disk in /sys/block"]
fn create_under_a_later_io_limit_rejected() {
    // A limit set while the runner holds its parent open, as `systemctl
    // set-property` does, stops the next sandbox.
    let top = SubParent::new("io-later", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-later-sub", &ALL_CONTROLLERS);
    let parent = Parent::open(&sub.path).expect("open before the limit");
    let path = sub.path.join("sandbox");
    for at in [&sub, &top] {
        let set = IoMaxLine::set(&at.path, UNREACHED[0]);
        set.assert_refused(
            "create",
            Cgroup::create(&parent, "sandbox", &cgroup::default_limits()),
        );
        assert!(!path.exists(), "{} was made", path.display());
        assert!(!boneli_sys::leaked_cgroups().contains(&path));
        set.lift();
        Cgroup::create(&parent, "sandbox", &cgroup::default_limits())
            .expect("create once lifted")
            .destroy()
            .expect("destroy");
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids)"]
fn unreadable_io_max_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let top = SubParent::new("io-unread", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-unread-sub", &ALL_CONTROLLERS);
    let parent = Parent::open(&sub.path).expect("open while readable");
    for at in [&sub, &top] {
        let file = at.path.join("io.max");
        let mode = |m: u32| {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).expect("chmod");
        };
        mode(0o000);
        for (what, result) in [
            ("open", Parent::open(&sub.path).map(drop)),
            ("vacate", Parent::vacate_and_delegate(&sub.path).map(drop)),
            (
                "create",
                Cgroup::create(&parent, "sandbox", &cgroup::default_limits()).map(drop),
            ),
        ] {
            match result {
                Err(Error::IoLimitUnknown { path, error }) => {
                    assert_eq!(path, at.path, "{what}");
                    assert!(
                        matches!(
                            *error,
                            Error::CgroupFile {
                                file: "io.max",
                                errno: libc::EACCES
                            }
                        ),
                        "{what}: {error:?}"
                    );
                }
                other => panic!("{what}, {}: {other:?}", file.display()),
            }
        }
        assert!(!sub.path.join("leaf").exists());
        assert!(!sub.path.join("sandbox").exists());
        mode(0o644);
    }
    Parent::open(&sub.path).expect("readable again");
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), a disk in /sys/block"]
fn search_only_ancestor_is_passed() {
    // An ancestor that can be passed but not listed refuses nobody, and its
    // limit is still seen; one that cannot be searched hides its io.max, so
    // it is an error with its path, also for a parent held open.
    use std::os::unix::fs::PermissionsExt;
    let top = SubParent::new("io-search", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-search-sub", &ALL_CONTROLLERS);
    let parent = Parent::open(&sub.path).expect("open while listable");
    let mode = |m: u32| {
        std::fs::set_permissions(&top.path, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    let set = IoMaxLine::set(&top.path, UNREACHED[0]);
    mode(0o311);
    let limited = Parent::open(&sub.path);
    mode(0o755);
    set.assert_refused("search-only with a limit", limited);
    set.lift();
    mode(0o311);
    let opened = Parent::open(&sub.path);
    mode(0o600);
    let hidden = Cgroup::create(&parent, "sandbox", &cgroup::default_limits());
    mode(0o755);
    assert!(opened.is_ok(), "{opened:?}");
    match hidden {
        Err(Error::IoLimitUnknown { path, error }) => {
            assert_eq!(path, top.path);
            assert!(
                matches!(
                    *error,
                    Error::CgroupFile {
                        file: "io.max",
                        errno: libc::EACCES
                    }
                ),
                "{error:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Runs `setup` (a shell snippet over `$1`, `$2` and `$3`) in
/// `unshare <flags>`, started in the cgroup `enter` (of the run where
/// `None`), and then the probe's `action` with `env`.
fn probe_in_namespaces(
    flags: &str,
    enter: Option<&Path>,
    setup: &str,
    args: [&Path; 3],
    action: &str,
    env: &[(&str, &str)],
) -> support::Probe {
    // Before anything is forked: the harness moves the run's processes once.
    cgroup::parent();
    let script = format!("set -e; {setup}; exec \"$0\" --exact probe --nocapture --quiet");
    let out = std::process::Command::new("sh")
        .args([
            "-c",
            "[ -z \"$0\" ] || echo $$ > \"$0/cgroup.procs\"; exec \"$@\"",
        ])
        .arg(enter.unwrap_or(Path::new("")))
        .args(["unshare", flags, "sh", "-c", &script])
        .arg(std::env::current_exe().expect("current_exe"))
        .args(args)
        .env(support::probe::ACTION_VAR, action)
        .envs(env.iter().copied())
        .output()
        .expect("run unshare");
    let p = support::parse_probe(support::Output {
        status: match out.status.code() {
            Some(c) => ExitStatus::Exited(c),
            None => ExitStatus::Signaled(-1),
        },
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        denials: Default::default(),
    });
    p.assert_ok();
    p
}

/// [`probe_in_namespaces`] with `parent-open`: what it printed for each of
/// `paths`.
fn parent_open_in(
    flags: &str,
    enter: Option<&Path>,
    setup: &str,
    args: [&Path; 3],
    paths: &[&Path],
) -> Vec<String> {
    let names: Vec<&str> = paths.iter().map(|p| p.to_str().expect("utf-8")).collect();
    let joined = names.join(",");
    let env = [("BONELI_PROBE_FILES", joined.as_str())];
    let p = probe_in_namespaces(flags, enter, setup, args, "parent-open", &env);
    names
        .iter()
        .map(|path| p.get(&format!("open:{path}")).to_string())
        .collect()
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), user namespaces, unshare and mount"]
fn covered_ancestor_is_no_end() {
    // Something mounted over an ancestor after the parent was opened leads
    // `..` out of the hierarchy, short of the root of the cgroup's mount:
    // create refuses, and works again once it is gone.
    let top = SubParent::new("io-cover", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-cover-sub", &ALL_CONTROLLERS);
    let other = SubParent::new("io-cover-other", &[]);
    let args = [&*sub.path; 3];
    let env = [
        ("BONELI_PROBE_FILES", sub.path.to_str().expect("utf-8")),
        ("BONELI_PROBE_FILE", other.path.to_str().expect("utf-8")),
    ];
    let p = probe_in_namespaces("-Urm", None, ":", args, "create-covered", &env);
    assert_eq!(p.get("clear"), "ok", "{}", p.raw);
    for key in ["tmpfs", "bind"] {
        let text = p.get(key);
        assert!(
            text.starts_with("IoLimitUnknown") && text.contains("reaching the root"),
            "{key}: {text}"
        );
    }
    assert_eq!(p.get("clear_again"), "ok", "{}", p.raw);
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), user namespaces, unshare and mount"]
fn bind_above_the_namespace_is_partial() {
    // In a cgroup namespace rooted at top/sub/x, a bind of top/sub shows as
    // `/..`, like the host's mount does as `/../..`; only the host's is the
    // root of the hierarchy.
    let top = SubParent::new("io-above", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-above-sub", &ALL_CONTROLLERS);
    let x = SubParent::under(&sub.path, "x", &[]);
    let tree = crate::support::rootfs::Tree::new("io-above");
    let part = tree.dir("part");
    let seen = parent_open_in(
        "-UrmC",
        Some(&x.path),
        "mount --bind \"$1\" \"$2\"",
        [&sub.path, &part, &part],
        &[&part, &sub.path],
    );
    assert!(
        seen[0].starts_with("PartialCgroupMount") && seen[0].contains("root: \"/..\""),
        "{seen:?}"
    );
    assert_eq!(seen[1], "ok", "{seen:?}");
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), user namespaces, unshare and mount, a disk in /sys/block"]
fn partial_cgroup_mounts_are_refused() {
    // A bind of one cgroup shows no ancestor of it, so a limit up there
    // cannot be seen: refused, whether it sits outside cgroup2 or on a
    // cgroup that is not its parent. A bind onto itself (what systemd's
    // ReadWritePaths= makes) and a bind of the whole hierarchy are passed,
    // and a limit above is found through both. The same in another cgroup
    // namespace, where the host's mounts show as `/..`.
    let top = SubParent::new("io-bind", &ALL_CONTROLLERS);
    let sub = SubParent::under(&top.path, "io-bind-sub", &ALL_CONTROLLERS);
    let other = SubParent::new("io-bind-other", &ALL_CONTROLLERS);
    let spot = SubParent::under(&other.path, "spot", &[]);
    let tree = crate::support::rootfs::Tree::new("io-bind");
    let (part, whole) = (tree.dir("part"), tree.dir("whole"));
    let rel = sub.path.strip_prefix("/sys/fs/cgroup").expect("cgroup2");
    let through_whole = whole.join(rel);
    let setup = "mount --bind \"$1\" \"$2/part\"; mount --bind \"$1\" \"$3\"; \
                 mount --rbind /sys/fs/cgroup \"$2/whole\"; mount --bind \"$1\" \"$1\"";
    let paths = [&*part, &*spot.path, &*sub.path, &*through_whole];
    let open = |flags: &str| {
        parent_open_in(
            flags,
            None,
            setup,
            [&sub.path, tree.path(), &spot.path],
            &paths,
        )
    };
    let refused = |flags: &str, seen: &[String]| {
        let leaf = sub
            .path
            .file_name()
            .expect("a name")
            .to_str()
            .expect("utf-8");
        for (path, text) in paths.iter().zip(seen).take(2) {
            assert!(
                text.starts_with("PartialCgroupMount") && text.contains(leaf),
                "{flags} {}: {text}",
                path.display()
            );
        }
    };
    for flags in ["-Urm", "-UrmC"] {
        let seen = open(flags);
        refused(flags, &seen);
        assert_eq!(seen[2..], ["ok", "ok"], "{flags}");
        let set = IoMaxLine::set(&top.path, UNREACHED[0]);
        let seen = open(flags);
        set.lift();
        refused(flags, &seen);
        for text in &seen[2..] {
            assert!(
                text.starts_with("AncestorIoLimit")
                    && text.contains(
                        top.path
                            .file_name()
                            .expect("a name")
                            .to_str()
                            .expect("utf-8")
                    ),
                "{flags}: {text}"
            );
        }
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn destroy_kills_all_and_removes() {
    let cg = cgroup::sandbox("destroy");
    let fixture = Fixture::new("destroy");
    let mut children: Vec<_> = (0..3)
        .map(|_| spawn(&spec(fixture.root(), &cg, "/bin/sleep", &["30"])).expect("spawn a sleeper"))
        .collect();
    assert_eq!(populated(&cg), 1);
    assert_eq!(read(&cg, "cgroup.procs").lines().count(), 3);
    let path = cg.path().to_path_buf();
    let start = Instant::now();
    cg.destroy().expect("destroy");
    report(&format!(
        "destroy_kills_all_and_removes: destroy took {:?}",
        start.elapsed()
    ));
    assert!(!path.exists(), "{} still exists", path.display());
    for child in &mut children {
        assert_eq!(
            wait_bounded(child, Duration::from_secs(10)),
            ExitStatus::Signaled(libc::SIGKILL)
        );
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids)"]
fn vacate_moves_every_process() {
    let sp = SubParent::new("vacate", &[]);
    let mut sleepers: Vec<_> = (0..2)
        .map(|_| {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("start a sleeper")
        })
        .collect();
    for s in &sleepers {
        std::fs::write(sp.path.join("cgroup.procs"), s.id().to_string())
            .expect("move a sleeper into the sub-cgroup");
    }
    let parent = Parent::vacate_and_delegate(&sp.path).expect("vacate and delegate");
    let procs = std::fs::read_to_string(sp.path.join("cgroup.procs")).expect("procs");
    assert_eq!(procs.trim(), "", "nothing left in the parent");
    let leaf = std::fs::read_to_string(sp.path.join("leaf/cgroup.procs")).expect("leaf procs");
    for s in &sleepers {
        assert!(
            leaf.lines().any(|l| l == s.id().to_string()),
            "{} not in leaf/: {leaf:?}",
            s.id()
        );
    }
    let enabled =
        std::fs::read_to_string(sp.path.join("cgroup.subtree_control")).expect("subtree_control");
    let mut enabled: Vec<&str> = enabled.split_whitespace().collect();
    enabled.sort_unstable();
    assert_eq!(enabled, ["cpu", "io", "memory", "pids"]);
    // The returned parent takes sandbox cgroups.
    let cg = Cgroup::create(&parent, "child", &cgroup::default_limits()).expect("create");
    cg.destroy().expect("destroy");
    for s in &mut sleepers {
        let _ = s.kill();
        let _ = s.wait();
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids), user and PID namespaces, unshare"]
fn vacate_gives_up_on_a_busy_cgroup() {
    // A process of another PID namespace is in the cgroup: it reads as pid
    // 0 there, so it cannot be moved from inside, and the cgroup stays busy
    // for as long as it lives. Vacating keeps trying for its 1 s and
    // returns the kernel's EBUSY; it does not give up at once, as it did on
    // a thread that took 3 ms to exit. A process that enters meanwhile is
    // moved too.
    let sp = SubParent::new("vacate-busy", &[]);
    let mut sleeper = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("start a sleeper");
    let moved = std::fs::write(sp.path.join("cgroup.procs"), sleeper.id().to_string());
    let path = sp.path.to_str().expect("utf-8");
    let p = probe_in_namespaces(
        "-Urpf",
        None,
        ":",
        [&*sp.path; 3],
        "vacate",
        &[("BONELI_PROBE_FILE", path)],
    );
    let procs = read_procs(&sp.path);
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    moved.expect("move the sleeper into the sub-cgroup");
    assert_eq!(procs.trim(), sleeper.id().to_string(), "still there");
    assert_eq!(
        p.get("vacate"),
        format!(
            "CgroupFile {{ file: \"cgroup.subtree_control\", errno: {} }}",
            libc::EBUSY
        ),
        "{}",
        p.raw
    );
    let ms: u64 = p.get("vacate_ms").parse().expect("vacate_ms");
    report(&format!("vacate_gives_up_on_a_busy_cgroup: {ms} ms"));
    assert!(ms >= 1000, "{}", p.raw);
    assert_eq!(p.get("late_moved"), "true", "{}", p.raw);
    // Free again, it is vacated.
    Parent::vacate_and_delegate(&sp.path).expect("vacate once the sleeper is gone");
}

/// `cgroup.procs` of the cgroup at `path`.
fn read_procs(path: &Path) -> String {
    std::fs::read_to_string(path.join("cgroup.procs")).expect("read cgroup.procs")
}

/// Hang bound of the wait for `populated 0` after a failed spawn (#173).
///
/// From Linux 6.19 (commit d245698d727a) an exiting task leaves its css_set,
/// which is what clears `populated`, only after its last context switch, so
/// the parent's `waitid` can return while `cgroup.events` still says
/// `populated 1`. `cgroup.procs` and `cgroup.threads` read empty in that
/// window because commit a72f73c4dd9b (Linux 7.0, `Cc: stable # v6.19+`)
/// hides tasks with `PF_EXITING` from them. A 6.19.y kernel without that
/// backport lists the reaped child there during the window, so the
/// `cgroup.procs` assertion before the wait fails on it; CI runs 7.0 and
/// the 6.1 floor, where the unlink still precedes the reap. Measured
/// on CI (issue #173): at the first read after a failed spawn, 44 of
/// 60,000 spawns on arm64 Linux 7.0 (13 of 30,000 in the full suite, 31 of 30,000 beside 4
/// spinning processes) and 51 of 59,000 on x86_64 7.0 saw `populated 1`
/// with both lists empty; all cleared within 8,982 us (median 1,020 us);
/// 0 of 78,000 on arm64 Linux 6.8. The bound is 100 times that longest
/// window, rounded up to a whole second, and not below 1 s: a pass never
/// waits for it, and only a task that really stays waits for it once. A
/// bound under the window brings the flake back; a much longer one only
/// delays the report of a leak, which the `cgroup.procs` assertion before
/// the wait reports at once anyway.
const UNPOPULATED_WAIT: Duration = Duration::from_secs(1);

/// Pause between two reads of `cgroup.events` in that wait: about the
/// median window, so a pass reads the file a few times at most.
const UNPOPULATED_PAUSE: Duration = Duration::from_millis(1);

/// Reads `ready` until it is `Ok`: at once, then every `pause`, and once
/// more after `bound` has passed. Returns how long that took, or the last
/// state `ready` gave.
fn wait_until(
    bound: Duration,
    pause: Duration,
    mut ready: impl FnMut() -> Result<(), String>,
) -> Result<Duration, String> {
    let start = Instant::now();
    loop {
        // Taken before the read, so the read that starts after the bound
        // is the last one.
        let last = start.elapsed() >= bound;
        match ready() {
            Ok(()) => return Ok(start.elapsed()),
            Err(state) if last => return Err(state),
            Err(_) => std::thread::sleep(pause),
        }
    }
}

/// The failure of [`wait_unpopulated`]: all three files, so a task left
/// behind can be told from one still on its way out.
fn unpopulated_message(events: &str, procs: &str, threads: &str, bound: Duration) -> String {
    format!(
        "still populated after {bound:?}: cgroup.events {events:?}, \
         cgroup.procs {procs:?}, cgroup.threads {threads:?}"
    )
}

/// Waits until `cg` reads `populated 0`, at most [`UNPOPULATED_WAIT`], and
/// returns how long that took.
fn wait_unpopulated(cg: &Cgroup) -> Duration {
    wait_until(UNPOPULATED_WAIT, UNPOPULATED_PAUSE, || {
        let events = read(cg, "cgroup.events");
        if keyed(&events, "populated") == 0 {
            Ok(())
        } else {
            Err(events)
        }
    })
    .unwrap_or_else(|events| {
        panic!(
            "{}",
            unpopulated_message(
                &events,
                &read(cg, "cgroup.procs"),
                &read(cg, "cgroup.threads"),
                UNPOPULATED_WAIT
            )
        )
    })
}

/// A `ready` for [`wait_until`] that fails its first `fails` reads with
/// the read's number, and counts every read in `reads`.
fn ready_after(fails: usize, reads: &mut usize) -> impl FnMut() -> Result<(), String> + '_ {
    move || {
        *reads += 1;
        if *reads > fails {
            Ok(())
        } else {
            Err(format!("read {reads}"))
        }
    }
}

#[test]
fn wait_until_returns_without_sleeping_when_ready() {
    // A pause long enough that a sleep before the first read shows.
    let pause = Duration::from_secs(5);
    let mut reads = 0;
    let waited = wait_until(Duration::from_secs(60), pause, ready_after(0, &mut reads));
    assert_eq!(reads, 1);
    assert!(waited.expect("ready at once") < pause);
}

#[test]
fn wait_until_returns_when_the_state_clears() {
    let pause = Duration::from_millis(5);
    let mut reads = 0;
    let waited = wait_until(Duration::from_secs(60), pause, ready_after(3, &mut reads));
    assert_eq!(reads, 4);
    assert!(waited.expect("ready at the fourth read") >= 3 * pause);
}

#[test]
fn wait_until_times_out_with_the_last_state() {
    let bound = Duration::from_millis(50);
    let mut reads = 0;
    let start = Instant::now();
    let last = wait_until(
        bound,
        Duration::from_millis(5),
        ready_after(usize::MAX, &mut reads),
    )
    .expect_err("never ready");
    assert!(start.elapsed() >= bound);
    assert_eq!(last, format!("read {reads}"));
    assert!(reads >= 2, "{reads} reads");
}

#[test]
fn wait_until_reads_once_more_at_the_bound() {
    // Ready from the bound on, by a clock started before the wait's: only a
    // read after the bound has passed sees it.
    let bound = Duration::from_millis(30);
    let start = Instant::now();
    let mut reads = 0;
    let waited = wait_until(bound, Duration::from_millis(10), || {
        reads += 1;
        if start.elapsed() >= bound {
            Ok(())
        } else {
            Err(format!("read {reads}"))
        }
    });
    assert!(waited.expect("the read after the bound") >= bound);
}

#[test]
fn wait_until_reads_again_after_a_read_that_crossed_the_bound() {
    // A read that began before the bound and ended after it (a host that
    // stalled during the read) is not the last one.
    let bound = Duration::from_millis(20);
    let mut reads = 0;
    let waited = wait_until(bound, Duration::from_millis(1), || {
        reads += 1;
        if reads == 1 {
            std::thread::sleep(2 * bound);
            Err("read 1".to_string())
        } else {
            Ok(())
        }
    });
    assert!(waited.is_ok(), "{waited:?}");
    assert_eq!(reads, 2);
}

#[test]
fn wait_until_zero_bound_reads_once() {
    let pause = Duration::from_secs(5);
    let mut reads = 0;
    let last = wait_until(Duration::ZERO, pause, ready_after(usize::MAX, &mut reads));
    assert_eq!((last, reads), (Err("read 1".to_string()), 1));
    let mut reads = 0;
    let waited = wait_until(Duration::ZERO, pause, ready_after(0, &mut reads));
    assert_eq!(reads, 1);
    assert!(waited.expect("ready at the one read") < pause);
}

#[test]
fn unpopulated_message_names_every_file() {
    let message = unpopulated_message(
        "populated 1\nfrozen 0\n",
        "",
        "4242\n",
        Duration::from_secs(1),
    );
    for part in [
        "cgroup.events",
        "\"populated 1\\nfrozen 0\\n\"",
        "cgroup.procs",
        "\"\"",
        "cgroup.threads",
        "\"4242\\n\"",
        "1s",
    ] {
        assert!(message.contains(part), "{part} in {message}");
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn failed_spawn_leaves_no_cgroup_process() {
    let fixture = Fixture::new("failed-spawn");
    // An exec failure and a mount failure: both after the clone, so the
    // child was in the cgroup.
    let mut missing_target = fixture.mounts();
    missing_target.push(Mount::Tmpfs {
        target: inside("/no-such-dir"),
        size_bytes: 1 << 20,
        inodes: None,
        mode: 0o755,
    });
    let cases: [(Root, &str, Step, i32); 2] = [
        (
            fixture.root(),
            "/nonexistent/program",
            Step::Exec,
            libc::ENOENT,
        ),
        (
            fixture.root_with(vec![fixture.layer.clone()], missing_target),
            "/bin/true",
            Step::MountTarget,
            libc::ENOENT,
        ),
    ];
    for (root, program, want_step, want_errno) in cases {
        let cg = cgroup::sandbox("failed-spawn");
        match spawn(&spec(root, &cg, program, &[])) {
            Err(Error::Setup { step, errno, .. }) => {
                assert_eq!((step, errno), (want_step, want_errno));
            }
            other => panic!("{program}: {other:?}"),
        }
        // A task still listed is a leak: it fails here at once.
        assert_eq!(read(&cg, "cgroup.procs").trim(), "", "{program}");
        let waited = wait_unpopulated(&cg);
        report(&format!(
            "failed_spawn_leaves_no_cgroup_process: {program} unpopulated after {} us",
            waited.as_micros()
        ));
        let path = cg.path().to_path_buf();
        cg.destroy().expect("destroy");
        assert!(!path.exists(), "{}", path.display());
    }
}

/// Hang bound of each wait in `cpu_limit_throttles` and
/// `destroy_lifts_cpu_throttle`.
const CPU_WAIT: Duration = Duration::from_secs(60);

/// Hang bound of their wait for the killed spinner after the destroy.
const CPU_REAP: Duration = Duration::from_secs(30);

/// Threads of their spinning probe.
const SPINNERS: usize = 4;

/// The probe spinning on [`SPINNERS`] threads in `cg`.
fn spin_spec<'a>(fixture: &Fixture, cg: &'a Cgroup) -> Spec<'a> {
    // stdout stays /dev/null: a closed pipe there made libtest in the probe
    // panic (exit 101) on its first line, before the spin (CI, measured).
    let mut s = spec(
        root_with_cgroup(fixture),
        cg,
        crate::support::rootfs::PROBE,
        &["--exact", "probe", "--nocapture", "--quiet"],
    );
    // The spin outlasts the hang bounds of both tests; the kill ends it. A
    // killed test binary takes the probe with it once the probe has asked
    // for that (`spin`). Killed before, it leaves the probe for at most
    // this long after its start.
    let lifetime = (2 * CPU_WAIT + CPU_REAP).as_millis().to_string();
    let threads = SPINNERS.to_string();
    s.env = [
        (support::probe::ACTION_VAR, "spin"),
        ("BONELI_PROBE_MS", lifetime.as_str()),
        ("BONELI_PROBE_THREADS", threads.as_str()),
    ]
    .iter()
    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
    .collect();
    s
}

/// Reads `ready` every 20 ms until it is `Ok`, at most [`CPU_WAIT`];
/// returns how long that took. The panic at the bound names `what` and the
/// last state read.
fn wait_for_cpu(what: &str, mut ready: impl FnMut() -> Result<(), String>) -> Duration {
    let start = Instant::now();
    loop {
        let Err(state) = ready() else {
            return start.elapsed();
        };
        assert!(
            start.elapsed() < CPU_WAIT,
            "waited {CPU_WAIT:?} for {what}: {state}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The threads of `pid` in the probe's spin, by their name: libtest's own
/// threads, whose number depends on the CPUs it sees, do not count.
///
/// A listing of `/proc/<pid>/task` can miss a thread only if an older one
/// ends during it (#342, `support/threads.rs`). The threads older than the
/// spinners are libtest's main thread and the test's, which joins them
/// (`probe::spin`), so none ends while they run; and a spinner missed all
/// the same could only fail a caller, which wants all [`SPINNERS`].
fn spinners(pid: i32) -> usize {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return 0;
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|t| std::fs::read_to_string(t.path().join("comm")).ok())
        .filter(|name| name.trim_end() == support::probe::SPINNER)
        .count()
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu)"]
fn wait_own_leaves_out_a_throttled_childs_delay() {
    // `support::wait_own` judges a wait in the child's own time (#178). This
    // pins, on every leg and on the 6.1 floor, that the runner can read a
    // sandboxed child's schedstat, and that the time a quota keeps a
    // runnable thread off the CPU counts as its run delay (inferred from
    // `sched_info_depart`/`sched_info_arrive` for both throttle models, so
    // pinned here). One spinner for 2 s of wall time at 0.1 CPU: about
    // 1.8 s of the 2 s held off the CPU (computed); half is asserted.
    let _runs = support::shared();
    let cg = cgroup::sandbox("own-wait");
    let fixture = Fixture::new("own-wait");
    let mut s = spin_spec(&fixture, &cg);
    s.env = [
        (support::probe::ACTION_VAR, "spin"),
        ("BONELI_PROBE_MS", "2000"),
        ("BONELI_PROBE_THREADS", "1"),
    ]
    .iter()
    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
    .collect();
    let mut child = spawn(&s).expect("spawn the spinner");
    drop(s);
    // Lowered after the setup, never during it (#151).
    std::fs::write(cg.path().join("cpu.max"), "10000 100000").expect("lower cpu.max");
    assert_eq!(read(&cg, "cpu.max").trim(), "10000 100000");
    let (status, w) = support::wait_own(&mut child, support::PROBE_HANG_BOUND);
    let stat = read(&cg, "cpu.stat");
    report(&format!(
        "wait_own_leaves_out_a_throttled_childs_delay: {w:?}, cpu.stat [{}]",
        stat.lines().collect::<Vec<_>>().join("; ")
    ));
    cg.destroy().expect("destroy");
    assert_eq!(status, ExitStatus::Exited(0), "{w:?}");
    let delay = w.delay.expect("the child's run delay could not be read");
    assert!(
        delay >= w.wall / 2,
        "a run delay of {delay:?} in {:?} at 0.1 CPU: throttled time did not count",
        w.wall
    );
    assert!(w.own <= w.wall / 2, "{w:?}");
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu), user namespaces"]
fn destroy_lifts_cpu_throttle() {
    // A quota of 1 ms per 1 s period with four spinning threads keeps the
    // group throttled most of the time; destroy must not wait for the next
    // period refill to let the killed tasks exit, so it lifts cpu.max
    // after the kill. The test reads that write back and judges no wall
    // time (#151). That the lift comes before the wait is pinned by
    // cgroup::tests::cpu_lift_precedes_the_wait, not here: cpu.max reads
    // the same after the destroy in both orders.
    //
    // The cgroup starts without a quota that can be reached and gets the
    // small one once the spinners run (#151). The child is in its cgroup
    // from the clone, so its setup is charged to cpu.max: at 1 ms per
    // second each millisecond the setup runs past the quota is a second in
    // which the report pipe stays open, and spawn ran into SETUP_TIMEOUT.
    // A child cloned meanwhile holds the report pipe of every other spawn
    // until its own exec, so the throttled setup also held the spawns of
    // other tests.
    //
    // The starting quota is one CPU for every task pids.max allows. A task
    // uses at most one CPU, so the group stays within the quota on any
    // number of CPUs and for however long spawn and the reads take; the
    // probe has at most six tasks (main, libtest's thread, four spinners),
    // which leaves 10 s of CPU per period for a late period timer and for
    // slices the kernel keeps per CPU. So nr_throttled 0 cannot fail
    // because the spinners already run when it is read.
    const PIDS_MAX: u64 = 16;
    const PERIOD_US: u64 = 1_000_000;
    let _alone = support::exclusive();
    // Declared before the cgroup: a panic drops the cgroup first, which
    // lifts cpu.max, then reaps the child.
    let mut spinner = None;
    let cg = cgroup::create(
        "cpu-kill",
        &limits(256 << 20, PIDS_MAX, (PIDS_MAX * PERIOD_US, PERIOD_US)),
    );
    let fixture = Fixture::new("cpu-kill");
    // A test binary killed before the probe asked to be taken with it
    // leaves the spin unthrottled, because cpu.max is lowered later.
    let s = spin_spec(&fixture, &cg);
    let start = Instant::now();
    let child = spinner.insert(spawn(&s).expect("spawn the spinner"));
    let spawned = start.elapsed();
    drop(s);
    let pid = child.pid();
    let setup = read(&cg, "cpu.stat");
    let setup_usage = keyed(&setup, "usage_usec");
    assert_eq!(
        keyed(&setup, "nr_throttled"),
        0,
        "the setup was throttled: spawn took {spawned:?}, {setup:?}"
    );
    let spinning = wait_for_cpu("the spinners to start", || {
        let n = spinners(pid);
        assert_ne!(populated(&cg), 0, "the probe ended before its spin ({n})");
        (n == SPINNERS).then_some(()).ok_or(format!("{n} spinners"))
    });
    std::fs::write(cg.path().join("cpu.max"), "1000 1000000").expect("lower cpu.max");
    assert_eq!(read(&cg, "cpu.max").trim(), "1000 1000000");
    let throttling = wait_for_cpu("the first throttled period", || {
        let stat = read(&cg, "cpu.stat");
        (keyed(&stat, "nr_throttled") >= 1)
            .then_some(())
            .ok_or(format!("{stat:?}"))
    });
    assert_eq!(
        spinners(pid),
        SPINNERS,
        "the spinners still run when destroy starts"
    );
    // A host-made sub-cgroup keeps the removal failing, so the cgroup stays
    // and its cpu.max can be read after the destroy.
    let path = cg.path().to_path_buf();
    let sub = path.join("sub");
    std::fs::write(path.join("cgroup.max.descendants"), "1").expect("raise from the host");
    std::fs::write(path.join("cgroup.max.depth"), "1").expect("raise from the host");
    std::fs::create_dir(&sub).expect("a sub-cgroup");
    let start = Instant::now();
    let result = cg.destroy();
    let took = start.elapsed();
    let cpu = std::fs::read_to_string(path.join("cpu.max")).unwrap_or_default();
    let events = std::fs::read_to_string(path.join("cgroup.events")).unwrap_or_default();
    let sub_removed = std::fs::remove_dir(&sub);
    let removed = std::fs::remove_dir(&path);
    report(&format!(
        "destroy_lifts_cpu_throttle: spawn took {spawned:?} ({setup_usage} us CPU, 0 throttled periods), {SPINNERS} spinners after {spinning:?}, throttled after {throttling:?}, destroy took {took:?}: {result:?}"
    ));
    let status = wait_bounded(child, CPU_REAP);
    match result {
        Err(Error::CgroupTeardown {
            path: p,
            removed: false,
            errors,
        }) => {
            assert_eq!(p, path);
            assert!(
                matches!(
                    errors.as_slice(),
                    [Error::Sys {
                        call: "unlinkat(cgroup)",
                        errno: libc::EBUSY
                    }]
                ),
                "{errors:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(cpu.trim(), "max 1000000", "the CPU limit was not lifted");
    assert_eq!(keyed(&events, "populated"), 0, "{events:?}");
    assert!(sub_removed.is_ok(), "remove sub: {sub_removed:?}");
    assert!(removed.is_ok(), "remove the cgroup: {removed:?}");
    assert_eq!(status, ExitStatus::Signaled(libc::SIGKILL));
}

#[test]
#[ignore = "host: cgroup v2 delegation with nsdelegate, user namespaces"]
fn sandbox_cannot_create_sub_cgroups() {
    // Review of PR 3: a sub-cgroup would make destroy fail with EBUSY.
    // cgroup.max.descendants and cgroup.max.depth are 0, and they hold for
    // the cgroup's owner too: the test process, which owns it and sits
    // outside its namespace, gets EAGAIN from mkdir. Nothing in the
    // sandbox can mount a cgroup2 to try it from inside (no capabilities,
    // ADR-007 D9; cgroup_view_stays_read_only).
    let cg = cgroup::sandbox("no-sub");
    assert_eq!(read(&cg, "cgroup.max.descendants").trim(), "0");
    assert_eq!(read(&cg, "cgroup.max.depth").trim(), "0");
    let fixture = Fixture::new("no-sub");
    // A sleeper inside, so the cgroup is populated while the owner tries.
    let s = spec(fixture.root(), &cg, "/usr/bin/sleep", &["30"]);
    let mut child = spawn(&s).expect("spawn a sleeper");
    drop(s);
    let sub = cg.path().join("sub");
    let made = std::fs::create_dir(&sub);
    if made.is_ok() {
        let _ = std::fs::remove_dir(&sub);
    }
    assert_eq!(
        made.as_ref().map_err(|e| e.raw_os_error()),
        Err(Some(libc::EAGAIN)),
        "the owner created a sub-cgroup: {made:?}"
    );
    assert_eq!(read(&cg, "cgroup.max.descendants").trim(), "0");
    let path = cg.path().to_path_buf();
    cg.destroy().expect("destroy");
    assert_eq!(
        wait_bounded(&mut child, Duration::from_secs(10)),
        ExitStatus::Signaled(libc::SIGKILL)
    );
    assert!(!path.exists());
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn oom_score_adj_never_lowered() {
    // The step raises a negative inherited value to 0 and leaves 0 and
    // above alone. Lowering needs CAP_SYS_RESOURCE, so the negative case
    // is the pure test's (`oom_score_adj_raised_never_lowered`); here the
    // runner raises itself to 500, and the sandbox must keep 500.
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", "probe", "--nocapture", "--quiet"])
        .env(support::probe::ACTION_VAR, "oom-adj-spawn")
        .env("BONELI_PROBE_VALUE", "500")
        .output()
        .expect("run the probe");
    let p = support::parse_probe(support::Output {
        status: match out.status.code() {
            Some(c) => ExitStatus::Exited(c),
            None => ExitStatus::Signaled(-1),
        },
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        denials: Default::default(),
    });
    p.assert_ok();
    assert_eq!(p.get("inside"), "500", "{}", p.raw);
    // And from this process, whatever it inherited (never below 0 inside).
    let own: i32 = std::fs::read_to_string("/proc/self/oom_score_adj")
        .expect("read own oom_score_adj")
        .trim()
        .parse()
        .expect("a number");
    let p = crate::support::run_probe(
        "read",
        ids(999, 999),
        &[("BONELI_PROBE_FILES", "/proc/self/oom_score_adj")],
    );
    p.assert_ok();
    assert_eq!(
        p.get("file:/proc/self/oom_score_adj").trim(),
        own.max(0).to_string(),
        "{}",
        p.raw
    );
}

#[test]
#[ignore = "host: cgroup v2 delegation"]
fn drop_reports_a_cgroup_it_cannot_remove() {
    // A sub-cgroup the host made (the sandbox cannot) keeps the rmdir
    // failing; the drop must leave a trace, not swallow it.
    let cg = cgroup::sandbox("leak");
    let path = cg.path().to_path_buf();
    std::fs::write(path.join("cgroup.max.descendants"), "1").expect("raise from the host");
    std::fs::write(path.join("cgroup.max.depth"), "1").expect("raise from the host");
    std::fs::create_dir(path.join("sub")).expect("a sub-cgroup");
    drop(cg);
    let leaked = boneli_sys::leaked_cgroups();
    let _ = std::fs::remove_dir(path.join("sub"));
    let _ = std::fs::remove_dir(&path);
    assert!(leaked.contains(&path), "{leaked:?}");
}

#[test]
#[ignore = "host: cgroup v2 delegation (pids)"]
fn failed_create_removes_its_cgroup() {
    // Re-review of PR 3: a limit the kernel refuses, after the directory
    // exists, must not leave it behind. pids.max takes at most the kernel's
    // largest pid, far under 2^40.
    let name = cgroup::unique_name("bad-pids");
    let path = cgroup::parent().path().join(&name);
    let result = Cgroup::create(
        cgroup::parent(),
        &name,
        &limits(64 << 20, 1 << 40, (100_000, 100_000)),
    );
    let left = path.exists();
    let leaked = boneli_sys::leaked_cgroups();
    let _ = std::fs::remove_dir(&path);
    assert!(
        matches!(
            result,
            Err(Error::CgroupFile {
                file: "pids.max",
                errno: libc::EINVAL
            })
        ),
        "{result:?}"
    );
    assert!(!left, "the failed create left {}", path.display());
    assert!(!leaked.contains(&path), "{leaked:?}");
}

#[test]
#[ignore = "host: cgroup v2 delegation"]
fn destroy_failure_is_recorded_with_path() {
    // A sub-cgroup the host made keeps the rmdir failing: destroy returns
    // the path with every error and lists the cgroup as leaked.
    let cg = cgroup::sandbox("destroy-leak");
    let path = cg.path().to_path_buf();
    std::fs::write(path.join("cgroup.max.descendants"), "1").expect("raise from the host");
    std::fs::write(path.join("cgroup.max.depth"), "1").expect("raise from the host");
    std::fs::create_dir(path.join("sub")).expect("a sub-cgroup");
    let result = cg.destroy();
    let leaked = boneli_sys::leaked_cgroups();
    let _ = std::fs::remove_dir(path.join("sub"));
    let _ = std::fs::remove_dir(&path);
    match result {
        Err(Error::CgroupTeardown {
            path: p,
            removed: false,
            errors,
        }) => {
            assert_eq!(p, path);
            assert!(
                errors.iter().any(|e| matches!(
                    e,
                    Error::Sys {
                        call: "unlinkat(cgroup)",
                        errno: libc::EBUSY
                    }
                )),
                "{errors:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(leaked.contains(&path), "{leaked:?}");
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn kill_survives_chmod() {
    // Review round 3 of PR 3: cgroup.kill made read-only after create must
    // not stop destroy. The sandbox cannot mount a cgroup2 to do it
    // (ADR-007 D9, cgroup_view_stays_read_only), so the test process,
    // which owns the file, sets mode 0444 itself while the workload
    // sleeps; the kill goes through the
    // descriptor create held open, so destroy still kills the workload and
    // removes the cgroup.
    let cg = cgroup::sandbox("chmod-kill");
    let fixture = Fixture::new("chmod-kill");
    let s = spec(fixture.root(), &cg, "/usr/bin/sleep", &["30"]);
    let mut child = spawn(&s).expect("spawn a sleeper");
    drop(s);
    let path = cg.path().to_path_buf();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        path.join("cgroup.kill"),
        std::fs::Permissions::from_mode(0o444),
    )
    .expect("chmod 0444 cgroup.kill as its owner");
    let mode = std::fs::metadata(path.join("cgroup.kill"))
        .expect("stat cgroup.kill")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o444, "cgroup.kill is read-only now");
    // A write by name fails now, so only the held descriptor can kill.
    let by_name = std::fs::write(path.join("cgroup.kill"), "1");
    assert_eq!(
        by_name.as_ref().map_err(|e| e.raw_os_error()),
        Err(Some(libc::EACCES)),
        "{by_name:?}"
    );
    let result = cg.destroy();
    let left = path.exists();
    if left {
        // Clean up before waiting, so a failure here leaves nothing running.
        let _ = std::fs::set_permissions(
            path.join("cgroup.kill"),
            std::fs::Permissions::from_mode(0o644),
        );
        let _ = std::fs::write(path.join("cgroup.kill"), "1");
    }
    let status = wait_bounded(&mut child, Duration::from_secs(10));
    if left {
        std::thread::sleep(Duration::from_millis(100));
        let _ = std::fs::remove_dir(&path);
    }
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(status, ExitStatus::Signaled(libc::SIGKILL));
    assert!(!left, "{} left behind", path.display());
}

#[test]
#[ignore = "host: cgroup v2 delegation, user namespaces"]
fn cgroup_view_stays_read_only() {
    // The inside attempts that the PR 3 tests made with inside id 0's
    // capabilities (sandbox_cannot_create_sub_cgroups,
    // kill_survives_chmod): since the privilege drop (ADR-007, D9) every
    // way to get a writable cgroup2 is refused by the missing
    // CAP_SYS_ADMIN. Seccomp has no mount row; the program's Landlock
    // domain (ADR-047) gives mount(2) the same EPERM, from the hook before
    // may_mount(). The functions are Linux 7.2's:
    // - mount(2), both remounts and the new cgroup2: path_mount() returns
    //   EPERM when may_mount() fails (fs/namespace.c);
    // - mount_setattr: wants_mount_setattr() checks may_mount() before it
    //   reads the attribute (fs/namespace.c);
    // - fsopen: its syscall checks may_mount() first (fs/fsopen.c);
    // - fchmodat of cgroup.kill: chmod_common() takes mnt_want_write()
    //   before any owner check, so the read-only view gives EROFS
    //   (fs/open.c). That case is an `Own` call, not a capability one.
    // A different errno fails the case instead of widening it.
    use std::os::unix::fs::PermissionsExt;
    let mode = |cg: &Cgroup| {
        std::fs::metadata(cg.path().join("cgroup.kill"))
            .expect("stat cgroup.kill")
            .permissions()
            .mode()
            & 0o7777
    };
    for id in [0, 999] {
        let cg = cgroup::sandbox("view");
        let fixture = Fixture::new("view");
        let before = mode(&cg);
        let p = run_probe_in(
            "cgroup-view",
            ids(id, id),
            &[],
            root_with_cgroup(&fixture),
            &cg,
        );
        p.assert_ok();
        for key in [
            "remount_bind",
            "remount_sb",
            "mount_setattr",
            "mount_cgroup2",
            "fsopen",
        ] {
            assert_eq!(
                p.get(key),
                libc::EPERM.to_string(),
                "inside id {id}, {key}: {}",
                p.raw
            );
        }
        assert_eq!(
            p.get("chmod_kill"),
            libc::EROFS.to_string(),
            "inside id {id}: {}",
            p.raw
        );
        assert_eq!(
            mode(&cg),
            before,
            "inside id {id} changed cgroup.kill's mode"
        );
        cg.destroy().expect("destroy");
    }
}
