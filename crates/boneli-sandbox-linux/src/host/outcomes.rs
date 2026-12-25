//! The fail-closed outcomes (ADR-042, D8), each through its real cause or
//! its seam, each sticky with `destroy` still Ok, and the record of refused
//! calls (D10).

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use super::*;
use crate::faults::Fault;
use crate::outcome::GROUP_COUNT_BOUND;
use boneli_app::FaultOrigin;

/// A service that runs on.
fn service() -> Command {
    command("/usr/bin/sleep", &["1000"])
}

/// The pod of `id` has failed for `why`: every operation says so, except
/// the two that still answer.
fn assert_failed(host: &Host, id: &SandboxId, why: &str) {
    let adapter = &host.adapter;
    let said = [
        ("exec", detail(adapter.exec(id, &sh(":"), &limits()))),
        ("start", detail(adapter.start(id, &service()))),
        ("copy_out", detail(adapter.copy_out(id, &path("x")))),
        ("export", detail(adapter.export(id))),
        ("seal", detail(adapter.seal(id, &[path("x")]))),
    ];
    for (operation, said) in said {
        // An agent sandbox refuses a seal for its phase first.
        if operation != "seal" {
            assert!(
                said.contains("failed before") && said.contains(why),
                "{operation}: {said}"
            );
        }
    }
    adapter
        .service_refusals(id)
        .expect("the records answer on a failed pod");
    let cgroup = host.cgroup(id);
    assert_eq!(adapter.destroy(id), Ok(()));
    assert!(!cgroup.exists(), "the cgroup is gone");
    assert_eq!(
        adapter.service_refusals(id),
        Err(SandboxError::UnknownSandbox)
    );
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn keeper_failure_fails_the_exec() {
    let _runs = shared();
    let host = Host::new("keeper");
    let id = host.pod(&spec());
    host.adapter.pod(&id).expect("a live pod").fail_keeper(5);
    let why = detail(host.adapter.exec(&id, &sh(":"), &limits()));
    assert!(why.contains("statistics keeper"), "{why}");
    assert_failed(&host, &id, "statistics keeper");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn supervisor_failure_fails_the_exec() {
    let _runs = shared();
    let host = Host::new("supervisor");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::LoseExecSupervisor);
    let why = detail(host.adapter.exec(&id, &sh(":"), &limits()));
    assert!(why.contains("supervisor of the command"), "{why}");
    host.adapter.faults.clear();
    assert_failed(&host, &id, "supervisor of the command");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn supervisor_failure_of_a_service_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("service-supervisor");
    let id = host.pod(&two());
    host.adapter.start(&id, &service()).expect("start");
    let mut other = service();
    other.container = name("db");
    host.adapter.start(&id, &other).expect("start");
    let complete = |host: &Host| -> Vec<bool> {
        host.adapter
            .service_refusals(&id)
            .expect("records")
            .iter()
            .map(|s| s.refusals.complete)
            .collect()
    };
    assert_eq!(complete(&host), [true, true]);
    host.adapter
        .pod(&id)
        .expect("a live pod")
        .lose_service_supervisors();
    assert_eq!(complete(&host), [false, false]);
    // A read of the workspace finds it as well as an exec.
    let why = detail(host.adapter.export(&id));
    assert!(
        why.contains("supervisor of the service \"/usr/bin/sleep\" of container \"app\"")
            && why.contains("of container \"db\""),
        "every check that hit is named: {why}"
    );
    assert_eq!(complete(&host), [false, false]);
    assert_failed(&host, &id, "supervisor of the service");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn oom_kill_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("oom");
    let mut spec = two();
    spec.limits.memory_bytes = 96 << 20;
    let id = host.pod(&spec);
    let mut other = service();
    other.container = name("db");
    host.adapter.start(&id, &other).expect("start");
    // Another check hits for certain: which of the processes the group kill
    // takes have ended by the time they are looked at is not.
    host.adapter.pod(&id).expect("a live pod").fail_keeper(5);
    let grow = perl("my $m = 'x' x (1<<20); my @x; push @x, $m . $_ for 1..256;");
    let why = detail(host.adapter.exec(&id, &grow, &limits()));
    assert!(why.starts_with("an OOM kill"), "{why}");
    assert!(why.contains("statistics keeper"), "{why}");
    assert_failed(&host, &id, "an OOM kill");
}

/// Whose a pod's failure is after the workload filled its memory under
/// the default group kill, with no fault injected: the workload's, the
/// anchor's end that kill caused included (ADR-087, D2; QA of #317 at
/// c2149514: 6 of 6 exec runs and 12 of 12 service runs were the host's).
/// The kill shows as the anchor's end, as the setup failure of the exec
/// it cuts, or as its count alone when the check comes first; each is
/// the workload's ([`crate::outcome::failure`], CI of #317 at 1866e67f),
/// and the test prints which it saw. A check between the kernel's count of
/// the victim and its count of the group kill reads 0 group kills, so then
/// the test waits for the pod's group count instead ([`settle_group_kill_within`],
/// #348), in every attempt, an unverified one included: a pod without the
/// group kill fails there however loaded the host is (#355), and before a
/// keeper that stalled alone is judged ([`decide`], #370). A check
/// that finds an anchor ended waits for that count itself
/// ([`crate::outcome::look_then_count`], #457), so only one that found none
/// may still read 0 group kills here.
///
/// A kill beside a keeper gap of a loaded host is unverified and the
/// host's by design, so these tests run alone (beside the rest of the
/// suite every kill read gaps of 68 to 83 ms against the 50 ms bound).
/// Such an attempt is judged by the test's own [`Witness`], a thread on
/// the keeper's period over the same span: if it was held up for
/// [`LOAD_FLOOR`] or more too, the host was starved and the attempt is
/// inconclusive and repeated, at most five pods in all; if it was not, the
/// keeper stalled alone, and the test fails. Five inconclusive pods end the
/// test with an `INCONCLUSIVE` line and no verdict on the origin, which on
/// such a host only the group kill and the `Host` origin of an unverified
/// kill are checked by; the origin is judged on an unloaded host (CI's
/// host-test step) and on any loaded run with one verified pod (#355).
///
/// `prepare` runs on each pod before `fail`; `settle` bounds the wait for
/// the group count.
fn group_kill_origin(
    host: &Host,
    prepare: impl Fn(&Host, &SandboxId),
    settle: Duration,
    mut fail: impl FnMut(&SandboxId) -> SandboxError,
) {
    let mut inconclusive = Vec::new();
    for attempt in 1..=5 {
        let mut spec = spec();
        spec.limits.memory_bytes = 96 << 20;
        // Started before the pod, whose keeper starts inside `create`, and
        // stopped after `fail`, so its span holds the keeper's.
        let witness = Witness::start();
        let id = host.pod(&spec);
        prepare(host, &id);
        let SandboxError::Failed { detail, origin } = fail(&id) else {
            panic!("expected Failed");
        };
        let witness_gap = witness.stop();
        assert!(detail.starts_with("an OOM kill"), "{detail}");
        let judged = classify(&detail, witness_gap, LOAD_FLOOR);
        let keeper_gap = keeper_gap_ms(&detail);
        let keeper_text = keeper_gap.map_or_else(
            || String::from("within the bound"),
            |gap| format!("{gap} ms"),
        );
        eprintln!(
            "group_kill_origin: attempt {attempt}: {judged:?}, witness gap {} ms, \
             keeper gap {keeper_text}: {detail}",
            witness_gap.as_millis()
        );
        // The kernel counts the victim's kill (`oom_kill`) before the group
        // kill (`oom_group_kill`), and a check reads both in one snapshot,
        // so one between the two reads 0 group kills (#348). The pod keeps
        // that first detail, so the kill is judged a group kill on the
        // pod's own count: a pod without `memory.oom.group` fails here,
        // before the keeper's gap is looked at (#355), a lone keeper's
        // attempt included ([`decide`], #370).
        let next = decide(
            judged,
            || {
                eprintln!("attempt {attempt}: read between oom_kill and oom_group_kill: {detail}");
                settle_group_kill_within(host, &id, settle);
            },
            || {
                format!(
                    "the keeper had a gap of {keeper_text} and the test's own thread saw only \
                     {} ms: no host load to blame: {detail}",
                    witness_gap.as_millis()
                )
            },
        );
        match next {
            Err(why) => panic!("{why}"),
            Ok(Next::Repeat) => {
                assert_eq!(origin, FaultOrigin::Host, "{detail}");
                let _ = host.adapter.destroy(&id);
                inconclusive.push((witness_gap, keeper_gap));
                continue;
            }
            Ok(Next::Verify) => {}
        }
        // The kill takes the anchor: the check sees it ended, or the
        // exec's own setup failed first under the kill (CI of #317 at
        // 1866e67f: `setns` on the reaped anchor, or no listener message),
        // or the check read the kill's count before either showed (seen
        // locally beside four spinners). Each is the workload's.
        let shape = if detail.contains("the anchor of container \"app\" ended") {
            "the anchor ended"
        } else if detail.contains("; the operation itself: exec of") {
            "the exec's setup failed under the kill"
        } else {
            "the kill counted before the anchor's end showed"
        };
        eprintln!("verified group kill shape: {shape}");
        assert_eq!(origin, FaultOrigin::Workload, "{detail}");
        // Every later operation says the same.
        let next = host.adapter.exec(&id, &sh(":"), &limits());
        assert!(
            matches!(
                &next,
                Err(SandboxError::Failed {
                    origin: FaultOrigin::Workload,
                    ..
                })
            ),
            "{next:?}"
        );
        assert_eq!(host.adapter.destroy(&id), Ok(()));
        // Reported, not only printed: a green log shows by it that the
        // pod's own limit was judged the workload's, and not only that
        // five pods were inconclusive.
        report(&format!(
            "group_kill_origin: verified after {} inconclusive",
            inconclusive.len()
        ));
        return;
    }
    report(&inconclusive_line(&inconclusive));
}

/// What one pod of [`group_kill_origin`] showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    /// The kill was read beside a keeper within its bound: judged in full.
    /// `settle`: the detail read 0 group kills.
    Verified { settle: bool },
    /// Unverified beside a keeper gap, and the test's own thread was held
    /// up as long: the host was starved, no verdict on the origin.
    Inconclusive { settle: bool },
    /// Unverified, but the test's own thread saw no such hold-up: the
    /// keeper stalled alone, which fails the test, after the settle of a
    /// `(0 group kills)` detail ([`decide`], #370).
    KeeperAlone { settle: bool },
}

/// What [`group_kill_origin`] does with a pod once [`decide`] has judged it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// Judge the origin in full.
    Verify,
    /// Destroy the pod and try another: no verdict on the origin.
    Repeat,
}

/// The order an attempt is judged in: a `(0 group kills)` detail is
/// settled on the pod's own count first (`settle`, which fails the test
/// on a pod without the group kill), in every attempt; only then does a
/// keeper that stalled alone fail it, with the text `keeper_alone` gives
/// (#355, #370).
fn decide(
    judged: Attempt,
    settle: impl FnOnce(),
    keeper_alone: impl FnOnce() -> String,
) -> Result<Next, String> {
    let (Attempt::Verified { settle: zero }
    | Attempt::Inconclusive { settle: zero }
    | Attempt::KeeperAlone { settle: zero }) = judged;
    if zero {
        settle();
    }
    match judged {
        Attempt::Verified { .. } => Ok(Next::Verify),
        Attempt::Inconclusive { .. } => Ok(Next::Repeat),
        Attempt::KeeperAlone { .. } => Err(keeper_alone()),
    }
}

/// The witness gap from which an unverified kill counts as the host's
/// load: 15 ms, 3 keeper periods, under a third of the product's bound of
/// 10 periods. Well under it, because the witness and the keeper are two
/// threads that a starved host does not hold up alike: on the loaded CI
/// legs of #355 the smallest witness gap beside an unverified kill was
/// 28 ms (x86_64) and 31 ms (arm64), while a floor just under those (25 ms)
/// left the tail of that distribution to fail as the keeper's own (QA of
/// #362). On an idle runner the witness read 5 to 9 ms, so below 15 ms it
/// ran almost on time (a gap of 15 ms is 10 ms late), and a keeper gap
/// past 50 ms there is the keeper's alone.
const LOAD_FLOOR: Duration = Duration::from_millis(15);

/// How an attempt is judged: by the product's own words in `detail` (no
/// copy of its bound), and for an unverified kill by the witness's gap.
/// No gap measured (fewer than two ticks) is no load seen.
fn classify(detail: &str, witness_gap: Duration, floor: Duration) -> Attempt {
    let settle = detail.contains("(0 group kills)");
    if !detail.contains("unverified") {
        Attempt::Verified { settle }
    } else if witness_gap >= floor {
        Attempt::Inconclusive { settle }
    } else {
        Attempt::KeeperAlone { settle }
    }
}

/// The keeper's gap an unverified detail names, in ms.
fn keeper_gap_ms(detail: &str) -> Option<u64> {
    let (_, rest) = detail.split_once("the statistics keeper had a gap of ")?;
    let (digits, _) = rest.split_once(" ms")?;
    digits.parse().ok()
}

/// The longest time between two ticks in a row; zero for fewer than two.
fn witness_gap(ticks: &[Instant]) -> Duration {
    ticks
        .windows(2)
        .map(|pair| pair[1].saturating_duration_since(pair[0]))
        .max()
        .unwrap_or(Duration::ZERO)
}

/// The line five inconclusive pods end with: each pod's witness gap and
/// the keeper's gap its detail named.
fn inconclusive_line(attempts: &[(Duration, Option<u64>)]) -> String {
    let witness: Vec<String> = attempts
        .iter()
        .map(|(gap, _)| gap.as_millis().to_string())
        .collect();
    let keeper: Vec<String> = attempts
        .iter()
        .map(|(_, gap)| gap.map_or_else(|| String::from("?"), |gap| gap.to_string()))
        .collect();
    format!(
        "group_kill_origin: INCONCLUSIVE, {n} of {n} pods unverified under load \
         (witness gaps {} ms, keeper gaps {} ms)",
        witness.join("/"),
        keeper.join("/"),
        n = attempts.len()
    )
}

/// A thread of the test that sleeps one keeper period and notes when it
/// woke, again and again, until it is stopped: its longest start-to-start
/// gap ([`witness_gap`]) is measured as the keeper's `max_gap` is, so on a
/// starved host it shows the hold-up the keeper may have had, while a
/// keeper that stalls alone leaves it on time (#355). It notes one more
/// tick once it sees the stop. Dropped, it is stopped and joined, so a
/// panic of its attempt leaves no thread behind.
struct Witness {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Vec<Instant>>>,
}

impl Witness {
    fn start() -> Witness {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new()
            .name("group-kill-witness".to_string())
            .spawn(move || {
                let mut ticks = Vec::with_capacity(4096);
                loop {
                    ticks.push(Instant::now());
                    if stopped.load(Ordering::SeqCst) {
                        return ticks;
                    }
                    std::thread::sleep(boneli_sys::STATS_KEEPER_PERIOD);
                }
            })
            .expect("start the witness thread");
        Witness {
            stop,
            thread: Some(thread),
        }
    }

    /// Stops the thread and gives its longest gap.
    fn stop(mut self) -> Duration {
        self.stop.store(true, Ordering::SeqCst);
        let ticks = self
            .thread
            .take()
            .map(|thread| thread.join().expect("the witness thread"))
            .unwrap_or_default();
        witness_gap(&ticks)
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Waits until the pod's `memory.events` counts a group kill; a pod that
/// never counts one fails the test after `bound`.
fn settle_group_kill_within(host: &Host, id: &SandboxId, bound: Duration) {
    let deadline = Instant::now() + bound;
    loop {
        let events = host.cgroup_file(id, "memory.events");
        // At least one: a later kill of another process adds to it.
        if oom_group_kills(&events).is_some_and(|groups| groups >= 1) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the group kill is counted: not within {} ms, memory.events reads {events:?}",
            bound.as_millis()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The `oom_group_kill` count of a `memory.events` text; `None` unless the
/// line is there exactly once and well formed, as `boneli-sys` reads it,
/// so a text the settle cannot read never passes it.
fn oom_group_kills(events: &str) -> Option<u64> {
    const KEY: &str = "oom_group_kill";
    let mut lines = events
        .split('\n')
        .filter(|l| l.split_ascii_whitespace().next() == Some(KEY));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return None;
    };
    let digits = line.strip_prefix(KEY)?.strip_prefix(' ')?;
    let plain = (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| digits.parse().ok()).flatten()
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn an_exec_that_fills_the_pod_is_the_workloads() {
    let _runs = exclusive();
    let host = Host::new("oom-exec");
    let settle = Duration::from_millis(WALL_MS);
    group_kill_origin(&host, |_, _| {}, settle, |id| fill_by_exec(&host, id));
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_service_that_fills_the_pod_is_the_workloads() {
    let _runs = exclusive();
    let host = Host::new("oom-service");
    let settle = Duration::from_millis(WALL_MS);
    group_kill_origin(&host, |_, _| {}, settle, |id| fill_by_service(&host, id));
}

/// [`group_kill_origin`] fails a pod whose group kill is switched off,
/// whatever its attempts' keeper gaps: the kill is settled on the pod's
/// own count before the gap is looked at (#355). A bound of 5 s, as in
/// [`group_kill_settle_fails_without_the_group_kill`].
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
#[should_panic(expected = "the group kill is counted")]
fn an_exec_without_the_group_kill_fails_the_check() {
    let _runs = exclusive();
    let host = Host::new("oom-exec-no-group");
    let settle = Duration::from_secs(5);
    group_kill_origin(&host, no_group_kill, settle, |id| fill_by_exec(&host, id));
}

/// The same for the service of
/// [`a_service_that_fills_the_pod_is_the_workloads`] (#355).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
#[should_panic(expected = "the group kill is counted")]
fn a_service_without_the_group_kill_fails_the_check() {
    let _runs = exclusive();
    let host = Host::new("oom-service-no-group");
    let settle = Duration::from_secs(5);
    group_kill_origin(&host, no_group_kill, settle, |id| {
        fill_by_service(&host, id)
    });
}

/// Switches the pod's group kill off, as a workload with a cgroup2 mount
/// of its own could (ADR-042, D8).
fn no_group_kill(host: &Host, id: &SandboxId) {
    fs::write(host.cgroup(id).join("memory.oom.group"), "0").expect("switch it off");
}

/// An exec that fills the pod's memory.
fn fill_by_exec(host: &Host, id: &SandboxId) -> SandboxError {
    let grow = perl("my $m = 'x' x (1<<20); my @x; push @x, $m . $_ for 1..256;");
    host.adapter
        .exec(id, &grow, &limits())
        .expect_err("the OOM kill fails the exec")
}

/// A service that fills the pod's memory, and the first exec that fails
/// after it.
fn fill_by_service(host: &Host, id: &SandboxId) -> SandboxError {
    let grow = perl(
        "my $m = 'x' x (1<<20); my @x; for (1..256) { push @x, $m . $_; \
         select(undef, undef, undef, 0.01) } sleep 1000;",
    );
    host.adapter.start(id, &grow).expect("start");
    let mut got = None;
    until("the OOM kill shows", || {
        match host.adapter.exec(id, &sh(":"), &limits()) {
            Ok(_) => false,
            Err(e) => {
                got = Some(e);
                true
            }
        }
    });
    got.expect("a failure")
}

/// The settle of [`group_kill_origin`] never passes a pod whose group kill
/// is switched off (as [`oom_kill_of_one_process_fails_the_pod`] does): the
/// kill counts its one process and the group count stays 0, so a settle
/// that took the process count for the group's would let a pod without
/// `memory.oom.group` pass that test (#348). A bound of 5 s, not the hang
/// bound: the count never rises here, and where it does the kernel raises
/// it right after the process count.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
#[should_panic(expected = "the group kill is counted")]
fn group_kill_settle_fails_without_the_group_kill() {
    let _runs = shared();
    let host = Host::new("oom-no-group");
    let mut spec = spec();
    spec.limits.memory_bytes = 96 << 20;
    let id = host.pod(&spec);
    fs::write(host.cgroup(&id).join("memory.oom.group"), "0").expect("switch it off");
    let script = "perl -e 'my $m = \"x\" x (1<<20); my @x; push @x, $m . $_ for 1..256;' 2>/dev/null; \
                  exit 0";
    let why = detail(host.adapter.exec(&id, &sh(script), &limits()));
    assert!(why.contains("(0 group kills)"), "{why}");
    settle_group_kill_within(&host, &id, Duration::from_secs(5));
}

#[test]
fn oom_group_kills_parses_the_line() {
    let events = |group: &str| format!("low 0\nhigh 0\nmax 7\noom 1\noom_kill 4\n{group}");
    assert_eq!(oom_group_kills(&events("oom_group_kill 1\n")), Some(1));
    assert_eq!(oom_group_kills(&events("oom_group_kill 0\n")), Some(0));
    assert_eq!(oom_group_kills(&events("oom_group_kill 2")), Some(2));
    // What the settle cannot read is never a count, so it fails closed.
    assert_eq!(oom_group_kills(&events("")), None);
    assert_eq!(
        oom_group_kills(&events("oom_group_kill 1\noom_group_kill 1\n")),
        None
    );
    assert_eq!(oom_group_kills(&events("oom_group_kill x\n")), None);
    assert_eq!(oom_group_kills(&events("oom_group_kill \n")), None);
    assert_eq!(oom_group_kills(&events("oom_group_kill -1\n")), None);
    assert_eq!(oom_group_kills(&events("oom_group_kill 1 2\n")), None);
    // The process count is not the group's.
    assert_eq!(oom_group_kills("oom_kill 4\n"), None);
}

/// An unverified kill is inconclusive only beside a witness gap of the
/// floor or more (inclusive); below it, or with no gap measured at all,
/// the keeper stalled alone and the attempt fails. A `(0 group kills)`
/// detail is settled whatever the keeper's gap (#355).
#[test]
fn classify_table() {
    const UNVERIFIED: &str = "an OOM kill: the pod's memory limit killed 1 processes \
                              (1 group kills); unverified, the statistics keeper had a gap of 80 ms";
    const UNVERIFIED_NO_GROUP: &str = "an OOM kill: the pod's memory limit killed 1 processes \
                              (0 group kills); unverified, the statistics keeper had a gap of 80 ms";
    const VERIFIED: &str = "an OOM kill: the pod's memory limit killed 3 processes (1 group kills)";
    const VERIFIED_NO_GROUP: &str =
        "an OOM kill: the pod's memory limit killed 1 processes (0 group kills)";
    let ms = Duration::from_millis;
    let floor = ms(15);
    for (detail, witness, want) in [
        (VERIFIED, ms(0), Attempt::Verified { settle: false }),
        (VERIFIED, ms(200), Attempt::Verified { settle: false }),
        (VERIFIED_NO_GROUP, ms(0), Attempt::Verified { settle: true }),
        (UNVERIFIED, ms(16), Attempt::Inconclusive { settle: false }),
        (UNVERIFIED, ms(15), Attempt::Inconclusive { settle: false }),
        (UNVERIFIED, ms(14), Attempt::KeeperAlone { settle: false }),
        (UNVERIFIED, ms(5), Attempt::KeeperAlone { settle: false }),
        // No tick or one tick: no gap measured, never inconclusive.
        (UNVERIFIED, ms(0), Attempt::KeeperAlone { settle: false }),
        (
            UNVERIFIED_NO_GROUP,
            ms(15),
            Attempt::Inconclusive { settle: true },
        ),
        (
            UNVERIFIED_NO_GROUP,
            ms(14),
            Attempt::KeeperAlone { settle: true },
        ),
        // The floor run of #370: a witness on time beside 0 group kills.
        (
            UNVERIFIED_NO_GROUP,
            ms(5),
            Attempt::KeeperAlone { settle: true },
        ),
        (
            UNVERIFIED_NO_GROUP,
            ms(0),
            Attempt::KeeperAlone { settle: true },
        ),
    ] {
        assert_eq!(
            classify(detail, witness, floor),
            want,
            "{witness:?}: {detail}"
        );
    }
    assert_eq!(LOAD_FLOOR, ms(15));
}

/// The details `classify` reads come from the product's own formatter, so
/// a change of its words (`unverified`, `(N group kills)`, the keeper's
/// gap) fails here instead of turning every attempt verified (#355). The
/// keeper's bound is the product's: 50 ms verified, 51 ms not.
#[test]
fn details_come_from_the_products_own_formatter() {
    let ms = Duration::from_millis;
    let loaded = ms(200);
    for (processes, groups) in [(1, 0), (1, 1), (2, 1)] {
        for gap in [0, 50, 51] {
            let keeper = boneli_sys::KeeperReport {
                max_gap: ms(gap),
                ..boneli_sys::KeeperReport::default()
            };
            let counts = crate::outcome::Counts {
                kills: Ok(boneli_sys::OomKills { processes, groups }),
                own: Ok(1),
                keeper,
            };
            let hit = crate::outcome::oom_hit(&counts).expect("a kill is a hit");
            let settle = groups == 0;
            let (quiet, busy) = if gap > 50 {
                (
                    Attempt::KeeperAlone { settle },
                    Attempt::Inconclusive { settle },
                )
            } else {
                (Attempt::Verified { settle }, Attempt::Verified { settle })
            };
            assert_eq!(
                classify(&hit.why, Duration::ZERO, LOAD_FLOOR),
                quiet,
                "{hit:?}"
            );
            assert_eq!(classify(&hit.why, loaded, LOAD_FLOOR), busy, "{hit:?}");
            let read = keeper_gap_ms(&hit.why);
            assert_eq!(read, (gap > 50).then_some(gap), "{hit:?}");
        }
    }
}

/// A lone keeper's attempt with `(0 group kills)` is settled before the
/// keeper is judged, so a pod without the group kill fails with the
/// settle's message whatever the witness saw (floor run 50398659423 of
/// #370 failed on the keeper's instead).
#[test]
#[should_panic(expected = "the group kill is counted")]
fn decide_settles_before_it_fails_a_lone_keeper() {
    let _ = decide(
        Attempt::KeeperAlone { settle: true },
        || panic!("the group kill is counted: not within 5000 ms"),
        || panic!("no host load to blame: the keeper was judged before the settle"),
    );
}

/// Every attempt and flag: the settle runs exactly when the detail read
/// 0 group kills, always before the keeper is judged, and a lone keeper
/// still fails the test once the settle has returned (#370).
#[test]
fn decide_order() {
    use std::cell::RefCell;
    const KEEPER: &str = "the keeper had a gap of 51 ms and the test's own thread saw \
                          only 5 ms: no host load to blame";
    for (judged, calls, want) in [
        (
            Attempt::Verified { settle: false },
            &[][..],
            Ok(Next::Verify),
        ),
        (
            Attempt::Verified { settle: true },
            &["settle"][..],
            Ok(Next::Verify),
        ),
        (
            Attempt::Inconclusive { settle: false },
            &[][..],
            Ok(Next::Repeat),
        ),
        (
            Attempt::Inconclusive { settle: true },
            &["settle"][..],
            Ok(Next::Repeat),
        ),
        (
            Attempt::KeeperAlone { settle: false },
            &["keeper"][..],
            Err(KEEPER.to_string()),
        ),
        (
            Attempt::KeeperAlone { settle: true },
            &["settle", "keeper"][..],
            Err(KEEPER.to_string()),
        ),
    ] {
        let seen = RefCell::new(Vec::new());
        let got = decide(
            judged,
            || seen.borrow_mut().push("settle"),
            || {
                seen.borrow_mut().push("keeper");
                KEEPER.to_string()
            },
        );
        assert_eq!(got, want, "{judged:?}");
        assert_eq!(seen.into_inner(), calls, "{judged:?}");
    }
}

/// The witness's gap is the longest time between two ticks in a row, the
/// last pair included; fewer than two ticks measure nothing.
#[test]
fn witness_gap_of_ticks() {
    let base = Instant::now();
    let at = |ms: &[u64]| -> Vec<Instant> {
        ms.iter()
            .map(|&m| base + Duration::from_millis(m))
            .collect()
    };
    assert_eq!(witness_gap(&at(&[])), Duration::ZERO);
    assert_eq!(witness_gap(&at(&[7])), Duration::ZERO);
    assert_eq!(witness_gap(&at(&[0, 5, 10, 15])), Duration::from_millis(5));
    assert_eq!(witness_gap(&at(&[0, 5, 10, 40])), Duration::from_millis(30));
    assert_eq!(
        witness_gap(&at(&[0, 30, 35, 40])),
        Duration::from_millis(30)
    );
    assert_eq!(witness_gap(&at(&[0, 6, 12])), Duration::from_millis(6));
}

/// The line five inconclusive pods end with carries the count and every
/// pod's two gaps, so the loaded harness can count it and read them.
#[test]
fn inconclusive_line_names_every_attempt() {
    let ms = Duration::from_millis;
    let line = inconclusive_line(&[
        (ms(31), Some(51)),
        (ms(40), Some(80)),
        (ms(28), Some(70)),
        (ms(55), None),
        (ms(60), Some(66)),
    ]);
    assert_eq!(
        line,
        "group_kill_origin: INCONCLUSIVE, 5 of 5 pods unverified under load \
         (witness gaps 31/40/28/55/60 ms, keeper gaps 51/80/70/?/66 ms)"
    );
}

/// A witness that is dropped, as on a panic of its attempt, is stopped and
/// joined: its thread holds a copy of the stop flag until it returns.
#[test]
fn witness_stops_on_drop() {
    let witness = Witness::start();
    let flag = witness.stop.clone();
    assert!(!flag.load(Ordering::SeqCst));
    drop(witness);
    assert!(flag.load(Ordering::SeqCst));
    assert_eq!(Arc::strong_count(&flag), 1, "the thread has ended");
    // A witness stopped at once measures a gap, never panics.
    let _ = Witness::start().stop();
}

/// A kill that the exec itself survives to report: the OOM killer takes a
/// child, with the group kill switched off as a workload with a cgroup2
/// mount of its own could (ADR-042, D8), and the command ends with 0.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn oom_kill_of_one_process_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("oom-one");
    let mut spec = spec();
    spec.limits.memory_bytes = 96 << 20;
    let id = host.pod(&spec);
    fs::write(host.cgroup(&id).join("memory.oom.group"), "0").expect("switch it off");
    let script = "perl -e 'my $m = \"x\" x (1<<20); my @x; push @x, $m . $_ for 1..256;' 2>/dev/null; \
                  exit 0";
    let why = detail(host.adapter.exec(&id, &sh(script), &limits()));
    assert!(why.starts_with("an OOM kill"), "{why}");
    assert!(why.contains("(0 group kills)"), "{why}");
    assert!(!why.contains("the anchor"), "{why}");
    assert_failed(&host, &id, "an OOM kill");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn service_death_fails_closed() {
    let _runs = shared();
    let host = Host::new("service-death");
    // Whatever it died with: it was to run until `destroy`.
    for end in ["exit 0", "exit 1"] {
        let id = host.pod(&spec());
        let script = format!("unshare -U /bin/true 2>/dev/null; {end}");
        host.adapter
            .start(&id, &sh(&script))
            .expect("a start that got to its program");
        until("the service's death shows", || {
            match host.adapter.copy_out(&id, &path("none")) {
                Err(SandboxError::Failed { detail, origin }) => {
                    assert!(
                        detail.contains("the service \"/bin/sh\" of container \"app\" ended"),
                        "{detail}"
                    );
                    // A service the caller started is the workload's
                    // (ADR-087).
                    assert_eq!(origin, FaultOrigin::Workload, "{detail}");
                    true
                }
                other => {
                    assert_eq!(other, Err(SandboxError::NotFound));
                    false
                }
            }
        });
        // Its record says what it was refused.
        let records = host.adapter.service_refusals(&id).expect("records");
        assert_eq!(records.len(), 1);
        assert!(records[0].refusals.complete);
        assert_eq!(records[0].refusals.entries.len(), 1);
        assert_eq!(records[0].refusals.entries[0].syscall, "unshare");
        assert_failed(&host, &id, "the service");
    }
}

/// A service that is refused a call and ends before its own start returned:
/// the start got to its program, so it has a record, and the next operation
/// finds the service dead.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn records_of_a_service_that_died_at_once() {
    let _runs = shared();
    let host = Host::new("died-at-once");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::ServiceEndsAtOnce);
    let refused = command("/usr/bin/unshare", &["-U", "/bin/true"]);
    assert_eq!(host.adapter.start(&id, &refused), Ok(()));
    let records = host.adapter.service_refusals(&id).expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].refusals.entries.len(), 1);
    let got = host.adapter.copy_out(&id, &path("x"));
    // The service is a program the caller started: the workload's.
    assert!(
        matches!(
            &got,
            Err(SandboxError::Failed {
                origin: FaultOrigin::Workload,
                ..
            })
        ),
        "{got:?}"
    );
    let why = detail(got);
    assert!(why.contains("the service"), "{why}");
    // A later start on the failed pod adds none.
    detail(host.adapter.start(&id, &refused));
    assert_eq!(
        host.adapter.service_refusals(&id).expect("records").len(),
        1
    );
    host.adapter.faults.clear();
    assert_failed(&host, &id, "the service");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn killed_anchor_fails_closed() {
    let _runs = shared();
    let host = Host::new("anchor");
    for k in [0, 1] {
        let id = host.pod(&two());
        let pid = host.anchors(&id)[k].to_string();
        let killed = std::process::Command::new("kill")
            .args(["-9", &pid])
            .status()
            .expect("run kill");
        assert!(killed.success());
        // A read, which needs no process of the pod.
        let container = ["app", "db"][k];
        until("the anchor's death shows", || {
            match host.adapter.copy_out(&id, &path("none")) {
                Err(SandboxError::Failed { detail, origin }) => {
                    assert!(
                        detail.contains(&format!("the anchor of container {container:?} ended")),
                        "{detail}"
                    );
                    // The runner's own process: the host's (ADR-087).
                    assert_eq!(origin, FaultOrigin::Host, "{detail}");
                    true
                }
                other => {
                    assert_eq!(other, Err(SandboxError::NotFound));
                    false
                }
            }
        });
        assert_failed(&host, &id, "the anchor");
    }
}

/// Ends the pod's anchor beside an OOM kill of one process, as the kernel's
/// first victim of a group kill leaves it, and holds the pod there (#457):
/// the group kill is switched off, and a service `sh` has a `perl` child
/// that grows past the pod's memory, so the kernel kills that child alone;
/// then the anchor is killed. The child reaches the limit itself, because a
/// write that lowers `memory.max` under it goes on killing until the pod
/// fits, which took two or three processes on a loaded host. No operation
/// of the adapter in between, whose check would fail the pod early. The
/// `sh` outlives the anchor (a service's PID namespace is not below it), so
/// a later group kill has something to kill.
fn end_the_anchor_beside_a_single_kill(host: &Host, id: &SandboxId) {
    no_group_kill(host, id);
    let script = "perl -e 'my $m = \"x\" x (1<<20); my @x; push @x, $m . $_ for 1..256;' 2>/dev/null; \
                  sleep 1000";
    host.adapter.start(id, &sh(script)).expect("start");
    let kills = || {
        let events = host.cgroup_file(id, "memory.events");
        (event_count(&events, "oom_kill"), oom_group_kills(&events))
    };
    until("the kill of the child is counted", || kills().0 >= 1);
    let anchors = host.anchors(id);
    let [anchor] = anchors[..] else {
        panic!("one anchor: {anchors:?}");
    };
    let killed = std::process::Command::new("kill")
        .args(["-9", &anchor.to_string()])
        .status()
        .expect("run kill");
    assert!(killed.success());
    // Its parent, this process, has not reaped it.
    until("the anchor has ended", || {
        let stat = fs::read_to_string(format!("/proc/{anchor}/stat")).expect("its stat");
        let (_, rest) = stat.rsplit_once(") ").expect("a stat line");
        rest.starts_with('Z')
    });
    assert_eq!(kills(), (1, Some(0)), "the kernel killed the child alone");
}

/// The window of #457, held open: the check finds the anchor ended while
/// the pod counts a kill and no group kill yet, and the kernel counts the
/// group kill 200 ms later. That end is the workload's all the same
/// (ADR-087, D2). 200 ms is well over a check and well under
/// [`GROUP_COUNT_BOUND`]; on a host so slow that the count comes first the
/// test passes without the wait.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_group_kill_counted_after_the_anchors_end_is_the_workloads() {
    let _runs = exclusive();
    let host = Host::new("oom-late-group");
    let settle = Duration::from_millis(WALL_MS);
    group_kill_origin(&host, end_the_anchor_beside_a_single_kill, settle, |id| {
        let cgroup = host.cgroup(id);
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                fs::write(cgroup.join("memory.oom.group"), "1").expect("switch it on");
                // No memory at all: the kernel kills the pod's group.
                fs::write(cgroup.join("memory.max"), "0").expect("lower it");
            });
            host.adapter
                .copy_out(id, &path("none"))
                .expect_err("the check fails the pod")
        })
    });
}

/// The count that never comes (#457): the group kill stays off, so the end
/// of the anchor beside the kill of another process stays the host's, once
/// the check has waited [`GROUP_COUNT_BOUND`] for it. `service_refusals`
/// answers during that wait. Beside a keeper gap of a loaded host the check
/// does not wait, by design. The origin and the detail of such a pod are
/// checked like any other's, but nothing is learned of the wait, so another
/// pod is tried, five in all. That holds for a keeper that stalled alone
/// too: its gap makes this failure no less the host's, and
/// [`group_kill_origin`] is what fails for it (#370).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn an_anchor_ended_beside_a_single_kill_is_the_hosts() {
    let _runs = exclusive();
    let host = Host::new("oom-no-late-group");
    let second = Duration::from_secs(1);
    let mut inconclusive = Vec::new();
    for attempt in 1..=5 {
        let mut spec = spec();
        spec.limits.memory_bytes = 96 << 20;
        let witness = Witness::start();
        let id = host.pod(&spec);
        end_the_anchor_beside_a_single_kill(&host, &id);
        let started = Instant::now();
        let (failure, ended, answered) = std::thread::scope(|s| {
            let answer = s.spawn(|| {
                std::thread::sleep(second);
                let records = host.adapter.service_refusals(&id).expect("records");
                assert_eq!(records.len(), 1);
                Instant::now()
            });
            let failure = host.adapter.copy_out(&id, &path("none"));
            let ended = Instant::now();
            (failure, ended, answer.join().expect("the records answer"))
        });
        let witness_gap = witness.stop();
        let Err(SandboxError::Failed { detail, origin }) = failure else {
            panic!("expected Failed, got {failure:?}");
        };
        let judged = classify(&detail, witness_gap, LOAD_FLOOR);
        eprintln!(
            "attempt {attempt}: {judged:?}, witness gap {} ms, {} ms: {detail}",
            witness_gap.as_millis(),
            (ended - started).as_millis()
        );
        assert_eq!(origin, FaultOrigin::Host, "{detail}");
        assert!(
            detail.starts_with("an OOM kill")
                && detail.contains("(0 group kills)")
                && detail.contains("the anchor of container \"app\" ended"),
            "{detail}"
        );
        match judged {
            Attempt::Verified { .. } => {
                assert!(ended - started >= GROUP_COUNT_BOUND, "the check waits");
                assert!(
                    ended.saturating_duration_since(answered) >= second,
                    "the records answer during the wait"
                );
                assert_failed(&host, &id, "an OOM kill");
                report(&format!(
                    "an anchor ended beside a single kill: verified after {} inconclusive",
                    inconclusive.len()
                ));
                return;
            }
            Attempt::Inconclusive { .. } | Attempt::KeeperAlone { .. } => {
                let _ = host.adapter.destroy(&id);
                inconclusive.push((witness_gap, keeper_gap_ms(&detail)));
            }
        }
    }
    report(&inconclusive_line(&inconclusive));
}

/// A `destroy` made while a check waits for the group count that never
/// comes ends that wait (ADR-087, D2): it returns in under half of
/// [`GROUP_COUNT_BOUND`], where a wait that did not see it would hold the
/// pod's lock for the rest of the bound, 4.8 s.
///
/// The destroy came during the wait when, 200 ms into the operation (well
/// over a read and its checks), it still ran, the counts were still those a
/// check waits beside (they and the keeper's gap only grow, so they were at
/// every read before), and it then ended as one that a destroy cut. Only
/// such a pod is judged. Two others show nothing of the wait, so another
/// pod is tried, five in all: one whose keeper had a gap past its bound,
/// which ends the wait or skips it, by design, and one whose operation got
/// no CPU for those 200 ms, so that the destroy came first and the
/// operation found no sandbox.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_destroy_cuts_the_wait_for_the_group_count() {
    let _runs = exclusive();
    let host = Host::new("oom-destroy-in-wait");
    for attempt in 1..=5 {
        let mut spec = spec();
        spec.limits.memory_bytes = 96 << 20;
        let id = host.pod(&spec);
        end_the_anchor_beside_a_single_kill(&host, &id);
        let pod = host.adapter.pod(&id).expect("a live pod");
        let (due, running, destroyed, took, got) = std::thread::scope(|s| {
            let operation = s.spawn(|| host.adapter.copy_out(&id, &path("none")));
            std::thread::sleep(Duration::from_millis(200));
            let due = pod.group_count_due();
            let running = !operation.is_finished();
            let started = Instant::now();
            let destroyed = host.adapter.destroy(&id);
            let took = started.elapsed();
            let got = operation.join().expect("the operation returns");
            (due, running, destroyed, took, got)
        });
        if got == Err(SandboxError::UnknownSandbox) {
            eprintln!("attempt {attempt}: the destroy came before the operation");
            continue;
        }
        let why = detail(got);
        eprintln!(
            "attempt {attempt}: count due {due}, running {running}, destroy took {} ms: {why}",
            took.as_millis()
        );
        let cut = why.contains("destroyed while the operation ran");
        if due && running && cut {
            assert_eq!(destroyed, Ok(()));
            assert!(took < GROUP_COUNT_BOUND / 2, "the destroy waited {took:?}");
            report(&format!(
                "a destroy during the wait: verified at attempt {attempt}"
            ));
            return;
        }
        // Only the keeper's gap may have kept the check from waiting: the
        // operation's own failure names it, and where the destroy cut the
        // operation, the counts were no longer due.
        assert!(
            keeper_gap_ms(&why).is_some() || (cut && !due),
            "the check did not wait: {why}"
        );
    }
    report("a destroy during the wait: INCONCLUSIVE, no destroy came during a wait in 5 pods");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn wall_limit_times_out_and_ends_children() {
    let _runs = shared();
    let host = Host::new("wall");
    let id = host.pod(&spec());
    let cut = Limits {
        wall_ms: 1_000,
        ..limits()
    };
    // A child of its own session, which ignores what it can ignore. It ends
    // by itself after 30 s, so a limit that does not work fails the test.
    let script = "trap '' TERM HUP INT; setsid sleep 30 & sleep 30 & echo running; wait";
    let out = host.adapter.exec(&id, &sh(script), &cut).expect("exec");
    assert_eq!(out.status, ExitStatus::TimedOut);
    assert_eq!(out.stdout, b"running\n", "what it wrote is kept");
    assert_eq!(host.tasks(&id), 1, "only the anchor is left");
    host.sh(&id, ":");
    // A wall limit of 0 is a command that gets no time.
    let none = Limits {
        wall_ms: 0,
        ..limits()
    };
    let out = host
        .adapter
        .exec(&id, &command("/usr/bin/sleep", &["1000"]), &none)
        .expect("exec");
    assert_eq!(out.status, ExitStatus::TimedOut);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn output_cap_kills_the_exec() {
    let _runs = shared();
    let host = Host::new("output");
    let id = host.pod(&spec());
    let cap = Limits {
        output_bytes: 100_000,
        ..limits()
    };
    for (stream, to) in [("standard output", ""), ("error output", " >&2")] {
        let endless = sh(&format!("while :; do echo 0123456789; done{to}"));
        let why = detail(host.adapter.exec(&id, &endless, &cap));
        assert!(
            why.contains(stream) && why.contains("output_bytes 100000"),
            "{why}"
        );
        assert_eq!(host.tasks(&id), 1, "the command is gone");
        // One byte more than the limit fails, exactly the limit is whole.
        let more = format!("head -c 100001 /dev/zero{to}");
        detail(host.adapter.exec(&id, &sh(&more), &cap));
        let script = format!("head -c 100000 /dev/zero{to}");
        let out = host.adapter.exec(&id, &sh(&script), &cap).expect("exec");
        assert_eq!(out.stdout.len() + out.stderr.len(), 100_000);
    }
    // It is the command that failed, not the sandbox.
    host.sh(&id, ":");
}

/// A command that does not end within the kill bound stays in the pod, which
/// has failed: waiting for it would block the runner.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn kill_timeout_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("kill");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::KillTimesOut);
    let none = Limits {
        wall_ms: 0,
        ..limits()
    };
    let hung = command("/usr/bin/sleep", &["1000"]);
    let why = detail(host.adapter.exec(&id, &hung, &none));
    assert!(why.contains("/usr/bin/sleep"), "{why}");
    host.adapter.faults.clear();
    assert_failed(&host, &id, "/usr/bin/sleep");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_failed_exec_is_not_a_failed_pod() {
    let _runs = shared();
    let host = Host::new("exec-fails");
    let id = host.pod(&spec());
    let nul = "a\0b";
    for (what, bad) in [
        ("a missing program", command("/usr/bin/none", &[])),
        ("a relative program", command("sh", &["-c", ":"])),
        ("a program with NUL", command("/bin/s\0h", &[])),
        ("an argument with NUL", sh(nul)),
        ("a directory", command("/usr/bin", &[])),
        ("another container", sh_in("db", ":")),
        ("a variable with NUL", {
            let mut c = sh(":");
            c.environment = vec![(String::from("A"), nul.to_string())];
            c
        }),
        ("a variable with =", {
            let mut c = sh(":");
            c.environment = vec![(String::from("A=B"), String::new())];
            c
        }),
    ] {
        let exec = detail(host.adapter.exec(&id, &bad, &limits()));
        let start = detail(host.adapter.start(&id, &bad));
        for said in [exec, start] {
            assert!(!said.trim().is_empty(), "{what}");
            assert!(
                said.contains("exec of") || said.contains("start of"),
                "{said}"
            );
        }
    }
    assert_eq!(host.adapter.service_refusals(&id), Ok(vec![]));
    host.sh(&id, ":");
    // The environment is the command's alone.
    let mut own = command("/usr/bin/env", &[]);
    own.environment = vec![(String::from("ONLY"), String::from("this"))];
    assert_eq!(host.run(&id, &own).stdout, b"ONLY=this\n");
    // And its stdin is empty.
    assert_eq!(host.sh(&id, "wc -c").trim(), "0");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn refusals_aggregate_by_kind() {
    let _runs = shared();
    let host = Host::new("refusals");
    let id = host.pod(&spec());
    let out = host.run(
        &id,
        &sh("unshare -U /bin/true; unshare -U /bin/true; exit 0"),
    );
    assert!(out.refusals.complete);
    assert_eq!(out.refusals.entries.len(), 1, "{:?}", out.refusals);
    assert_eq!(out.refusals.entries[0].count, 2);
    assert_eq!(
        host.run(&id, &sh(":")).refusals,
        boneli_app::Refusals::none()
    );
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn hostile_comm_is_escaped() {
    let _runs = shared();
    let host = Host::new("comm");
    let id = host.pod(&spec());
    // A newline, an escape sequence, and a right-to-left override.
    let script = "n=$(printf 'a\\nb\\033[31m\\342\\200\\256'); cp /usr/bin/unshare \"/tmp/$n\" && \
                  \"/tmp/$n\" -U /bin/true; exit 0";
    let out = host.run(&id, &sh(script));
    assert_eq!(out.refusals.entries.len(), 1, "{:?}", out.refusals);
    let comm = out.refusals.entries[0].comm.clone().expect("a comm");
    assert_eq!(comm, "a\\x0ab\\x1b[31m\\xe2\\x80\\xae");
}

/// The host's binary behind this process, which the pod's programs are
/// clones of until their `execve`: its mode, its times of change and the
/// names of its extended attributes (`listxattr` through perl, whose call
/// number is the architecture's). Not its ctime: the other tests link the
/// same file into their images.
fn host_binary() -> (u32, i64, i64, String) {
    use std::os::unix::fs::MetadataExt;
    let exe = std::env::current_exe().expect("current_exe");
    let m = fs::metadata(&exe).expect("stat");
    let script = "my $nr = { x86_64 => 194, aarch64 => 11 }->{(POSIX::uname())[4]} // die; \
        my $b = \"\\0\" x 65536; my $n = syscall($nr, $ARGV[0], $b, 65536); \
        die \"listxattr: $!\" if $n < 0; print substr($b, 0, $n);";
    let out = std::process::Command::new("/usr/bin/perl")
        .args(["-MPOSIX", "-e", script])
        .arg(&exe)
        .output()
        .expect("run perl");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let names = String::from_utf8_lossy(&out.stdout).replace('\0', " ");
    (m.mode(), m.mtime(), m.mtime_nsec(), names)
}

/// A program, a symlink or a `#!` line that names `/proc/self/exe` would run
/// the runner's own binary, through the host's mount (review run 1 of part
/// 6, the class of CVE-2019-5736). Every program runs in a Landlock domain
/// that allows execution beneath its root only (ADR-047): an exec of any of
/// them is `Failed` and a start starts nothing, in each container, as root
/// and as a user, and the host binary is as it was.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn the_runners_binary_never_runs() {
    let _runs = shared();
    let host = Host::new("own-binary");
    let before = host_binary();
    for user in [0, 1000] {
        let id = host.pod(&SandboxSpec { user, ..two() });
        for (container, dir) in [("app", "/workspace"), ("db", "/tmp")] {
            host.sh_in(
                &id,
                container,
                &format!(
                    "ln -s /proc/self/exe {dir}/run && printf '#!/proc/self/exe\\n' > {dir}/s.sh && \
                     chmod 755 {dir}/s.sh && ln -s /proc/1/exe {dir}/one"
                ),
            );
            for program in [
                String::from("/proc/self/exe"),
                format!("{dir}/run"),
                format!("{dir}/s.sh"),
                format!("{dir}/one"),
            ] {
                // The reviewer's repro preloads a library into what runs.
                let mut command = command(&program, &[]);
                command.container = name(container);
                command
                    .environment
                    .push((String::from("LD_PRELOAD"), format!("{dir}/e.so")));
                let why = detail(host.adapter.exec(&id, &command, &limits()));
                assert!(why.contains("Permission denied"), "{program}: {why}");
                let why = detail(host.adapter.start(&id, &command));
                assert!(why.contains("Permission denied"), "{program}: {why}");
            }
        }
        // Neither failed the sandbox, and no service was started.
        assert_eq!(host.adapter.service_refusals(&id), Ok(vec![]));
        host.sh(&id, ":");
        host.adapter.destroy(&id).expect("destroy");
    }
    assert_eq!(host_binary(), before, "the host binary is unchanged");
}

/// A debugger inside one program works as without the domain: a child of it
/// is traced, its memory read (ADR-047; ADR-042 D3).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_debugger_works_inside_one_exec() {
    let _runs = shared();
    let host = Host::new("debugger");
    let id = host.pod(&spec());
    // PTRACE_ATTACH, then PTRACE_PEEKDATA through /proc/<pid>/mem, then
    // PTRACE_DETACH; the call numbers are the architecture's.
    let script = "my $nr = { x86_64 => 101, aarch64 => 117 }->{(POSIX::uname())[4]} // die; \
        my $pid = fork() // die; if (!$pid) { sleep 30; exit 0; } \
        syscall($nr, 16, $pid, 0, 0) == 0 or die \"attach: $!\"; waitpid($pid, 0); \
        open(my $m, '<', \"/proc/$pid/mem\") or die \"mem: $!\"; \
        syscall($nr, 17, $pid, 0, 0) == 0 or die \"detach: $!\"; kill 9, $pid; print 'traced';";
    let out = host.run(&id, &command("/usr/bin/perl", &["-MPOSIX", "-e", script]));
    assert_eq!(
        (out.status, out.stdout.as_slice()),
        (ExitStatus::Code(0), &b"traced"[..]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The probe of ADR-060: the exec's program forks an "ancestor" (not PID 1
/// of the exec, as claude under the shim is not), which holds a buffer of
/// 16 `A`, both ends of a pipe, and both ends of a second pipe it has
/// written `OUT-BY-ANCESTOR` into and that nobody reads (its output, as a
/// plain exec's standard output is to the runner; claude's is a socket of
/// the shim's relay, ADR-062), and reads its standard input
/// to the end; it forks a "descendant", which tries every access on it;
/// then the ancestor prints its buffer, what came through its first pipe
/// and what one more read of its standard input returns. Errors print as
/// `err:<errno>`.
const YAMA_PROBE: &str = r#"
$| = 1;
my $arch = (POSIX::uname())[4];
my %nr = (
  x86_64  => { ptrace => 101, vm_readv => 310, vm_writev => 311, kcmp => 312, pidfd_open => 434, pidfd_getfd => 438 },
  aarch64 => { ptrace => 117, vm_readv => 270, vm_writev => 271, kcmp => 272, pidfd_open => 434, pidfd_getfd => 438 },
);
my $n = $nr{$arch} or die "arch $arch";
my $top = fork() // die "fork: $!";
if ($top) { waitpid($top, 0); exit($? >> 8); }
my $buf = "A" x 16;
my $addr = unpack("J", pack("p", $buf));
pipe(my $r, my $w) or die "pipe: $!";
my $wfd = fileno($w);
pipe(my $or, my $ow) or die "pipe: $!";
syswrite($ow, "OUT-BY-ANCESTOR") == 15 or die "write: $!";
my $owfd = fileno($ow);
my $t = $$;
my $first = sysread(STDIN, my $s_first, 64);
my $first_said = defined $first ? $first : "err:" . ($!+0);
my $pid = fork() // die "fork: $!";
if ($pid == 0) {
  close($r); close($w); close($or); close($ow);
  my @res;
  my $e = sub { "err:" . ($! + 0) };
  my $env;
  if (open(my $f, '<', "/proc/$t/environ")) { local $/; $env = <$f> // ""; }
  push @res, "environ=" . (defined $env ? ($env =~ /PROBE_SECRET=s3cret/ ? "read" : "no-secret") : $e->());
  my $m;
  push @res, "maps=" . ((open($m, '<', "/proc/$t/maps") && defined(scalar <$m>)) ? "read" : $e->());
  push @res, "cwd=" . (defined(readlink("/proc/$t/cwd")) ? "read" : $e->());
  if (open(my $f, '>', "/proc/$t/fd/$wfd")) { my $c = syswrite($f, "INJECTED"); push @res, "fd-reopen=" . ($c ? "written" : $e->()); close $f; } else { push @res, "fd-reopen=" . $e->(); }
  if (open(my $f, '<', "/proc/$t/fd/$owfd")) { my $c = sysread($f, my $out, 64); push @res, "out-reopen-read=" . ($c ? $out : (defined $c ? "empty" : $e->())); close $f; } else { push @res, "out-reopen-read=" . $e->(); }
  if (sysopen(my $si, "/proc/$t/fd/0", POSIX::O_WRONLY())) { my $c = syswrite($si, "STDIN-INJECTED"); push @res, "stdin-reopen=" . ($c ? "written" : $e->()); close $si; } else { push @res, "stdin-reopen=" . $e->(); }
  my $k = syscall($n->{kcmp}, $$, $t, 1, 0, 0);
  push @res, "kcmp=" . ($k >= 0 ? "ok" : $e->());
  my $lbuf = "\0" x 4; my $laddr = unpack("J", pack("p", $lbuf));
  my $rv = syscall($n->{vm_readv}, $t, pack("JJ", $laddr, 4), 1, pack("JJ", $addr, 4), 1, 0);
  push @res, "vm_readv=" . ($rv == 4 ? "read:$lbuf" : $e->());
  my $wbuf = "BBBB"; my $waddr = unpack("J", pack("p", $wbuf));
  my $wv = syscall($n->{vm_writev}, $t, pack("JJ", $waddr, 4), 1, pack("JJ", $addr, 4), 1, 0);
  push @res, "vm_writev=" . ($wv == 4 ? "written" : $e->());
  if (open(my $mem, '+<', "/proc/$t/mem")) {
    sysseek($mem, $addr + 4, 0); my $c = syswrite($mem, "C");
    push @res, "mem-write=" . ((defined $c && $c == 1) ? "written" : $e->());
  } else { push @res, "mem-write=" . $e->(); }
  push @res, "mem-read-open=" . (open(my $mr, '<', "/proc/$t/mem") ? "ok" : $e->());
  my $pidfd = syscall($n->{pidfd_open}, $t, 0);
  if ($pidfd < 0) { push @res, "pidfd_open=" . $e->(); }
  else { push @res, "pidfd_open=ok"; my $g = syscall($n->{pidfd_getfd}, $pidfd, $wfd, 0); push @res, "pidfd_getfd=" . ($g >= 0 ? "taken" : $e->()); }
  push @res, "kill0=" . (kill(0, $t) ? "ok" : $e->());
  my $at = syscall($n->{ptrace}, 16, $t, 0, 0);
  if ($at == 0) { waitpid($t, 0); syscall($n->{ptrace}, 17, $t, 0, 0); push @res, "ptrace_attach=attached"; }
  else { push @res, "ptrace_attach=" . $e->(); }
  my $g = fork() // die "fork: $!"; if (!$g) { sleep 30; POSIX::_exit(0); }
  my $d = syscall($n->{ptrace}, 16, $g, 0, 0);
  push @res, "ptrace_own_child=" . ($d == 0 ? "attached" : $e->());
  kill 9, $g; waitpid($g, 0);
  print "descendant: ", join(" ", @res), "\n";
  POSIX::_exit(0);
}
while (waitpid($pid, 0) == -1 && $! + 0 == 4) {}
close($w);
my $got = do { local $/; <$r> } // "";
my $after = sysread(STDIN, my $s_after, 64);
my @st = stat(STDIN);
printf "ancestor: buf=%s pipe=%s stdin-kind=%o stdin-first=%s stdin-after=%s\n", $buf, ($got eq "" ? "empty" : $got), $st[2] & 0170000, $first_said, (defined $after ? ($after ? $s_after : "eof") : "err:" . ($!+0));
"#;

/// A descendant's access to its ancestor in a pod, by the host's Yama
/// scope (ADR-060): at 0 or without Yama it attaches, reads and writes the
/// ancestor's memory and takes its descriptors, since no seccomp row and no
/// Landlock domain of the pod stands in the way; from 1 each of those
/// fails. The every-scope assertions pin the ADR's known limits (D7) and
/// change with the PR that closes one of them: the environment, a pipe of
/// the ancestor written through a `/proc/<pid>/fd/<n>` reopen, and the
/// ancestor's output pipe read through the same reopen, which takes bytes
/// the ancestor wrote before its reader sees them: the forgery of the
/// agent's result, ADR-060 D7 item 2. ADR-062 closes that for the agent's
/// exec, whose output the shim relays through sockets (pinned by the
/// shim's `relayed::` pod tests at scopes 0 and 1); this row stays and
/// pins the pipes of a plain exec, which ADR-062 D5 (a) leaves open. And
/// its fixed one: the ancestor's standard input is the null device, so a
/// write through the same reopen vanishes (D5).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn ancestor_memory_by_yama_scope() {
    let _runs = shared();
    let host = Host::new("yama");
    let id = host.pod(&spec());
    let scope = match fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(text) => text.trim_end().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::from("none"),
        Err(e) => panic!("read Yama's scope: {e}"),
    };
    let mut probe = command("/usr/bin/perl", &["-MPOSIX", "-e", YAMA_PROBE]);
    probe
        .environment
        .push((String::from("PROBE_SECRET"), String::from("s3cret")));
    let out = host.run(&id, &probe);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    report(&format!(
        "ancestor_memory_by_yama_scope: scope {scope}: {}",
        said.trim_end().replace('\n', " | ")
    ));
    assert_eq!(
        out.status,
        ExitStatus::Code(0),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.refusals, boneli_app::Refusals::none(), "{said}");
    let words: BTreeMap<&str, &str> = said
        .split_ascii_whitespace()
        .filter_map(|w| w.split_once('='))
        .collect();
    let expect = |key: &str, want: &str| {
        assert_eq!(
            words.get(key).copied(),
            Some(want),
            "{key} at scope {scope}: {said}"
        );
    };
    // At every scope: the known limits, the null device's input, and the
    // reads that Yama leaves alone.
    for (key, want) in [
        ("environ", "read"),
        ("fd-reopen", "written"),
        ("out-reopen-read", "OUT-BY-ANCESTOR"),
        ("pipe", "INJECTED"),
        ("stdin-reopen", "written"),
        ("stdin-kind", "20000"),
        ("stdin-first", "0"),
        ("stdin-after", "eof"),
        ("kill0", "ok"),
        ("pidfd_open", "ok"),
    ] {
        expect(key, want);
    }
    let attach: [(&str, &str); 7] = match scope.as_str() {
        "0" | "none" => [
            ("ptrace_attach", "attached"),
            ("vm_readv", "read:AAAA"),
            ("vm_writev", "written"),
            ("mem-write", "written"),
            ("mem-read-open", "ok"),
            ("pidfd_getfd", "taken"),
            ("buf", "BBBBCAAAAAAAAAAA"),
        ],
        "1" | "2" | "3" => [
            ("ptrace_attach", "err:1"),
            ("vm_readv", "err:1"),
            ("vm_writev", "err:1"),
            ("mem-write", "err:13"),
            ("mem-read-open", "err:13"),
            ("pidfd_getfd", "err:1"),
            ("buf", "AAAAAAAAAAAAAAAA"),
        ],
        other => panic!("Yama's scope reads {other:?}"),
    };
    for (key, want) in attach {
        expect(key, want);
    }
    // A debugger's attach to its own child: refused from scope 2.
    let own = if matches!(scope.as_str(), "2" | "3") {
        "err:1"
    } else {
        "attached"
    };
    expect("ptrace_own_child", own);
}

/// Renames and hard links across directories work as without the domain,
/// which handles them so as not to refuse them (ADR-047); between two file
/// systems the kernel refuses them as always, and `mv` copies instead.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn renames_and_links_across_directories() {
    let _runs = shared();
    let host = Host::new("renames");
    let id = host.pod(&spec());
    host.sh(
        &id,
        "mkdir -p a b /tmp/a /tmp/b && echo x > a/f && mv a/f b/f && ln b/f a/g && \
         mkdir a/d && mv a/d b/d && echo y > /tmp/a/f && mv /tmp/a/f /tmp/b/f && \
         ln /tmp/b/f /tmp/a/g && ! ln /tmp/b/f a/h 2>/dev/null && mv /tmp/b/f a/h && \
         [ \"$(cat a/g a/h)\" = \"$(printf 'x\\ny')\" ] && [ -d b/d ]",
    );
}

/// Whether this kernel counts a pod's own `pids.max` refusals apart from a
/// limit above it, as the adapter reads them (ADR-087, D2): the pod's
/// cgroup has `pids.events.local` and the hierarchy is not mounted with
/// `pids_localevents`. 7.3.6 does; the 6.1 floor has no such file.
fn pids_told(host: &Host, id: &SandboxId) -> bool {
    let local = host.cgroup(id).join("pids.events.local").exists();
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let localevents = mountinfo
        .lines()
        .rfind(|l| l.split(' ').nth(4) == Some("/sys/fs/cgroup"))
        .and_then(|l| l.split(" - ").nth(1))
        .is_some_and(|tail| {
            tail.split(' ')
                .nth(2)
                .is_some_and(|o| o.split(',').any(|o| o == "pids_localevents"))
        });
    local && !localevents
}

/// The origin a pod's own `processes` limit gives a start it refused: the
/// workload's where the kernel tells it from a limit above, else the
/// host's (fail closed).
fn own_limit_origin(host: &Host, id: &SandboxId) -> FaultOrigin {
    if pids_told(host, id) {
        FaultOrigin::Workload
    } else {
        FaultOrigin::Host
    }
}

/// A pod whose own processes fill its `processes` limit cannot start the
/// next command: `clone3` into its cgroup fails with `EAGAIN`, and that is
/// the workload's, not the host's, where the kernel counts the pod's own
/// refusals apart; where it does not (the 6.1 floor) the start is the
/// host's (ADR-087; review runs 1 and 2 of #317, finding 1). A hierarchy
/// remounted with `pids_localevents` after the pod's `create` counts
/// apart no longer, so the same exec and a service's start are the
/// host's then: a failed start reads the mount options again (review run
/// 3 of #317, finding 5; [`Fault::RemountedLocalEvents`]).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_pod_its_own_processes_fill_is_the_workloads() {
    let _runs = shared();
    let host = Host::new("full");
    let mut spec = spec();
    spec.limits.processes = 16;
    let id = host.pod(&spec);
    let want = own_limit_origin(&host, &id);
    eprintln!("pids.events.local told apart: {}", pids_told(&host, &id));
    // The 16 tasks are the pod's anchor, perl and its 14 children. A refused
    // fork is retried: the service's first stage (ADR-042, D3) is charged to
    // the pod until the runner reaps it, while perl already runs, so a fill
    // that gave up at its first refusal could stay one child short for good
    // (inferred cause of #424). It stops at 14, or its own refusals would
    // raise the count that the refused exec below has to raise.
    let fill = perl(
        "my $n = 0; while ($n < 14) { my $p = fork; \
         if (!defined $p) { select(undef, undef, undef, 0.01); next } \
         if (!$p) { sleep 1000; exit } $n++ } \
         sleep 1000;",
    );
    host.adapter.start(&id, &fill).expect("start");
    let mut seen = String::new();
    until("the pod is full", || {
        let now = host.cgroup_file(&id, "pids.current").trim().to_string();
        if now != seen {
            eprintln!("pids.current: {now}");
            seen = now;
        }
        seen == "16"
    });
    let got = host.adapter.exec(&id, &sh(":"), &limits());
    assert!(
        matches!(&got, Err(SandboxError::Failed { origin, .. }) if *origin == want),
        "{want:?}: {got:?}"
    );
    host.adapter.faults.inject(Fault::RemountedLocalEvents);
    let got = host.adapter.exec(&id, &sh(":"), &limits());
    let started = host.adapter.start(&id, &sh(":"));
    host.adapter.faults.clear();
    for got in [got.map(|_| ()), started] {
        assert!(
            matches!(
                &got,
                Err(SandboxError::Failed {
                    origin: FaultOrigin::Host,
                    ..
                })
            ),
            "remounted: {got:?}"
        );
    }
    assert_eq!(host.adapter.destroy(&id), Ok(()));
}

/// A pod whose own processes churn at its `processes` limit, forking until
/// it refuses and reaping in bursts (`sawtooth`) or keeping a pool of
/// short-lived children full (`pool`): every start it refuses is the
/// workload's where the kernel tells the pod's own limit apart, the host's
/// where it does not, never a mix. A read of `pids.current` after the
/// failure, the rule review run 2 of #317 broke, gave 25 of 104 and 5 of
/// 194 of them to the host (finding 1).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_pod_churning_at_its_limit_is_judged_alike() {
    let _runs = shared();
    for (label, script) in [
        (
            "sawtooth",
            "use POSIX ':sys_wait_h'; while (1) { my $p = fork; if (defined $p) { if (!$p) \
             { exit 0 } } else { while (waitpid(-1, WNOHANG) > 0) {} } }",
        ),
        (
            "pool",
            "use POSIX ':sys_wait_h'; while (1) { my $p = fork; if (defined $p) { if (!$p) \
             { select(undef, undef, undef, rand(0.004)); exit 0 } } else { waitpid(-1, 0); } }",
        ),
    ] {
        let host = Host::new(&format!("churn-{label}"));
        let mut spec = spec();
        spec.limits.processes = 16;
        let id = host.pod(&spec);
        let want = own_limit_origin(&host, &id);
        host.adapter.start(&id, &perl(script)).expect("start");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (mut ok, mut wanted, mut other) = (0, 0, Vec::new());
        for _ in 0..200 {
            match host.adapter.exec(&id, &sh(":"), &limits()) {
                Ok(_) => ok += 1,
                Err(SandboxError::Failed { origin, .. }) if origin == want => wanted += 1,
                Err(e) => other.push(e),
            }
        }
        eprintln!("{label}: ok {ok}, {want:?} {wanted}, other {}", other.len());
        assert!(other.is_empty(), "{label}: {:?}", other.first());
        // Not vacuous: the churn refused starts (104 and 194 of 200 in
        // review run 2).
        assert!(wanted >= 20, "{label}: only {wanted} refused starts");
        assert_eq!(host.adapter.destroy(&id), Ok(()));
    }
}

/// A cgroup of this test's own above its pods' parent, with limits of its
/// own: `<name>` and `<name>/pods`. Removed on drop, after the adapter
/// that uses it.
struct LimitTree {
    top: PathBuf,
}

impl LimitTree {
    fn new(name: &str) -> LimitTree {
        let top = parent()
            .path()
            .join(format!("{name}-{}", std::process::id()));
        let controllers = "+cpu +io +memory +pids";
        fs::create_dir(&top).expect("a cgroup of the test's own");
        let tree = LimitTree { top };
        fs::write(tree.top.join("cgroup.subtree_control"), controllers).expect("controllers");
        fs::create_dir(tree.pods()).expect("its pods' parent");
        fs::write(tree.pods().join("cgroup.subtree_control"), controllers).expect("controllers");
        tree
    }

    fn pods(&self) -> PathBuf {
        self.top.join("pods")
    }

    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.top.join(name)).expect("read the tree's file")
    }

    /// Writes `value` to the tree's own `file`, one of its limits.
    fn limit(&self, file: &str, value: &str) {
        fs::write(self.top.join(file), value).unwrap_or_else(|e| panic!("write {file}: {e}"));
    }
}

impl Drop for LimitTree {
    fn drop(&mut self) {
        for file in ["pids.max", "memory.max"] {
            let _ = fs::write(self.top.join(file), "max");
        }
        let _ = fs::remove_dir(self.pods());
        let _ = fs::remove_dir(&self.top);
    }
}

/// A limit above the pod that refuses its start is the host's on every
/// kernel, even while the pod's own processes keep forking into it and
/// after the pod's own limit refused forks before (review run 2 of #317,
/// finding 1): the pod's own count does not rise for a refusal above it
/// (measured on 7.3.6: 0 against the ancestor's 6), and the start is
/// judged by what the count did while it ran, not by its value. On the
/// 6.1 floor the count cannot tell, so the start is the host's there too.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_limit_above_the_pod_is_the_hosts() {
    let _runs = shared();
    let tree = LimitTree::new("pids-above");
    let parent = Parent::open(&tree.pods()).expect("open the pods' parent");
    let host = Host::under("pids-above", parent, |_, images| images);
    let mut spec = spec();
    spec.limits.processes = 16;
    let id = host.pod(&spec);
    let local = || {
        fs::read_to_string(host.cgroup(&id).join("pids.events.local"))
            .ok()
            .map(|t| event_count(&t, "max"))
    };
    let told = pids_told(&host, &id);
    // The pod's own limit refuses first: children that exit at once and
    // stay unreaped until a fork fails.
    let own = perl("while (1) { my $p = fork; last unless defined $p; exit 0 unless $p }");
    host.adapter
        .exec(&id, &own, &limits())
        .expect("the pod's own limit");
    if told {
        assert!(local() > Some(0), "the pod's own limit refused a fork");
    }
    // Eight children that stay, then a fork every 10 ms whose child exits
    // at once: at most 10 tasks of the pod's 16.
    let fill = perl(
        "my $n = 0; while (1) { my $p = fork; if (defined $p) { if (!$p) { if ($n < 8)          { sleep 1000 } exit } $n++; waitpid($p, 0) if $n > 8 }          select(undef, undef, undef, 0.01) }",
    );
    host.adapter.start(&id, &fill).expect("start");
    until("the service forked", || {
        host.cgroup_file(&id, "pids.current")
            .trim()
            .parse::<u64>()
            .expect("a count")
            >= 8
    });
    // Below what the tree holds, so the limit above refuses every fork
    // and the pod's own, 16, none. Where the kernel tells the pod's own
    // refusals apart (6.13 and later) a refusal is counted in the
    // `pids.events` of the cgroup whose limit refused it, the tree's; on
    // older kernels (the 6.1 floor) and under `pids_localevents` in the
    // `pids.events` of the cgroup whose task forked, the pod's, and the
    // tree's stays 0.
    let pod_refused = || event_count(&host.cgroup_file(&id, "pids.events"), "max");
    let pod_before = pod_refused();
    tree.limit("pids.max", "1");
    until("the limit above refused a fork", || {
        if told {
            event_count(&tree.file("pids.events"), "max") > 0
        } else {
            pod_refused() > pod_before
        }
    });
    let before = local();
    let got = host.adapter.exec(&id, &sh(":"), &limits());
    assert!(
        matches!(
            &got,
            Err(SandboxError::Failed {
                origin: FaultOrigin::Host,
                ..
            })
        ),
        "{got:?}"
    );
    if told {
        assert_eq!(local(), before, "the pod's own limit refused nothing");
    }
    tree.limit("pids.max", "max");
    assert_eq!(host.adapter.destroy(&id), Ok(()));
    drop(host);
}

/// An OOM kill at a limit above the pod is the host's (#460): the pod's
/// `memory.max` of 512 MiB is never reached, as the exec grows to 256 MiB,
/// and the tree's of 96 MiB is, so the kernel counts `oom` on the tree and
/// none on the pod, and the kill on both. With `memory.oom.group` 0 on the
/// tree the group kill is counted on the pod, with 1 on the tree.
///
/// The keeper decides nothing here, so no witness and no second pod. The
/// origin alone would prove little: beside a keeper gap of a loaded host
/// the kill is the host's as well, so the detail is judged too. Both pods
/// are reported before anything is judged.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn an_oom_kill_from_a_limit_above_the_pod_is_the_hosts() {
    let _runs = shared();
    let seen = ["0", "1"].map(kill_from_above);
    for (group, above) in ["0", "1"].into_iter().zip(seen) {
        let KillFromAbove {
            detail,
            origin,
            later,
            pod,
            tree,
        } = above;
        let what = format!("memory.oom.group {group} above: {detail}");
        assert_eq!(event_count(&pod, "oom"), 0, "{what}: {pod}");
        assert!(event_count(&pod, "oom_kill") >= 1, "{what}: {pod}");
        assert!(event_count(&tree, "oom") >= 1, "{what}: {tree}");
        let group_counted_on = if group == "0" { &pod } else { &tree };
        let groups = event_count(group_counted_on, "oom_group_kill");
        assert!(groups >= 1, "{what}: {pod}{tree}");
        assert_eq!(origin, FaultOrigin::Host, "{what}");
        assert!(
            detail.starts_with("an OOM kill")
                && detail.contains("above the pod")
                && !detail.contains("the pod's memory limit")
                && !detail.contains("unverified"),
            "{what}"
        );
        assert_eq!(later, FaultOrigin::Host, "{what}");
    }
}

/// What [`kill_from_above`] saw.
struct KillFromAbove {
    /// The failure of the exec that met the limit.
    detail: String,
    origin: FaultOrigin,
    /// The origin of a later exec's failure.
    later: FaultOrigin,
    /// The pod's `memory.events`.
    pod: String,
    /// The tree's `memory.events.local`: its own limit's events, not those
    /// of the pod below it.
    tree: String,
}

/// A pod filled past a limit above it, with `group` as the tree's
/// `memory.oom.group`; reported, not judged.
fn kill_from_above(group: &str) -> KillFromAbove {
    let tree = LimitTree::new(&format!("oom-above-{group}"));
    let parent = Parent::open(&tree.pods()).expect("open the pods' parent");
    let host = Host::under("oom-above", parent, |_, images| images);
    let mut spec = spec();
    spec.limits.memory_bytes = 512 << 20;
    let id = host.pod(&spec);
    tree.limit("memory.oom.group", group);
    tree.limit("memory.max", &(96u64 << 20).to_string());
    let SandboxError::Failed { detail, origin } = fill_by_exec(&host, &id) else {
        panic!("expected Failed");
    };
    // The kernel counts the group kill after it has killed the victim, so
    // the check can come before that count. The report shows a count that
    // never comes, and the caller fails on it.
    let deadline = Instant::now() + Duration::from_secs(5);
    let (pod, local) = loop {
        let pod = host.cgroup_file(&id, "memory.events");
        let local = tree.file("memory.events.local");
        let groups = event_count(&pod, "oom_group_kill") + event_count(&local, "oom_group_kill");
        if groups >= 1 || Instant::now() >= deadline {
            break (pod, local);
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let counts = |text: &str| {
        ["oom", "oom_kill", "oom_group_kill"]
            .map(|key| format!("{key} {}", event_count(text, key)))
            .join(", ")
    };
    report(&format!(
        "a limit above the pod, memory.oom.group {group} there: origin {origin:?}: {detail}"
    ));
    report(&format!(
        "a limit above the pod, memory.oom.group {group} there: the pod's memory.events: {}; \
         the memory.events.local above: {}",
        counts(&pod),
        counts(&local)
    ));
    let next = host.adapter.exec(&id, &sh(":"), &limits());
    let Err(SandboxError::Failed { origin: later, .. }) = next else {
        panic!("a failed pod runs nothing: {next:?}");
    };
    tree.limit("memory.max", "max");
    assert_eq!(host.adapter.destroy(&id), Ok(()));
    drop(host);
    KillFromAbove {
        detail,
        origin,
        later,
        pod,
        tree: local,
    }
}

/// The count `key` of a cgroup events file.
fn event_count(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
        .expect("the key")
        .trim()
        .parse()
        .expect("a count")
}

/// Failures of what the runner put into the exec are the host's (finding
/// 7): arguments past the kernel's limit (`E2BIG`) and the runner's shim
/// path in a pod the shim was not bound into. A workload program that is
/// missing stays the workload's.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn the_runners_exec_failures_are_the_hosts() {
    let _runs = shared();
    let host = Host::new("runner-exec");
    let id = host.pod(&spec());
    // 64 arguments of 120 KiB: past 6 MiB, the most the kernel takes on
    // any stack limit.
    let big = "x".repeat(120 << 10);
    let mut args = vec!["-c", ":"];
    args.extend(std::iter::repeat_n(big.as_str(), 64));
    let origin = |got: Result<ExecResult, SandboxError>| match got {
        Err(SandboxError::Failed { origin, detail }) => (origin, detail),
        other => panic!("{other:?}"),
    };
    let (e2big, detail) = origin(
        host.adapter
            .exec(&id, &command("/bin/sh", &args), &limits()),
    );
    assert_eq!(e2big, FaultOrigin::Host, "{detail}");
    let (shim, detail) = origin(
        host.adapter
            .exec(&id, &command(crate::SHIM_PATH, &[]), &limits()),
    );
    assert_eq!(shim, FaultOrigin::Host, "{detail}");
    let (missing, detail) = origin(host.adapter.exec(
        &id,
        &command("/usr/bin/none", &[]),
        &limits(),
    ));
    assert_eq!(missing, FaultOrigin::Workload, "{detail}");
    host.sh(&id, ":");
    assert_eq!(host.adapter.destroy(&id), Ok(()));
}

/// A failure followed by a cleanup that fails too keeps the first
/// failure's origin (ADR-087, D3), at each of the three cleanups of the
/// adapter: the teardown of a refused `create`, the destroy after a first
/// check that hit, and the removal of a failed seal's partial copy. The
/// cleanup's failure is injected after the cleanup ran, so nothing is
/// left (QA of #317).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_failed_cleanup_keeps_the_first_origin() {
    let _runs = shared();
    let host = Host::new("cleanup-origin");
    let kept = |got: Result<SandboxId, SandboxError>, origin: FaultOrigin, what: &str| match got {
        Err(SandboxError::Failed { origin: o, detail }) => {
            assert_eq!(o, origin, "{what}: {detail}");
            assert!(detail.contains("its cleanup"), "{what}: {detail}");
        }
        other => panic!("{what}: {other:?}"),
    };
    host.adapter.faults.inject(Fault::CleanupFails);
    // A refused create: two containers of one name are the workload's,
    // the user "no change" id the runner's.
    let mut twice = two();
    twice.containers[1].name = twice.containers[0].name.clone();
    kept(
        host.adapter.create(&twice),
        FaultOrigin::Workload,
        "two containers of one name",
    );
    let no_user = SandboxSpec {
        user: u32::MAX,
        ..spec()
    };
    kept(host.adapter.create(&no_user), FaultOrigin::Host, "the user");
    // A first check that hit, for the workload and for the host.
    host.adapter.faults.inject(Fault::WorkloadHitInCreate);
    kept(
        host.adapter.create(&spec()),
        FaultOrigin::Workload,
        "a workload hit",
    );
    host.adapter.faults.clear();
    host.adapter.faults.inject(Fault::CleanupFails);
    host.adapter.faults.inject(Fault::KeeperFailsInCreate);
    kept(
        host.adapter.create(&spec()),
        FaultOrigin::Host,
        "a stopped keeper",
    );
    host.adapter.faults.clear();
    // A seal the workload's tree refuses, its partial copy not removed.
    let id = host.pod(&SandboxSpec {
        phase: Phase::Prepare,
        ..spec()
    });
    host.sh(&id, "ln -s /etc deps");
    host.adapter.faults.inject(Fault::CleanupFails);
    let got = host.adapter.seal(&id, &[path("deps")]);
    host.adapter.faults.clear();
    match got {
        Err(SandboxError::Failed { origin, detail }) => {
            assert_eq!(origin, FaultOrigin::Workload, "{detail}");
            assert!(detail.contains("the partial copy"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(host.adapter.destroy(&id), Ok(()));
    assert_eq!(host.pod_dirs(), 0, "no pod is left");
}

/// The value of `key` in a flat keyed file such as `cpu.stat`: the one
/// line whose first word is exactly `key`, then one space and plain
/// digits. A missing, repeated or malformed line is `None`, never 0, so a
/// wait on it fails closed.
fn cpu_stat_value(text: &str, key: &str) -> Option<u64> {
    let mut lines = text
        .split('\n')
        .filter(|l| l.split_ascii_whitespace().next() == Some(key));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return None;
    };
    let digits = line.strip_prefix(key)?.strip_prefix(' ')?;
    let plain = (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| digits.parse().ok()).flatten()
}

#[test]
fn cpu_stat_value_reads_the_exact_key() {
    let stat = "usage_usec 112495\nuser_usec 109594\nsystem_usec 2901\n\
                nr_periods 21\nnr_throttled 20\nthrottled_usec 1824721\n\
                nr_bursts 0\nburst_usec 0\n";
    assert_eq!(cpu_stat_value(stat, "nr_throttled"), Some(20));
    assert_eq!(cpu_stat_value(stat, "nr_periods"), Some(21));
    assert_eq!(cpu_stat_value(stat, "throttled_usec"), Some(1_824_721));
    // A look-alike line is not the key's, before or after it, and a key
    // is not a prefix of a longer one.
    let x = "nr_throttled_x 7\nthrottled_usec 9\n";
    assert_eq!(cpu_stat_value(x, "nr_throttled"), None);
    assert_eq!(
        cpu_stat_value(&format!("{x}nr_throttled 3"), "nr_throttled"),
        Some(3)
    );
    assert_eq!(
        cpu_stat_value(&format!("nr_throttled 3\n{x}"), "nr_throttled"),
        Some(3)
    );
    assert_eq!(cpu_stat_value("nr_throttled 3\n", "nr_throttle"), None);
    // What cannot be read is never a count, so the wait fails closed.
    assert_eq!(cpu_stat_value("nr_periods 4\n", "nr_throttled"), None);
    for bad in [
        "nr_throttled x\n",
        "nr_throttled \n",
        "nr_throttled\n",
        "nr_throttled -1\n",
        "nr_throttled 1 2\n",
        "nr_throttled  1\n",
        " nr_throttled 1\n",
        "nr_throttled 3\nnr_throttled 3\n",
        "nr_throttled 123456789012345678901\n",
    ] {
        assert_eq!(cpu_stat_value(bad, "nr_throttled"), None, "{bad:?}");
    }
}

/// The rounds `an_exec_reports_the_pods_cpu_limit` may take to see its
/// loaded exec marked. A round right after a rise of `nr_throttled` was
/// unmarked in at most 62 of 162 (#356: 100 runs of the test on the arm64
/// CI leg with one extra `yes` per CPU; at most 1 of 101 rounds without
/// it), and 0 of 400 runs needed more than 11 rounds. Rounds of one pod
/// are not independent: 7 of those 100 runs needed 5 or more rounds where
/// independent rounds at 62/162 give about 2, so no failure odds are
/// derived from the per-round rate. The bound is set at about four times
/// the longest measured run; extra rounds cost only a run that would fail
/// anyway, each about one period of 100 ms plus the exec.
const ATTEMPTS: usize = 40;

/// Whether the pod's own CPU limit held an exec back is reported with it
/// (ADR-087, D6; review run 3 of #317, finding 1): in an idle pod of
/// `cpu_millis` 200 a command is not held back; beside services that spin
/// the same command is, and so is one its wall limit ends there. The
/// runner's own tools run under that limit too. At the floor of 10 an
/// `rm` alone is held back by its own start (measured), so the idle case
/// takes more.
///
/// `nr_throttled` rises when a period of 100 ms ends with the pod
/// throttled (`do_sched_cfs_period_timer`), so an exec is marked only when
/// such an end falls inside it. Beside the spinners an `rm` that runs
/// whole in the part of a period before the quota of 20 ms is used up is
/// not held back and rightly unmarked (#356: 20 of 400 old-sequence pods
/// on the two CI legs, every one with no period end inside the exec). So
/// the loaded exec is judged in rounds: each waits for a rise of the pod's
/// own `nr_throttled`, which shows the limit in force, then runs the `rm`;
/// one marked round passes. [`ATTEMPTS`] bounds the rounds.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn an_exec_reports_the_pods_cpu_limit() {
    let _runs = shared();
    let host = Host::new("throttled");
    let mut spec = spec();
    spec.limits.cpu_millis = 200;
    let id = host.pod(&spec);
    let rm = command("/usr/bin/rm", &["-f", "--", "/tmp/junit.xml"]);
    let idle = host.adapter.exec(&id, &rm, &limits()).expect("exec");
    assert_eq!(idle.status, ExitStatus::Code(0));
    assert!(!idle.throttled, "nothing else ran in the pod");
    for _ in 0..4 {
        host.adapter
            .start(&id, &perl("1 while 1"))
            .expect("start a spinner");
    }
    let stat = || host.cgroup_file(&id, "cpu.stat");
    let throttled = |text: &str| {
        cpu_stat_value(text, "nr_throttled")
            .unwrap_or_else(|| panic!("no nr_throttled in cpu.stat:\n{text}"))
    };
    let mut rounds = Vec::new();
    for _ in 0..ATTEMPTS {
        let start = stat();
        let seen = throttled(&start);
        until(
            &format!("a rise of nr_throttled from cpu.stat\n{start}"),
            || throttled(&stat()) > seen,
        );
        let before = stat();
        let loaded = host.adapter.exec(&id, &rm, &limits()).expect("exec");
        assert_eq!(loaded.status, ExitStatus::Code(0));
        let marked = loaded.throttled;
        rounds.push((before, loaded, stat()));
        if marked {
            break;
        }
    }
    eprintln!("throttled: idle {idle:?}, loaded rounds {rounds:?}");
    assert!(
        rounds.last().is_some_and(|(_, loaded, _)| loaded.throttled),
        "the spinners hold the pod at its limit in no round: {rounds:#?}"
    );
    let cut = Limits {
        wall_ms: 300,
        ..limits()
    };
    let ended = host
        .adapter
        .exec(&id, &command("/usr/bin/sleep", &["30"]), &cut)
        .expect("exec");
    assert_eq!(ended.status, ExitStatus::TimedOut);
    assert!(ended.throttled, "the mark comes with a timed-out exec too");
    assert_eq!(host.adapter.destroy(&id), Ok(()));
}
