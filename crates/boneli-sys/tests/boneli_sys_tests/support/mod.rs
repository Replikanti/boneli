//! Test harness: temp dirs, pipes, a reporter libtest does not capture,
//! bounded waits and the probe runner (ADR-007, D5).

pub mod alloc_guard;
pub mod bpf;
pub mod cgroup;
pub mod domain;
pub mod gated;
pub mod probe;
pub mod rootfs;
pub mod run_delay;
pub mod threads;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use boneli_sys::seccomp::Denials;
use boneli_sys::{Cgroup, Child, ExitStatus, Ids, Root, Spec, Stdio, spawn};

/// Hang bound of one probe run. A probe is this test binary started inside
/// the sandbox; on a loaded CI host it starts in well under a second, so
/// reaching 30 s means it hangs.
pub const PROBE_HANG_BOUND: Duration = Duration::from_secs(30);

/// Setup timeout of the spawns in the host tests: a hang bound for the
/// child's setup, which takes milliseconds on an idle host. It is the setup
/// bound `LinuxSandbox` derives from measured setups (ADR-042 D8, "Hang
/// bounds"): `max(5 s, 10 × the slowest setup)`, over the slowest measured
/// (32,498.0 ms, the dev host at the CPU floor) 324,980 ms, rounded up to
/// 325 s. It covers the worst starvation measured: in #165 a sandbox child
/// got 38 ms of CPU in 338 s, and at that rate the most CPU a setup was
/// measured to use (24 ms, #151) takes 24 × 338 / 38 = 213.5 s. A shorter
/// bound sends a starved setup into the kill and the reap after it, which
/// waits for the child without a bound (ADR-051). A real setup hang still
/// fails in 10 s in the unit tests of `src/spawn.rs`, `src/anchor.rs` and
/// `src/host.rs`, which keep their own bounds (ADR-051).
///
/// The setup runs inside the sandbox's cgroup: a quota that leaves it less
/// CPU than it needs stretches it by its CPU debt, and with it every
/// `spawn` whose report pipe the child was cloned with. A test that wants
/// such a quota lowers `cpu.max` after `spawn` (#151).
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(325);

// The bound covers the starved setup above (213,473 ms).
const _: () = assert!(SETUP_TIMEOUT.as_millis() >= 24 * 338_000 / 38);

/// Whether a source line (leading blanks trimmed) leaves the setup timeout
/// alone or sets it to [`SETUP_TIMEOUT`] in one of two exact forms: the
/// field `setup_timeout: <it>,` or the assignment `<path>.setup_timeout =
/// <it>;`, where `<it>` is `SETUP_TIMEOUT` with one of the paths this
/// harness or the unit tests' `test_guard` gives it, and nothing else on
/// the line (#184 review, run 2: an expression, a call or a comment after
/// it passed a substring check). Any other mention outside a comment line
/// fails, a read too: the field is the harness's to set.
fn setup_timeout_line_ok(code: &str) -> bool {
    let field = concat!("setup", "_timeout");
    let ident = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let names_it = code.match_indices(field).any(|(at, _)| {
        let bytes = code.as_bytes();
        !ident(at.checked_sub(1).and_then(|p| bytes.get(p))) && !ident(bytes.get(at + field.len()))
    });
    if code.starts_with("//") || !names_it {
        return true;
    }
    let it = |v: &str| {
        [
            "SETUP_TIMEOUT",
            "support::SETUP_TIMEOUT",
            "crate::support::SETUP_TIMEOUT",
            "crate::test_guard::SETUP_TIMEOUT",
        ]
        .contains(&v)
    };
    if let Some(v) = code
        .strip_prefix(field)
        .and_then(|r| r.strip_prefix(": "))
        .and_then(|r| r.strip_suffix(','))
    {
        return it(v);
    }
    let Some((lhs, v)) = code
        .strip_suffix(';')
        .and_then(|r| r.split_once(&format!(".{field} = ")))
    else {
        return false;
    };
    !lhs.is_empty()
        && lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && it(v)
}

#[test]
fn setup_timeout_lines() {
    let f = |rest: &str| format!("{}{rest}", concat!("setup", "_timeout"));
    for ok in [
        f(": SETUP_TIMEOUT,"),
        f(": support::SETUP_TIMEOUT,"),
        f(": crate::support::SETUP_TIMEOUT,"),
        f(": crate::test_guard::SETUP_TIMEOUT,"),
        format!("s.{}", f(" = SETUP_TIMEOUT;")),
        format!("spec.{}", f(" = support::SETUP_TIMEOUT;")),
        "let x = 1;".to_string(),
        format!("// {}", f(": from_secs(10),")),
        format!("fn other_{}s() -> Vec<String> {{", f("")),
        format!("if !{}(code) {{", f("_line_ok")),
    ] {
        assert!(setup_timeout_line_ok(&ok), "{ok}");
    }
    // The forms of the #184 review, run 2, and the plain one.
    for bad in [
        f(": support::SETUP_TIMEOUT / 32,"),
        f(": support::SETUP_TIMEOUT.min(BOUND),"),
        f(": BOUND, // was SETUP_TIMEOUT"),
        format!("std::mem::replace(&mut s.{}, BOUND);", f("")),
        f(": Duration::from_secs(10),"),
        format!("s.{}", f(" = BOUND;")),
        format!("s.{}", f(" = SETUP_TIMEOUT * 2;")),
        format!("let t = s.{};", f("")),
        f(": OTHER_SETUP_TIMEOUT,"),
    ] {
        assert!(!setup_timeout_line_ok(&bad), "{bad}");
    }
}

/// The lines of this test target's sources, and of the unit tests in
/// `src/seccomp/notify.rs`, that set a spawn's setup timeout to anything
/// but [`SETUP_TIMEOUT`] ([`setup_timeout_line_ok`]): `file:line: text`,
/// relative to the crate.
fn other_setup_timeouts() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut dirs = vec![root.join("tests/boneli_sys_tests")];
    let mut files = vec![root.join("src/seccomp/notify.rs")];
    while let Some(dir) = dirs.pop() {
        for entry in
            std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut found = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if !setup_timeout_line_ok(code) {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                found.push(format!("{}:{}: {code}", rel.display(), n + 1));
            }
        }
    }
    found
}

#[test]
fn every_spawn_takes_the_harness_setup_timeout() {
    // A shorter setup timeout sends a starved setup into the kill and the
    // reap after it, which waits without a bound (ADR-051, #184 review).
    let found = other_setup_timeouts();
    assert!(
        found.is_empty(),
        "setup timeouts other than SETUP_TIMEOUT:\n{}",
        found.join("\n")
    );
}

/// Writes one line to the test's stderr directly. libtest captures the
/// `print!` family, not writes to the stream itself, so the line shows in
/// every run (used for `n/a` and leniency notes, ADR-007, D5).
pub fn report(line: &str) {
    let mut err = std::io::stderr();
    // A failed write to stderr leaves nothing to report to.
    let _ = writeln!(err, "boneli-sys test: {line}");
}

/// A directory under `CARGO_TARGET_TMPDIR`, unique per process and call,
/// removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates `<CARGO_TARGET_TMPDIR>/<tag>-<pid>-<counter>`.
    pub fn new(tag: &str) -> TempDir {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create the test's temp dir");
        TempDir { path }
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A pipe, both ends close-on-exec: `(read, write)`.
pub fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: fds is a valid array of two ints for pipe2 to fill.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0, "pipe2: {}", std::io::Error::last_os_error());
    // SAFETY: pipe2 succeeded, so both fds are open and owned by nobody else.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: as above, for the write end.
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    (read, write)
}

/// `/dev/null` opened for reading and writing.
pub fn dev_null() -> OwnedFd {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null")
        .into()
}

/// Waits for the child, failing the test after `bound` (a hang bound).
pub fn wait_bounded(child: &mut Child, bound: Duration) -> ExitStatus {
    let deadline = Instant::now() + bound;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "child {} still running after {bound:?}",
            child.pid()
        );
        let mut pfd = libc::pollfd {
            fd: child.pidfd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = left.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: pfd is one valid pollfd for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms.max(1)) };
        if rc > 0 {
            return child.wait().expect("wait for the child");
        }
        assert!(
            rc == 0 || std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted,
            "poll on the pidfd failed"
        );
    }
}

/// What [`wait_own`] measured: the wait's wall time, the run delay over it
/// (for [`wait_own`] the child's most delayed thread's,
/// [`run_delay::ProcessDelay`]; for a probe run its path's,
/// [`run_delay::PathDelay`]) and the wall time less that delay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnWait {
    /// From the call to the child's end.
    pub wall: Duration,
    /// `wall` less `delay`.
    pub own: Duration,
    /// `None`: the kernel did not say, so `own` is the plain clock.
    pub delay: Option<Duration>,
}

/// Whether a wait of `wall` with `delay` has reached `bound` in its own
/// time, or its wall-clock ceiling ([`own_wait_ceiling`]); inclusive, as
/// [`wait_bounded`].
pub fn own_wait_over(wall: Duration, delay: Option<Duration>, bound: Duration) -> bool {
    run_delay::own_time(wall, delay) >= bound || wall >= own_wait_ceiling(bound)
}

/// The wall-clock ceiling of a [`wait_own`] with `bound`: 2.5 × `bound`,
/// 300 s for the buffered writer's 120 s. Own time alone never ends a hang
/// that spins on a starved host: at the 48th of the wall time the writers
/// got at 100 %/24×2 (#178, the least own/wall ratio measured), 120 s of
/// own time take 96 min, past the end of both CI jobs that run the
/// writers, which then end with no message. The factor sits between two
/// limits:
///
/// - Above: the ceiling must fire inside the shorter job, `floor`
///   (`timeout-minutes: 15`, 900 s), for both buffered writers, which take
///   `exclusive()` and so run one after the other, and a regression that
///   spins hangs both (#184 review, run 3). On this PR's run 46979156143
///   the steps before the host tests took 109 s and the host tests 97 s in
///   all: 109 + 97 + 2 × 300 = 806 s, 94 s left. A factor of 3 (360 s)
///   gives 926 s, past the job's end.
/// - Below: an honest writer must not reach it. Its own time was at most
///   5 s on an idle host, where own time is about wall time, and 1.57 s at
///   100 %/24×2; at 300 s that needs under 1.57 / 300 = a 191st of the wall
///   time as own time, 4 times less than the least ratio measured (a 48th).
///   The slowest honest wall run measured passed the old 120 s wall bound
///   (100 %/16×2, #165): 300 s is 2.5 times that.
pub fn own_wait_ceiling(bound: Duration) -> Duration {
    bound.saturating_mul(5) / 2
}

/// [`wait_bounded`] in the child's own time: the wait fails once its wall
/// time less the run delay of the child's most delayed thread since the
/// call reaches `bound`. Or once its wall time reaches
/// [`own_wait_ceiling`], so a spinning hang on a starved host still fails
/// with the measured facts. For a wait that a starved host stretches, not one
/// that a test throttles on purpose: a throttled thread's wait for its
/// quota counts as run delay, so that child would get a longer bound.
pub fn wait_own(child: &mut Child, bound: Duration) -> (ExitStatus, OwnWait) {
    let pidfd = child.pidfd().as_raw_fd();
    let mut delay = run_delay::ProcessDelay::start(child.pid());
    let sample = || {
        delay.sample();
        delay.most()
    };
    // Once the pidfd is readable the child has exited; what is left of it
    // can still be read until it is reaped.
    let own = judge_own(child.pid(), bound, sample, |step| {
        pidfd_readable(pidfd, step)
    });
    let status = child.wait().expect("wait for the child");
    (status, own)
}

/// The judgement of [`wait_own`] for the process `pid`: `delay` samples
/// the run delay since its start and returns it, the judgement fails once
/// [`own_wait_over`] says so, and between samples calls `ended` with the
/// longest it may block, which says whether the process has ended. Shared
/// by [`wait_own`] and the probe runs ([`run_in`], [`run_probe_host`]),
/// whose pipes are drained on other threads meanwhile (#234) and whose
/// delay is their path's ([`run_delay::PathDelay`], #241 review).
fn judge_own(
    pid: i32,
    bound: Duration,
    mut delay: impl FnMut() -> Option<Duration>,
    mut ended: impl FnMut(Duration) -> bool,
) -> OwnWait {
    let start = Instant::now();
    loop {
        let most = delay();
        let wall = start.elapsed();
        let own = run_delay::own_time(wall, most);
        assert!(
            !own_wait_over(wall, most, bound),
            "child {pid} still running after {own:?} of its own time ({wall:?} of wall time, run \
             delay {}; bound {bound:?} of own time, ceiling {:?} of wall time)",
            most.map_or("unknown".to_string(), |d| format!("{d:?}")),
            own_wait_ceiling(bound)
        );
        // At most 100 ms between samples, so a thread that exits leaves
        // little of its delay unread.
        let step = bound.saturating_sub(own).min(Duration::from_millis(100));
        if ended(step) {
            let delay = delay();
            let wall = start.elapsed();
            let own = run_delay::own_time(wall, delay);
            return OwnWait { wall, own, delay };
        }
    }
}

#[test]
fn own_wait_bound_is_inclusive() {
    let s = Duration::from_secs;
    let bound = s(120);
    assert!(own_wait_over(s(120), None, bound));
    assert!(!own_wait_over(Duration::from_millis(119_999), None, bound));
    assert!(!own_wait_over(s(250), Some(s(200)), bound));
    assert!(own_wait_over(s(270), Some(s(140)), bound));
    assert!(!own_wait_over(s(10), Some(s(20)), bound));
}

#[test]
fn own_wait_has_a_wall_ceiling() {
    let s = Duration::from_secs;
    let bound = s(120);
    // Inside the shorter of the two CI jobs that run the buffered writers,
    // `floor` (15 min), for both writers one after the other (they take
    // `exclusive()`), after the 109 s of steps and the 97 s of host tests
    // measured, with a minute left (#184 review, run 3).
    assert_eq!(own_wait_ceiling(bound), s(300));
    assert!(s(109) + s(97) + own_wait_ceiling(bound) * 2 + s(60) <= s(15 * 60));
    // A spinning hang on a host that gives it a 48th of the wall time
    // (#178) has 6.25 s of own time after 300 s: the ceiling ends it,
    // inclusive.
    assert!(own_wait_over(
        s(300),
        Some(Duration::from_millis(293_750)),
        bound
    ));
    assert!(!own_wait_over(
        Duration::from_millis(299_999),
        Some(Duration::from_millis(293_750)),
        bound
    ));
    // A starved honest writer (past 120 s of wall time at 100 %/16×2, #165)
    // is below it.
    assert!(!own_wait_over(s(200), Some(s(190)), bound));
}

/// The output of one program run in a sandbox.
pub struct Output {
    /// How the program ended.
    pub status: ExitStatus,
    /// Everything it wrote to stdout.
    pub stdout: String,
    /// Everything it wrote to stderr.
    pub stderr: String,
    /// The calls the seccomp policy denied (ADR-043); empty for a run on
    /// the host.
    pub denials: Denials,
}

/// Runs `program` (a path inside the sandbox) in a sandbox on a default
/// fixture root with the given ids and environment and collects its
/// output.
pub fn run(program: &Path, args: &[&str], ids: Ids, env: &[(&str, &str)]) -> Output {
    let fixture = rootfs::Fixture::new("run");
    run_on(program, args, ids, env, fixture.root())
}

/// [`run`] on the given root, in a cgroup with the harness's default
/// limits ([`cgroup::default_limits`]) that is removed afterwards.
pub fn run_on(program: &Path, args: &[&str], ids: Ids, env: &[(&str, &str)], root: Root) -> Output {
    let cg = cgroup::sandbox("run");
    let out = run_in(program, args, ids, env, root, &cg);
    cg.destroy().expect("destroy the run's cgroup");
    out
}

/// Every sandbox run takes this lock shared, and so do the tests that
/// load the host between runs (a swap thread, a churn thread); the timing
/// tests take it exclusively ([`exclusive`]), so their limits are measured
/// without the rest of this binary competing for the CPU and the disk.
static RUNS: std::sync::RwLock<()> = std::sync::RwLock::new(());

std::thread_local! {
    /// Whether this thread holds [`RUNS`], shared or exclusively, so its
    /// own runs do not take it again (a second read lock behind a waiting
    /// writer would deadlock).
    static HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Holds [`RUNS`] until dropped.
pub struct RunsGuard {
    _shared: Option<std::sync::RwLockReadGuard<'static, ()>>,
    _exclusive: Option<std::sync::RwLockWriteGuard<'static, ()>>,
}

impl Drop for RunsGuard {
    fn drop(&mut self) {
        HELD.with(|h| h.set(false));
    }
}

/// Waits until no other sandbox run of this binary is in progress and
/// keeps new ones out until the guard drops; this thread's own runs go
/// ahead.
pub fn exclusive() -> RunsGuard {
    let guard = RUNS.write().unwrap_or_else(|p| p.into_inner());
    HELD.with(|h| h.set(true));
    RunsGuard {
        _shared: None,
        _exclusive: Some(guard),
    }
}

/// Holds [`RUNS`] shared for a whole test that loads the host between its
/// runs; `None` if this thread holds it already.
pub fn shared() -> Option<RunsGuard> {
    if HELD.with(std::cell::Cell::get) {
        return None;
    }
    let guard = RUNS.read().unwrap_or_else(|p| p.into_inner());
    HELD.with(|h| h.set(true));
    Some(RunsGuard {
        _shared: Some(guard),
        _exclusive: None,
    })
}

/// [`run_on`] in the given cgroup, which stays. The probe's whole run is
/// bounded by [`PROBE_HANG_BOUND`] of its own time, as [`wait_own`] but
/// less its path's run delay ([`run_delay::PathDelay`]: the cgroup's tasks,
/// its seccomp supervisor and its pipe readers, #241 review), so one that
/// neither writes nor exits fails by assertion (#234).
pub fn run_in(
    program: &Path,
    args: &[&str],
    ids: Ids,
    env: &[(&str, &str)],
    root: Root,
    cgroup: &Cgroup,
) -> Output {
    run_in_with(program, args, ids, env, root, cgroup, PROBE_HANG_BOUND)
}

/// [`run_in`] with the given bound.
fn run_in_with(
    program: &Path,
    args: &[&str],
    ids: Ids,
    env: &[(&str, &str)],
    root: Root,
    cgroup: &Cgroup,
    bound: Duration,
) -> Output {
    let _runs = shared();
    let (out_r, out_w) = pipe();
    let (err_r, err_w) = pipe();
    let spec = Spec {
        program: program.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
        env: env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect(),
        stdio: Stdio {
            stdin: dev_null(),
            stdout: out_w,
            stderr: err_w,
        },
        ids,
        setup_timeout: SETUP_TIMEOUT,
        root,
        cgroup,
    };
    let before = supervisors();
    let mut child = spawn(&spec).unwrap_or_else(|e| panic!("spawn {}: {e}", program.display()));
    let supervisor = new_supervisor(&before, &supervisors());
    // The write ends live in the spec; dropping it leaves the child as the
    // only writer, so the reads below end when it exits.
    drop(spec);
    let readers = Arc::new(());
    let (stdout, stderr) = (
        drain(File::from(out_r), &readers),
        drain(File::from(err_r), &readers),
    );
    let helpers: Vec<i32> = supervisor
        .into_iter()
        .chain([stdout.tid, stderr.tid])
        .collect();
    let mut delay = run_delay::PathDelay::start(
        run_delay::Tree::Cgroup(cgroup.path().to_path_buf()),
        &helpers,
    );
    let pidfd = child.pidfd().as_raw_fd();
    // A panic here drops `child`, which kills and reaps the probe, the init
    // of its PID namespace, and so everything it started: the pipes close
    // and the readers end.
    judge_own(
        child.pid(),
        bound,
        || {
            delay.sample();
            delay.delay()
        },
        |step| pidfd_readable(pidfd, step),
    );
    let status = child.wait().expect("wait for the child");
    Output {
        status,
        stdout: drained(&stdout, bound, "stdout"),
        stderr: drained(&stderr, bound, "stderr"),
        denials: child.denials(),
    }
}

/// Whether the pidfd `fd` turns readable, its process ended, within `step`.
fn pidfd_readable(fd: i32, step: Duration) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = i32::try_from(step.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: pfd is one valid pollfd for the duration of the call.
    let rc = unsafe { libc::poll(&mut pfd, 1, ms.max(1)) };
    assert!(
        rc >= 0 || std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted,
        "poll on the pidfd failed"
    );
    rc > 0
}

/// The seccomp supervisor threads of this process now, by name.
fn supervisors() -> std::collections::BTreeSet<i32> {
    let name = boneli_sys::seccomp::notify::THREAD_NAME;
    run_delay::thread_ids("self")
        .into_iter()
        .filter(|&tid| {
            run_delay::thread_comm("self", tid).is_some_and(|c| c.trim_end_matches('\n') == name)
        })
        .collect()
}

/// The supervisor `spawn` started, from the supervisors before and after
/// it: the one new thread, or `None` when another test's spawn started one
/// in the same window, so a thread that may be another sandbox's never
/// counts. The run then is judged without its supervisor's delay, as
/// before #241.
fn new_supervisor(
    before: &std::collections::BTreeSet<i32>,
    after: &std::collections::BTreeSet<i32>,
) -> Option<i32> {
    let mut new = after.difference(before);
    match (new.next(), new.next()) {
        (Some(&tid), None) => Some(tid),
        _ => None,
    }
}

/// A pipe read to its end on a thread of its own ([`drain`]).
struct Drain {
    /// The text, once the pipe ended.
    rx: std::sync::mpsc::Receiver<String>,
    /// The reading thread, whose delay is on the probe's path.
    tid: i32,
}

/// Reads `pipe` to its end on a thread of its own, which holds a clone of
/// `readers` until it ends, and sends the text.
fn drain(mut pipe: impl Read + Send + 'static, readers: &Arc<()>) -> Drain {
    let (tx, rx) = std::sync::mpsc::channel();
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let held = Arc::clone(readers);
    std::thread::spawn(move || {
        let _held = held;
        // SAFETY: gettid has no preconditions and cannot fail.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        let _ = tid_tx.send(i32::try_from(tid).expect("a tid fits an i32"));
        let mut buf = Vec::new();
        pipe.read_to_end(&mut buf)
            .expect("read a pipe from the child");
        // The receiver is gone only when the run failed already.
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
    });
    let tid = tid_rx.recv().expect("the reader's thread id");
    Drain { rx, tid }
}

/// What [`drain`] read, once the probe has ended. A descendant that keeps
/// the pipe open after it fails the test after `bound`.
fn drained(drain: &Drain, bound: Duration, name: &str) -> String {
    drain.rx.recv_timeout(bound).unwrap_or_else(|e| {
        panic!("the probe's {name} pipe still open {bound:?} after the probe ended: {e}")
    })
}

/// The parsed result of a probe run.
pub struct Probe {
    /// How the probe ended.
    pub status: ExitStatus,
    /// The calls the seccomp policy denied in its sandbox (ADR-043).
    pub denials: Denials,
    /// Its `BONELI_PROBE key=value` lines; a repeated key keeps the last.
    pub values: BTreeMap<String, String>,
    /// Every such line in order.
    pub lines: Vec<(String, String)>,
    /// Raw output, for failure messages.
    pub raw: String,
}

impl Probe {
    /// The value of `key`, failing the test when the probe did not print it.
    pub fn get(&self, key: &str) -> &str {
        match self.values.get(key) {
            Some(v) => v,
            None => panic!("probe printed no {key}; output:\n{}", self.raw),
        }
    }

    /// Fails the test unless the probe exited 0.
    pub fn assert_ok(&self) {
        assert_eq!(
            self.status,
            ExitStatus::Exited(0),
            "probe failed; output:\n{}",
            self.raw
        );
    }
}

/// Re-executes this test binary inside a sandbox on a default fixture
/// root as a probe for `action` with the given ids. `env` is added to the
/// probe's environment, which otherwise holds only the action.
pub fn run_probe(action: &str, ids: Ids, env: &[(&str, &str)]) -> Probe {
    let fixture = rootfs::Fixture::new("probe");
    run_probe_on(action, ids, env, fixture.root())
}

/// [`run_probe`] on the given root, which must bind this test binary at
/// [`rootfs::PROBE`] (as [`rootfs::Fixture::mounts`] does).
pub fn run_probe_on(action: &str, ids: Ids, env: &[(&str, &str)], root: Root) -> Probe {
    let cg = cgroup::sandbox("probe");
    let p = run_probe_in(action, ids, env, root, &cg);
    cg.destroy().expect("destroy the probe's cgroup");
    p
}

/// [`run_probe_on`] in the given cgroup, which stays.
pub fn run_probe_in(
    action: &str,
    ids: Ids,
    env: &[(&str, &str)],
    root: Root,
    cgroup: &Cgroup,
) -> Probe {
    let mut full = vec![(probe::ACTION_VAR, action)];
    full.extend_from_slice(env);
    let out = run_in(
        Path::new(rootfs::PROBE),
        &["--exact", "probe", "--nocapture", "--quiet"],
        ids,
        &full,
        root,
        cgroup,
    );
    parse_probe(out)
}

/// Parses `BONELI_PROBE key=value` lines anywhere in stdout: libtest may
/// print its own text on the same line.
pub fn parse_probe(out: Output) -> Probe {
    let mut values = BTreeMap::new();
    let mut lines = Vec::new();
    for line in out.stdout.lines() {
        if let Some(pos) = line.find(probe::PREFIX) {
            let rest = &line[pos + probe::PREFIX.len()..];
            if let Some((k, v)) = rest.split_once('=') {
                values.insert(k.to_string(), v.to_string());
                lines.push((k.to_string(), v.to_string()));
            }
        }
    }
    let raw = format!(
        "status {:?}\n--- stdout\n{}--- stderr\n{}",
        out.status, out.stdout, out.stderr
    );
    Probe {
        status: out.status,
        denials: out.denials,
        values,
        lines,
        raw,
    }
}

/// Ids for a test, failing on an invalid id.
pub fn ids(uid: u32, gid: u32) -> Ids {
    Ids::new(uid, gid).expect("valid test ids")
}

/// The caller's effective uid and gid.
pub fn host_ids() -> (u32, u32) {
    // SAFETY: geteuid and getegid have no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: as above.
    let gid = unsafe { libc::getegid() };
    (uid, gid)
}

/// Reads a number from a `/proc` or `/sys` file.
pub fn read_number(path: &str) -> u64 {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    text.trim()
        .parse()
        .unwrap_or_else(|e| panic!("parse {path} ({text:?}): {e}"))
}

/// Runs this test binary on the host, outside any sandbox, as a probe for
/// `action` with only `env` in its environment: the baseline of the
/// seccomp rows and the Landlock tests, which apply to the calling
/// process.
pub fn run_probe_host(action: &str, env: &[(&str, &str)]) -> Probe {
    run_probe_host_with(action, env, PROBE_HANG_BOUND)
}

/// A host probe in a process group of its own, whose id is the probe's
/// pid. The probe is reaped only by [`HostProbe::finish`] or on drop, and
/// both kill the whole group first: until the reap the probe, a zombie
/// once it exited, keeps its pid and so the group's id taken, so the kill
/// reaches the probe's descendants and nothing else. A probe whose hang
/// sits in a forked child (the seccomp rows' `in_fork`, Landlock's fork
/// and exec) leaves nothing behind that holds its pipes (#241 review).
struct HostProbe {
    child: std::process::Child,
    reaped: bool,
}

impl HostProbe {
    fn pid(&self) -> i32 {
        i32::try_from(self.child.id()).expect("a pid fits an i32")
    }

    /// Whether the probe has exited, without reaping it.
    fn exited(&self) -> bool {
        // SAFETY: siginfo_t is plain data; all zero is a valid value.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        let id = libc::id_t::try_from(self.pid()).expect("a pid is positive");
        // SAFETY: info is valid storage for the call; the pid is this
        // process's unreaped child.
        let rc = unsafe { libc::waitid(libc::P_PID, id, &mut info, flags) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::Interrupted,
                "waitid on the probe: {e}"
            );
            return false;
        }
        // SAFETY: waitid filled info or left it zero; si_pid reads the
        // child's pid from a SIGCHLD-shaped siginfo, 0 when none changed.
        let pid = unsafe { info.si_pid() };
        pid != 0
    }

    /// Kills the probe's process group and reaps the probe.
    fn finish(&mut self) -> std::process::ExitStatus {
        // SAFETY: killpg takes a group id and a signal number, no pointer.
        // The group is the probe's own, kept by its unreaped pid.
        unsafe { libc::killpg(self.pid(), libc::SIGKILL) };
        // The probe itself too, should it have left the group.
        let _ = self.child.kill();
        let status = self.child.wait().expect("wait for the probe");
        self.reaped = true;
        status
    }
}

impl Drop for HostProbe {
    fn drop(&mut self) {
        if !self.reaped {
            self.finish();
        }
    }
}

/// The command of a host probe for `action` with only `env` in its
/// environment and both output pipes, as [`HostProbe`] runs it: in a
/// process group of its own, so out of reach of a signal to the test
/// binary's group (a terminal's Ctrl-C, `timeout`, `kill -- -pgid`). So it
/// takes SIGKILL as its parent-death signal, which the kernel sends when
/// the thread that spawned it ends, and every probe child that may hang
/// takes one in turn ([`probe::fork_tied`]): a killed test binary leaves
/// no probe tree behind (#241 review). The spawning thread is the test's,
/// which [`HostProbe`] reaps the probe on before it returns, so an honest
/// run never meets the signal.
fn host_probe_command(action: &str, env: &[(&str, &str)]) -> std::process::Command {
    let parent = i32::try_from(std::process::id()).expect("a pid fits an i32");
    let mut command = std::process::Command::new(std::env::current_exe().expect("current_exe"));
    command
        .args(["--exact", "probe", "--nocapture", "--quiet"])
        .env_clear()
        .env(probe::ACTION_VAR, action)
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0);
    let tie = move || {
        // SAFETY: PR_SET_PDEATHSIG takes a signal number and no pointer.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The test binary may have ended between the fork and the prctl,
        // which then has nothing left to fire on.
        // SAFETY: getppid has no preconditions.
        if unsafe { libc::getppid() } != parent {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        Ok(())
    };
    // SAFETY: the hook runs in the forked child before its exec and makes
    // two raw calls, neither of which allocates or takes a lock; the error
    // it may return is built from a number.
    unsafe { command.pre_exec(tie) };
    command
}

/// [`run_probe_host`] with the given bound on the probe's whole run, in its
/// own time as [`wait_own`] (#234).
fn run_probe_host_with(action: &str, env: &[(&str, &str)], bound: Duration) -> Probe {
    run_probe_host_readers(action, env, bound, &Arc::new(()))
}

/// [`run_probe_host_with`] whose pipe readers each hold a clone of
/// `readers` until they end.
fn run_probe_host_readers(
    action: &str,
    env: &[(&str, &str)],
    bound: Duration,
    readers: &Arc<()>,
) -> Probe {
    let _runs = shared();
    let mut child = HostProbe {
        child: host_probe_command(action, env)
            .spawn()
            .expect("run the probe on the host"),
        reaped: false,
    };
    let stdout = drain(
        child.child.stdout.take().expect("the probe's stdout"),
        readers,
    );
    let stderr = drain(
        child.child.stderr.take().expect("the probe's stderr"),
        readers,
    );
    let pid = child.pid();
    let mut delay =
        run_delay::PathDelay::start(run_delay::Tree::Descendants(pid), &[stdout.tid, stderr.tid]);
    // A panic from here on drops the guard, which kills the probe's group
    // and reaps the probe, and so closes the pipes: the readers end.
    judge_own(
        pid,
        bound,
        || {
            delay.sample();
            delay.delay()
        },
        |step| {
            let until = Instant::now() + step;
            loop {
                if child.exited() {
                    return true;
                }
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return false;
                }
                std::thread::sleep(left.min(Duration::from_millis(10)));
            }
        },
    );
    let (stdout, stderr) = (
        drained(&stdout, bound, "stdout"),
        drained(&stderr, bound, "stderr"),
    );
    let status = child.finish();
    parse_probe(Output {
        status: match status.code() {
            Some(code) => ExitStatus::Exited(code),
            None => ExitStatus::Signaled(
                std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(0),
            ),
        },
        stdout,
        stderr,
        denials: Denials::default(),
    })
}

/// The ids `BONELI_SYS_HOST_GAPS` may name: kernel rows of the seccomp
/// policy a host cannot observe, and host features a test needs that a
/// host may lack (ADR-007, D5). `nosys-<name>` names a `NeedsCap` census
/// entry the host kernel lacks ([`is_nosys_gap`]).
pub const KNOWN_GAPS: &[&str] = &[
    "syslog",
    "shmget-hugetlb",
    "hugetlbfs-mount",
    "ioctl-siocgifbr",
    "socket-inet-packet",
    "setsockopt-tcp-ao",
    "setsockopt-tcp-md5",
    "alarm-rtc",
];

/// Whether `id` is `nosys-<name>` for a `NeedsCap` census entry, byte for
/// byte.
pub fn is_nosys_gap(id: &str) -> bool {
    id.strip_prefix("nosys-")
        .and_then(crate::census::entry)
        .is_some_and(|e| matches!(e.verdict, crate::census::Verdict::NeedsCap { .. }))
}

/// Parses a comma-separated gap list; an id outside [`KNOWN_GAPS`] that
/// is not a `nosys-` id of a `NeedsCap` entry is an error naming it.
pub fn parse_gaps(raw: &str) -> Result<std::collections::BTreeSet<String>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| {
            if KNOWN_GAPS.contains(&id) || is_nosys_gap(id) {
                Ok(id.to_string())
            } else {
                Err(format!("BONELI_SYS_HOST_GAPS names an unknown id {id:?}"))
            }
        })
        .collect()
}

/// The ids listed in `BONELI_SYS_HOST_GAPS`; an unknown id fails the test.
pub fn host_gaps() -> std::collections::BTreeSet<String> {
    let raw = std::env::var("BONELI_SYS_HOST_GAPS").unwrap_or_default();
    parse_gaps(&raw).unwrap_or_else(|e| panic!("{e}"))
}

/// The message of a caught panic, or an empty string for a payload that is
/// not text.
fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

/// A tag no other run of a `hang` probe carries: this process and a
/// counter.
fn hang_tag() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{n}", std::process::id())
}

/// Whether a process whose environment holds `var=value` is left, by
/// `/proc/*/environ`; processes that cannot be read are skipped.
fn process_with_env(var: &str, value: &str) -> Option<i32> {
    processes_with_env(var, value).first().copied()
}

/// Every process whose environment holds `var=value`, as
/// [`process_with_env`].
fn processes_with_env(var: &str, value: &str) -> Vec<i32> {
    let want = format!("{var}={value}");
    let entries = std::fs::read_dir("/proc").expect("read /proc");
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid: i32 = entry.file_name().to_str()?.parse().ok()?;
            let environ = std::fs::read(entry.path().join("environ")).ok()?;
            environ
                .split(|b| *b == 0)
                .any(|e| e == want.as_bytes())
                .then_some(pid)
        })
        .collect()
}

/// A short bound for the hang tests below: the test runs to it on purpose.
const SHORT_BOUND: Duration = Duration::from_secs(1);

/// Runs a `hang` probe on the host with [`SHORT_BOUND`] and returns the
/// panic's message and how long the run took.
fn host_hang(tag: &str) -> (String, Duration) {
    host_fails("hang", tag, &Arc::new(()))
}

/// Runs probe `action` on the host with [`SHORT_BOUND`], tagged with `tag`,
/// its pipe readers holding clones of `readers`, and returns the panic's
/// message and how long the run took.
fn host_fails(action: &str, tag: &str, readers: &Arc<()>) -> (String, Duration) {
    let start = Instant::now();
    let caught = std::panic::catch_unwind(|| {
        run_probe_host_readers(action, &[(probe::HANG_TAG_VAR, tag)], SHORT_BOUND, readers)
    });
    let took = start.elapsed();
    match caught {
        Ok(p) => panic!("a hanging probe returned; output:\n{}", p.raw),
        Err(payload) => (panic_text(payload.as_ref()), took),
    }
}

/// Whether `done` holds within `limit`, polled every 10 ms: for a killed
/// process to go and the threads reading its pipes to end, which takes
/// milliseconds unless the host starves them.
fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if done() {
            return true;
        }
        if start.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// How long [`within`] waits for a killed probe's tree and its readers: a
/// hang bound, far below the forked children's [`probe::CHILD_SLEEP_SECS`]
/// would make it pass without the kill.
const GONE_WITHIN: Duration = Duration::from_secs(10);
const _: () = assert!(GONE_WITHIN.as_secs() < probe::CHILD_SLEEP_SECS as u64);

/// Fails unless no process tagged `tag` is left and every reader of the
/// run's pipes ended, within [`GONE_WITHIN`].
fn assert_run_left_nothing(tag: &str, readers: &Arc<()>) {
    let left = || process_with_env(probe::HANG_TAG_VAR, tag);
    assert!(
        within(GONE_WITHIN, || left().is_none()),
        "process {:?} of the failed run is still there after {GONE_WITHIN:?}",
        left()
    );
    assert!(
        within(GONE_WITHIN, || Arc::strong_count(readers) == 1),
        "{} pipe readers still running after {GONE_WITHIN:?}",
        Arc::strong_count(readers) - 1
    );
}

#[test]
fn host_probe_hang_fails_by_assertion() {
    // #234: `Command::output()` waited for the end of the pipes with no
    // bound, so a silent probe held the test until the CI job's timeout.
    let (msg, took) = host_hang(&hang_tag());
    assert!(
        msg.contains("still running after") && msg.contains("of its own time"),
        "not the harness's hang assertion: {msg:?}"
    );
    assert!(
        took < own_wait_ceiling(SHORT_BOUND) + Duration::from_secs(5),
        "the hang took {took:?} to fail"
    );
}

#[test]
fn host_probe_hang_is_killed() {
    // The failed run leaves no probe behind: its guard kills and reaps it.
    let tag = hang_tag();
    let (msg, _) = host_hang(&tag);
    assert!(msg.contains("still running after"), "{msg:?}");
    assert_eq!(
        process_with_env(probe::HANG_TAG_VAR, &tag),
        None,
        "the hanging probe outlived its failed run"
    );
}

#[test]
fn host_probe_forked_hang_is_killed() {
    // #241 review: the hang sits in a child the probe forked and waits for.
    // Killing the probe alone left that child running with both pipes, and
    // both readers blocked for the rest of the test binary. The child now
    // dies with the probe too (`probe::fork_tied`), so the group kill is
    // pinned by the open-pipe test below, whose child is not tied.
    let (tag, readers) = (hang_tag(), Arc::new(()));
    let (msg, took) = host_fails("hang-fork", &tag, &readers);
    assert!(
        msg.contains("still running after") && msg.contains("of its own time"),
        "not the harness's hang assertion: {msg:?}"
    );
    assert!(
        took < own_wait_ceiling(SHORT_BOUND) + Duration::from_secs(5),
        "the hang took {took:?} to fail"
    );
    assert_run_left_nothing(&tag, &readers);
}

#[test]
fn host_probe_dies_with_its_thread() {
    // #241 review: a host probe leads a process group of its own, so a
    // signal to the test binary's group (Ctrl-C, `timeout`) no longer
    // reaches it. Its parent-death signal stands in: here the thread that
    // spawned a `hang-fork` probe ends without reaping it, as a killed test
    // binary's would, and the probe and its forked child must go on their
    // own, long before the child's sleep ends. Neither the guard's group
    // kill nor a reap runs before the checks: the probe stays an unreaped
    // child of this process, so it is seen as exited, not reused.
    let _runs = shared();
    let tag = hang_tag();
    let env = [(probe::HANG_TAG_VAR, tag.as_str())];
    let (spawned, forked) = std::thread::scope(|s| {
        s.spawn(|| {
            let spawned = host_probe_command("hang-fork", &env).spawn();
            // The thread ends once the probe forked its child, so the
            // child's tie is checked too, not only the probe's.
            let forked = spawned.is_ok()
                && within(GONE_WITHIN, || {
                    processes_with_env(probe::HANG_TAG_VAR, &tag).len() >= 2
                });
            (spawned, forked)
        })
        .join()
        .expect("the spawning thread")
    });
    let mut probe = HostProbe {
        child: spawned.expect("run the probe on the host"),
        reaped: false,
    };
    assert!(forked, "the probe forked no child within {GONE_WITHIN:?}");
    assert!(
        within(GONE_WITHIN, || probe.exited()),
        "the probe outlived the thread that spawned it by {GONE_WITHIN:?}"
    );
    let left = || process_with_env(probe::HANG_TAG_VAR, &tag);
    assert!(
        within(GONE_WITHIN, || left().is_none()),
        "process {:?} of the probe is still there {GONE_WITHIN:?} after the probe died",
        left()
    );
    let status = probe.finish();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL),
        "{status:?}"
    );
}

#[test]
fn host_probe_open_pipe_fails_by_assertion() {
    // #241 QA: the probe exits at once and its child keeps the pipes open.
    // The read fails after its bound and the run's guard kills the child;
    // a read without a bound would return only once the child's sleep ends,
    // and the run with it.
    let (tag, readers) = (hang_tag(), Arc::new(()));
    let (msg, took) = host_fails("leave-child", &tag, &readers);
    assert!(
        msg.contains("pipe still open") && msg.contains("after the probe ended"),
        "not the harness's pipe assertion: {msg:?}"
    );
    assert!(
        took < Duration::from_secs(u64::from(probe::CHILD_SLEEP_SECS) / 2),
        "the open pipe took {took:?} to fail"
    );
    assert_run_left_nothing(&tag, &readers);
}

#[test]
fn host_probe_drains_both_pipes() {
    // Four pipes' worth on each stream: a run that read one pipe only after
    // the probe ended would leave it blocked and fail on the bound instead.
    let p = run_probe_host_with("flood", &[], PROBE_HANG_BOUND);
    p.assert_ok();
    let (_, streams) = p
        .raw
        .split_once("--- stdout\n")
        .expect("the raw output has a stdout section");
    let (stdout, stderr) = streams
        .split_once("--- stderr\n")
        .expect("the raw output has a stderr section");
    assert_eq!(
        stdout.bytes().filter(|b| *b == b'x').count(),
        probe::FLOOD_BYTES,
        "stdout"
    );
    assert_eq!(
        stderr.bytes().filter(|b| *b == b'y').count(),
        probe::FLOOD_BYTES,
        "stderr"
    );
}

#[test]
fn host_probe_normal_path_is_unchanged() {
    let p = run_probe_host("ids", &[]);
    p.assert_ok();
    assert_eq!(p.get("uid"), host_ids().0.to_string(), "{}", p.raw);
    assert_eq!(p.get("gid"), host_ids().1.to_string(), "{}", p.raw);
    assert_eq!(p.denials, Denials::default(), "{}", p.raw);
}

#[test]
#[ignore = "host: user namespaces, cgroup v2 delegation, Linux 6.1"]
fn run_in_hang_fails_by_assertion() {
    // #234: `run_in` read the probe's stdout to its end before its bound
    // began, so a silent probe in a sandbox held the test without one.
    let fixture = rootfs::Fixture::new("hang");
    let cg = cgroup::sandbox("hang");
    let start = Instant::now();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_in_with(
            Path::new(rootfs::PROBE),
            &["--exact", "probe", "--nocapture", "--quiet"],
            ids(0, 0),
            &[(probe::ACTION_VAR, "hang")],
            fixture.root(),
            &cg,
            SHORT_BOUND,
        )
    }));
    let took = start.elapsed();
    cg.destroy().expect("destroy the run's cgroup");
    let msg = match caught {
        Ok(out) => panic!("a hanging probe returned: {:?}", out.status),
        Err(payload) => panic_text(payload.as_ref()),
    };
    assert!(
        msg.contains("still running after") && msg.contains("of its own time"),
        "not the harness's hang assertion: {msg:?}"
    );
    assert!(
        took < own_wait_ceiling(SHORT_BOUND) + Duration::from_secs(5),
        "the hang took {took:?} to fail"
    );
}
