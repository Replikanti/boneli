//! A PID namespace's init (#9, ADR-050): `boneli_sys::init` in a probe that
//! is PID 1 of a spawned sandbox.
//!
//! An `Init` exists only in a process of one thread, and libtest runs every
//! test on a thread of its own, so these probes do not run as the `probe`
//! test: [`BEFORE_MAIN`] runs them from the binary's `.init_array`, before
//! `main` and so before libtest has started any thread, when
//! `BONELI_SYS_PROBE` names an `init-` action, and ends the process there.
//! The same environment without the prefix, or none, leaves the process to
//! libtest; `init_refuses_a_second_thread` checks the refusal a libtest
//! probe would get.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};

use boneli_sys::init::{Events, FORWARDED, Init, NotInit, PollFd, Program, poll};
use boneli_sys::seccomp::Row;
use boneli_sys::{Error, ExitStatus};

use crate::support::{ids, probe, run_probe};

/// The prefix of the actions [`BEFORE_MAIN`] runs.
const PREFIX: &str = "init-";

/// How long a probe waits for its children: a hang bound, they end within
/// milliseconds.
const BOUND: Duration = Duration::from_secs(20);

/// Runs an `init-` probe before `main`. glibc calls the functions of
/// `.init_array` with `argc`, `argv` and `envp` after it has set up the
/// environment, which is all this reads.
#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn(i32, *const *const u8, *const *const u8) = before_main;

extern "C" fn before_main(_argc: i32, _argv: *const *const u8, _envp: *const *const u8) {
    let Some(action) = std::env::var_os(probe::ACTION_VAR) else {
        return;
    };
    let Some(action) = action.to_str().and_then(|a| a.strip_prefix(PREFIX)) else {
        return;
    };
    let code = match run(action) {
        Ok(()) => 0,
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "init probe: {why}");
            3
        }
    };
    let _ = std::io::stdout().flush();
    // SAFETY: _exit ends the process at once; nothing is left to run.
    unsafe { libc::_exit(code) }
}

fn put(key: &str, value: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{}{key}={value}", probe::PREFIX);
    let _ = out.flush();
}

fn run(action: &str) -> Result<(), String> {
    match action {
        "orphans" => orphans(),
        "signal-state" => signal_state(),
        "exec-errno" => exec_errno(),
        "refusals" => refusals(),
        "forward" => forward(),
        "threads" => threads(),
        "sigchld" => sigchld(),
        other => Err(format!("unknown init action {other:?}")),
    }
}

fn take() -> Result<Init, String> {
    Init::take(&FORWARDED).map_err(|e| format!("take: {e}"))
}

fn program(path: &str, args: &[&str]) -> Result<Program, String> {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    Program::new(Path::new(path), &args, &[]).map_err(|e| format!("program {path}: {e}"))
}

/// What [`collect`] saw.
#[derive(Default)]
struct Collected {
    ended: Vec<(i32, ExitStatus)>,
    /// `SIGCHLD`s read.
    sigchld: usize,
    /// Other signals read, with their sender.
    other: Vec<(i32, i32)>,
}

/// Waits on the signalfd until `want` children have been reaped, reaping
/// only after a `SIGCHLD` and then until `reap` says `None`: a child that
/// ended while a `SIGCHLD` was pending sends none of its own, so anything
/// less would wait here forever. `on_signal` gets every other signal.
fn collect(
    init: &Init,
    want: usize,
    mut on_signal: impl FnMut(i32, i32) -> Result<(), String>,
) -> Result<Collected, String> {
    let deadline = Instant::now() + BOUND;
    let mut seen = Collected::default();
    while seen.ended.len() < want {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!(
                "{} of {want} children after {BOUND:?}",
                seen.ended.len()
            ));
        }
        let mut fds = [PollFd::new(init.as_fd(), Events::READ)];
        poll(&mut fds, Some(left)).map_err(|e| format!("poll: {e}"))?;
        while let Some(signal) = init
            .next_signal()
            .map_err(|e| format!("next_signal: {e}"))?
        {
            if signal.signo == libc::SIGCHLD {
                seen.sigchld += 1;
                while let Some(ended) = init.reap().map_err(|e| format!("reap: {e}"))? {
                    seen.ended.push(ended);
                }
            } else {
                seen.other.push((signal.signo, signal.sender));
                on_signal(signal.signo, signal.sender)?;
            }
        }
    }
    Ok(seen)
}

/// The processes of this PID namespace other than this one.
fn others() -> Result<usize, String> {
    let entries = std::fs::read_dir("/proc").map_err(|e| format!("list /proc: {e}"))?;
    Ok(entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .filter(|&pid| pid != 1)
        .count())
}

fn codes(ended: &[(i32, ExitStatus)]) -> String {
    let mut codes: Vec<String> = ended.iter().map(|(_, s)| format!("{s:?}")).collect();
    codes.sort();
    codes.join(",")
}

/// 8 children that each fork a grandchild and exit at once; then the 8
/// grandchildren, orphans of this init by then, end together when the
/// pipe they wait on closes.
fn orphans() -> Result<(), String> {
    let init = take()?;
    let mut fds = [0; 2];
    // SAFETY: fds is a valid array of two ints for pipe2 to fill.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(String::from("pipe2"));
    }
    let [read, write] = fds;
    for k in 0..8 {
        // SAFETY: this process has one thread (Init::take checked it).
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(String::from("fork"));
        }
        if pid == 0 {
            // The child allocates nothing: the guard would end it with 97.
            // SAFETY: the child is single-threaded too.
            let grandchild = unsafe { libc::fork() };
            if grandchild == 0 {
                let mut byte = 0u8;
                // SAFETY: write is this process's copy of the pipe's write
                // end; byte is valid storage of one byte.
                unsafe {
                    libc::close(write);
                }
                // SAFETY: as above.
                let _ = unsafe { libc::read(read, (&mut byte as *mut u8).cast(), 1) };
                // SAFETY: _exit ends the grandchild at once.
                unsafe { libc::_exit(100 + k) }
            }
            // SAFETY: _exit ends the child at once.
            unsafe { libc::_exit(if grandchild < 0 { 90 } else { k }) }
        }
    }
    let children = collect(&init, 8, |_, _| Ok(()))?;
    put("children", &codes(&children.ended));
    // SAFETY: write is this process's copy of the pipe's write end.
    unsafe { libc::close(write) };
    let orphans = collect(&init, 8, |_, _| Ok(()))?;
    put("orphans", &codes(&orphans.ended));
    put("orphan_sigchld", &orphans.sigchld.to_string());
    let left = init.reap().map_err(|e| format!("reap: {e}"))?;
    put("reap_after", &format!("{left:?}"));
    put("others", &others()?.to_string());
    // SAFETY: read is this process's copy of the pipe's read end.
    unsafe { libc::close(read) };
    Ok(())
}

/// `cat /proc/self/status` started by the init: what `execve` handed it.
fn signal_state() -> Result<(), String> {
    let own = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    let init = take()?;
    let mine = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    for (key, text) in [("before", &own), ("init", &mine)] {
        for field in ["SigBlk", "SigIgn"] {
            let line = text
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{field}:")))
                .ok_or(format!("no {field}"))?;
            put(&format!("{key}_{field}"), line.trim());
        }
    }
    let pid = init
        .spawn(&program("/bin/cat", &["/proc/self/status"])?)
        .map_err(|e| format!("spawn: {e}"))?;
    let seen = collect(&init, 1, |_, _| Ok(()))?;
    put("pid_matches", &(seen.ended[0].0 == pid).to_string());
    put("status", &format!("{:?}", seen.ended[0].1));
    Ok(())
}

fn exec_errno() -> Result<(), String> {
    let init = take()?;
    std::fs::write("/tmp/not-executable", "#!/bin/sh\n").map_err(|e| e.to_string())?;
    for (key, path) in [
        ("missing", "/nonexistent/program"),
        ("not_executable", "/tmp/not-executable"),
    ] {
        match init.spawn(&program(path, &[])?) {
            Err(Error::Exec { errno }) => put(key, &errno.to_string()),
            other => return Err(format!("{path}: {other:?}")),
        }
    }
    // Each failed child was reaped by `spawn`.
    put(
        "reap_after",
        &format!("{:?}", init.reap().map_err(|e| e.to_string())?),
    );
    put("others", &others()?.to_string());
    Ok(())
}

/// `/bin/true` through `Init::spawn` (`BONELI_INIT_MODE=init`), or through
/// std's `Command` (`command`), the control.
fn refusals() -> Result<(), String> {
    match std::env::var("BONELI_INIT_MODE").as_deref() {
        Ok("init") => {
            let init = take()?;
            init.spawn(&program("/bin/true", &[])?)
                .map_err(|e| format!("spawn: {e}"))?;
            let seen = collect(&init, 1, |_, _| Ok(()))?;
            put("status", &format!("{:?}", seen.ended[0].1));
        }
        Ok("command") => {
            let status = std::process::Command::new("/bin/true")
                .status()
                .map_err(|e| format!("Command: {e}"))?;
            put("status", &format!("{:?}", status.code()));
        }
        other => return Err(format!("BONELI_INIT_MODE {other:?}")),
    }
    Ok(())
}

/// A program that traps SIGTERM and sends SIGTERM to PID 1: the init reads
/// it from its signalfd and hands it on.
fn forward() -> Result<(), String> {
    let init = take()?;
    let script = "trap 'exit 42' TERM; kill -TERM 1; while :; do sleep 0.05; done";
    let pid = init
        .spawn(&program("/bin/sh", &["-c", script])?)
        .map_err(|e| format!("spawn: {e}"))?;
    let seen = collect(&init, 1, |signo, _| {
        init.forward(pid, signo)
            .map_err(|e| format!("forward: {e}"))
    })?;
    let [(signo, sender)] = seen.other[..] else {
        return Err(format!("signals other than SIGCHLD: {:?}", seen.other));
    };
    put("signal", &signo.to_string());
    put("sender_is_program", &(sender == pid).to_string());
    put("status", &format!("{:?}", seen.ended[0].1));
    Ok(())
}

/// `SIGCHLD` at `SIG_IGN` (`BONELI_INIT_MODE=ignored`) or with
/// `SA_NOCLDWAIT` (`nocldwait`) before `Init::take`, as a launcher other
/// than the runtime may leave it: either would let the kernel reap the
/// children before `reap` sees them.
fn sigchld() -> Result<(), String> {
    // SAFETY: an all-zero sigaction is valid storage to fill.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    match std::env::var("BONELI_INIT_MODE").as_deref() {
        Ok("ignored") => action.sa_sigaction = libc::SIG_IGN,
        Ok("nocldwait") => {
            action.sa_sigaction = libc::SIG_DFL;
            action.sa_flags = libc::SA_NOCLDWAIT;
        }
        other => return Err(format!("BONELI_INIT_MODE {other:?}")),
    }
    // SAFETY: action is a valid sigaction; no old action is requested.
    if unsafe { libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) } < 0 {
        return Err(String::from("sigaction(SIGCHLD)"));
    }
    let init = take()?;
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    put("init_SigIgn", &format!("{:016x}", mask(&status, "SigIgn")));
    let pid = init
        .spawn(&program("/bin/true", &[])?)
        .map_err(|e| format!("spawn: {e}"))?;
    let seen = collect(&init, 1, |_, _| Ok(()))?;
    put("pid_matches", &(seen.ended[0].0 == pid).to_string());
    put("status", &format!("{:?}", seen.ended[0].1));
    Ok(())
}

/// PID 1 with a second thread, as a libtest probe is.
fn threads() -> Result<(), String> {
    let _other = std::thread::spawn(|| std::thread::sleep(Duration::from_secs(60)));
    match Init::take(&FORWARDED) {
        Err(Error::NotInit(why)) => put("refused", &format!("{why:?}")),
        other => return Err(format!("{other:?}")),
    }
    Ok(())
}

/// The status mask `field` from `/proc/<pid>/status` text.
fn mask(text: &str, field: &str) -> u64 {
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{field}:")))
        .unwrap_or_else(|| panic!("no {field} in:\n{text}"));
    u64::from_str_radix(line.trim(), 16).unwrap_or_else(|e| panic!("{line}: {e}"))
}

fn bit(signo: i32) -> u64 {
    1 << (signo - 1)
}

/// The 8 children and their 8 orphans are all reaped, the orphans after
/// ending together, so their `SIGCHLD`s coalesce; nothing is left.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_reaps_every_orphan() {
    let p = run_probe("init-orphans", ids(0, 0), &[]);
    p.assert_ok();
    let codes = |range: std::ops::Range<i32>| -> String {
        let mut v: Vec<String> = range
            .map(|c| format!("{:?}", ExitStatus::Exited(c)))
            .collect();
        v.sort();
        v.join(",")
    };
    assert_eq!(p.get("children"), codes(0..8), "{}", p.raw);
    assert_eq!(p.get("orphans"), codes(100..108), "{}", p.raw);
    let sigchld: usize = p.get("orphan_sigchld").parse().expect("a count");
    assert!((1..=8).contains(&sigchld), "{}", p.raw);
    assert_eq!(p.get("reap_after"), "None", "{}", p.raw);
    assert_eq!(p.get("others"), "0", "no zombie is left: {}", p.raw);
    crate::support::report(&format!(
        "init_reaps_every_orphan: 8 orphans reaped after {sigchld} SIGCHLD"
    ));
}

/// The init holds `SIGCHLD` and the forwarded signals blocked and ignores
/// `SIGPIPE`; its program starts with nothing blocked or ignored.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_spawn_resets_the_signal_state() {
    let p = run_probe("init-signal-state", ids(0, 0), &[]);
    p.assert_ok();
    assert_eq!(p.get("before_SigBlk"), format!("{:016x}", 0), "{}", p.raw);
    let blocked = u64::from_str_radix(p.get("init_SigBlk"), 16).expect("hex");
    let want = FORWARDED
        .iter()
        .fold(bit(libc::SIGCHLD), |set, &s| set | bit(s));
    assert_eq!(blocked, want, "{}", p.raw);
    let ignored = u64::from_str_radix(p.get("init_SigIgn"), 16).expect("hex");
    assert_ne!(ignored & bit(libc::SIGPIPE), 0, "{}", p.raw);
    assert_eq!(p.get("pid_matches"), "true", "{}", p.raw);
    assert_eq!(p.get("status"), "Exited(0)", "{}", p.raw);
    // cat's own output: everything after the probe's lines.
    assert_eq!(mask(&p.raw, "SigBlk"), 0, "{}", p.raw);
    assert_eq!(mask(&p.raw, "SigIgn"), 0, "{}", p.raw);
}

#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_spawn_reports_the_exec_errno() {
    let p = run_probe("init-exec-errno", ids(0, 0), &[]);
    p.assert_ok();
    assert_eq!(p.get("missing"), libc::ENOENT.to_string(), "{}", p.raw);
    assert_eq!(
        p.get("not_executable"),
        libc::EACCES.to_string(),
        "{}",
        p.raw
    );
    assert_eq!(p.get("reap_after"), "None", "{}", p.raw);
    assert_eq!(p.get("others"), "0", "{}", p.raw);
}

/// `Init::spawn` forks with `clone`, which the policy allows: no refused
/// call. The control is std's `Command` in the same probe, which glibc
/// starts with `clone3` (refused with ENOSYS and recorded, then `clone`).
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_spawn_adds_no_refused_call() {
    let init = run_probe("init-refusals", ids(0, 0), &[("BONELI_INIT_MODE", "init")]);
    init.assert_ok();
    assert_eq!(init.get("status"), "Exited(0)", "{}", init.raw);
    assert_eq!(init.denials.failed(), None);
    assert!(
        init.denials.entries().is_empty(),
        "refused calls: {:?}",
        init.denials
    );
    let control = run_probe(
        "init-refusals",
        ids(0, 0),
        &[("BONELI_INIT_MODE", "command")],
    );
    control.assert_ok();
    assert_eq!(control.get("status"), "Some(0)", "{}", control.raw);
    let rows: BTreeSet<Row> = control.denials.entries().iter().map(|d| d.row).collect();
    assert_eq!(
        rows,
        BTreeSet::from([Row::Clone3]),
        "the control: {:?}",
        control.denials
    );
}

/// `kill -TERM 1` from the program reaches the init's signalfd, with the
/// program as sender, and the init hands it on: the program's trap ends it.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_forwards_to_the_program() {
    let p = run_probe("init-forward", ids(0, 0), &[]);
    p.assert_ok();
    assert_eq!(p.get("signal"), libc::SIGTERM.to_string(), "{}", p.raw);
    assert_eq!(p.get("sender_is_program"), "true", "{}", p.raw);
    assert_eq!(p.get("status"), "Exited(42)", "{}", p.raw);
}

/// An inherited `SIGCHLD` at `SIG_IGN` or with `SA_NOCLDWAIT` is reset by
/// `Init::take`: the program's exit still reaches the signalfd and `reap`.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_takes_sigchld_back_from_an_inherited_disposition() {
    for mode in ["ignored", "nocldwait"] {
        let p = run_probe("init-sigchld", ids(0, 0), &[("BONELI_INIT_MODE", mode)]);
        p.assert_ok();
        let ignored = u64::from_str_radix(p.get("init_SigIgn"), 16).expect("hex");
        assert_eq!(ignored & bit(libc::SIGCHLD), 0, "{mode}: {}", p.raw);
        assert_eq!(p.get("pid_matches"), "true", "{mode}: {}", p.raw);
        assert_eq!(p.get("status"), "Exited(0)", "{mode}: {}", p.raw);
    }
}

/// A PID 1 with a second thread, which a libtest probe always has, is
/// refused: a signal its other thread does not block would bypass the
/// signalfd.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn init_refuses_a_second_thread() {
    let p = run_probe("init-threads", ids(0, 0), &[]);
    p.assert_ok();
    assert_eq!(
        p.get("refused"),
        format!("{:?}", NotInit::Threads),
        "{}",
        p.raw
    );
}

/// Without the prefix the probe is libtest's: an unknown action of the
/// plain probe exits 1, so `BEFORE_MAIN` left it alone.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn other_probes_reach_libtest() {
    let p = run_probe("no-such-action", ids(0, 0), &[]);
    assert_eq!(p.status, ExitStatus::Exited(1), "{}", p.raw);
    let unknown = run_probe("init-no-such-action", ids(0, 0), &[]);
    assert_eq!(unknown.status, ExitStatus::Exited(3), "{}", unknown.raw);
}
