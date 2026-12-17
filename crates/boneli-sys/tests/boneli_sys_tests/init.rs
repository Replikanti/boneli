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
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use boneli_sys::init::{Events, FORWARDED, Init, NotInit, PollFd, Program, poll, set_not_dumpable};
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
        "output" => output(),
        "peek" => peek(),
        "dumpable" => dumpable(),
        "observe" => observe(),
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

/// A copy of `fd` at 3 or above, close-on-exec, outside `OwnedFd`: the
/// probes below put it back on a standard number by hand.
fn dup_high(fd: RawFd) -> Result<RawFd, String> {
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a lowest number.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(format!("dup {fd}: {}", std::io::Error::last_os_error()));
    }
    Ok(copy)
}

/// `dup3(from, to, flags)`.
fn dup_onto(from: RawFd, to: RawFd, flags: i32) -> Result<(), String> {
    // SAFETY: dup3 takes plain integers.
    if unsafe { libc::dup3(from, to, flags) } < 0 {
        return Err(format!(
            "dup3 {from} {to}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The `/proc` link text of a socket: `socket:[<inode>]`.
fn socket_link(fd: BorrowedFd<'_>) -> Result<String, String> {
    // SAFETY: an all-zero stat is valid storage for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: st is valid storage; fd is open.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(format!("fstat: {}", std::io::Error::last_os_error()));
    }
    Ok(format!("socket:[{}]", st.st_ino))
}

/// What a socket end held until its end of stream, and whether that end
/// came within [`BOUND`]. It never comes while another copy of the peer
/// end is open, which is how the probes see a copy kept by the parent.
fn drain(sock: &UnixStream) -> Result<(Vec<u8>, bool), String> {
    sock.set_nonblocking(true)
        .map_err(|e| format!("nonblocking: {e}"))?;
    let deadline = Instant::now() + BOUND;
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match (&*sock).read(&mut buf) {
            Ok(0) => return Ok((bytes, true)),
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok((bytes, false));
                }
                let mut fds = [PollFd::new(sock.as_fd(), Events::READ)];
                poll(&mut fds, Some(left)).map_err(|e| format!("poll: {e}"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("read: {e}")),
        }
    }
}

/// Bytes as one line: `\n` shown as `|`.
fn line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('\n', "|")
}

/// A socketpair: (ours, the program's).
type Pair = (UnixStream, UnixStream);

/// Two socketpairs, one per stream.
fn output_pairs() -> Result<(Pair, Pair), String> {
    let out = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let err = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    Ok((out, err))
}

/// The script whose output the `output` probes compare: its own fds 1 and
/// 2 as `/proc` shows them, and the list of its descriptors.
///
/// `ls` reads the table of the shell (`$$`), so the shell must hold
/// nothing of its own meanwhile (#334):
///
/// - No pipeline, substitution or glob: the shell holds its end of the
///   pipe, or the directory it globs, as descriptor 3 for a moment, and a
///   listing taken then shows it.
/// - `ls` is not the last command: a shell may exec that one instead of
///   forking, and `$$` is then `ls` with the directory it reads.
const SHOW_OUTPUT: &str = "printf 'out\\n'; readlink /proc/$$/fd/1; \
     ls -1 /proc/$$/fd; printf 'err\\n' >&2; readlink /proc/$$/fd/2 >&2";

/// `Program::with_output` through `Init::spawn` (ADR-062): by
/// `BONELI_INIT_MODE`, `handed` (sockets above 2, stdout's not
/// close-on-exec, a failed exec, a second spawn), `own-number` and `swapped` (the given descriptors already on 1
/// and 2, or crossed), and `report-low` (1 and 2 closed, so the spawn's
/// own report pipe gets those numbers).
fn output() -> Result<(), String> {
    let init = take()?;
    match std::env::var("BONELI_INIT_MODE").as_deref() {
        Ok("handed") => output_handed(&init),
        Ok("own-number") => output_on_low_numbers(&init, false),
        Ok("swapped") => output_on_low_numbers(&init, true),
        Ok("report-low") => output_report_low(&init),
        other => Err(format!("BONELI_INIT_MODE {other:?}")),
    }
}

fn output_handed(init: &Init) -> Result<(), String> {
    let ((out, theirs_out), (err, theirs_err)) = output_pairs()?;
    // Not close-on-exec: the program must still hold it on 1 only.
    // SAFETY: F_SETFD on a descriptor this probe owns.
    if unsafe { libc::fcntl(theirs_out.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
        return Err(String::from("F_SETFD"));
    }
    put("given_out", &socket_link(theirs_out.as_fd())?);
    put("given_err", &socket_link(theirs_err.as_fd())?);
    let shown = program("/bin/sh", &["-c", SHOW_OUTPUT])?
        .with_output(OwnedFd::from(theirs_out), OwnedFd::from(theirs_err));
    init.spawn(&shown).map_err(|e| format!("spawn: {e}"))?;
    let seen = collect(init, 1, |_, _| Ok(()))?;
    put("status", &format!("{:?}", seen.ended[0].1));
    let (stdout, out_eof) = drain(&out)?;
    let (stderr, err_eof) = drain(&err)?;
    put("stdout", &line(&stdout));
    put("stderr", &line(&stderr));
    put("eof", &format!("{out_eof},{err_eof}"));
    // A second spawn of the same program: its output is gone, refused
    // before any fork.
    match init.spawn(&shown) {
        Err(Error::OutputSpent) => put("second", "OutputSpent"),
        other => return Err(format!("second spawn: {other:?}")),
    }
    // A failed exec: the parent's copies are closed on that path too.
    let ((out, theirs_out), (err, theirs_err)) = output_pairs()?;
    let missing = program("/nonexistent/program", &[])?
        .with_output(OwnedFd::from(theirs_out), OwnedFd::from(theirs_err));
    match init.spawn(&missing) {
        Err(Error::Exec { errno }) => put("missing_errno", &errno.to_string()),
        other => return Err(format!("missing: {other:?}")),
    }
    let (stdout, out_eof) = drain(&out)?;
    let (stderr, err_eof) = drain(&err)?;
    put("missing_bytes", &(stdout.len() + stderr.len()).to_string());
    put("missing_eof", &format!("{out_eof},{err_eof}"));
    put("others", &others()?.to_string());
    Ok(())
}

/// The program's sockets placed on 1 and 2 of this process (crossed when
/// `swapped`), close-on-exec as `OwnedFd`s from std are; this process's
/// own 1 and 2 are kept aside and put back after the spawn.
fn output_on_low_numbers(init: &Init, swapped: bool) -> Result<(), String> {
    let ((out, theirs_out), (err, theirs_err)) = output_pairs()?;
    let given_out = socket_link(theirs_out.as_fd())?;
    let given_err = socket_link(theirs_err.as_fd())?;
    let (out_at, err_at) = if swapped { (2, 1) } else { (1, 2) };
    let shown = program("/bin/sh", &["-c", SHOW_OUTPUT])?;
    let saved_out = dup_high(1)?;
    let saved_err = dup_high(2)?;
    dup_onto(theirs_out.as_raw_fd(), out_at, libc::O_CLOEXEC)?;
    dup_onto(theirs_err.as_raw_fd(), err_at, libc::O_CLOEXEC)?;
    drop((theirs_out, theirs_err));
    // SAFETY: the number was just made a copy of the socket, and nothing
    // else in this process owns it until it is put back.
    let stdout_fd = unsafe { OwnedFd::from_raw_fd(out_at) };
    // SAFETY: as above.
    let stderr_fd = unsafe { OwnedFd::from_raw_fd(err_at) };
    let spawned = init.spawn(&shown.with_output(stdout_fd, stderr_fd));
    // The spawn closed 1 and 2 here; this process's own come back.
    dup_onto(saved_out, 1, 0)?;
    dup_onto(saved_err, 2, 0)?;
    // SAFETY: the saved copies are this probe's and used no more.
    unsafe {
        libc::close(saved_out);
    }
    // SAFETY: as above.
    unsafe {
        libc::close(saved_err);
    }
    spawned.map_err(|e| format!("spawn: {e}"))?;
    put("given_out", &given_out);
    put("given_err", &given_err);
    let seen = collect(init, 1, |_, _| Ok(()))?;
    put("status", &format!("{:?}", seen.ended[0].1));
    let (stdout, out_eof) = drain(&out)?;
    let (stderr, err_eof) = drain(&err)?;
    put("stdout", &line(&stdout));
    put("stderr", &line(&stderr));
    put("eof", &format!("{out_eof},{err_eof}"));
    Ok(())
}

/// 1 and 2 closed while the given sockets sit above 2: the spawn's report
/// pipe then takes 1 and 2 (read end first), which the child's placement
/// must not overwrite. A missing program, then a real one.
fn output_report_low(init: &Init) -> Result<(), String> {
    let ((out_a, theirs_out_a), (err_a, theirs_err_a)) = output_pairs()?;
    let ((out_b, theirs_out_b), (err_b, theirs_err_b)) = output_pairs()?;
    let missing = program("/nonexistent/program", &[])?
        .with_output(OwnedFd::from(theirs_out_a), OwnedFd::from(theirs_err_a));
    let real = program("/bin/sh", &["-c", "printf out; printf err >&2"])?
        .with_output(OwnedFd::from(theirs_out_b), OwnedFd::from(theirs_err_b));
    let saved_out = dup_high(1)?;
    let saved_err = dup_high(2)?;
    // SAFETY: closing this process's own 1 and 2; the saved copies keep
    // what they were.
    unsafe {
        libc::close(1);
    }
    // SAFETY: as above.
    unsafe {
        libc::close(2);
    }
    let first = init.spawn(&missing);
    let second = init.spawn(&real);
    dup_onto(saved_out, 1, 0)?;
    dup_onto(saved_err, 2, 0)?;
    // SAFETY: the saved copies are this probe's and used no more.
    unsafe {
        libc::close(saved_out);
    }
    // SAFETY: as above.
    unsafe {
        libc::close(saved_err);
    }
    match first {
        Err(Error::Exec { errno }) => put("missing_errno", &errno.to_string()),
        other => return Err(format!("missing: {other:?}")),
    }
    second.map_err(|e| format!("spawn: {e}"))?;
    let seen = collect(init, 1, |_, _| Ok(()))?;
    put("status", &format!("{:?}", seen.ended[0].1));
    let (a_out, _) = drain(&out_a)?;
    let (a_err, _) = drain(&err_a)?;
    put("missing_bytes", &(a_out.len() + a_err.len()).to_string());
    let (b_out, _) = drain(&out_b)?;
    let (b_err, _) = drain(&err_b)?;
    put("stdout", &line(&b_out));
    put("stderr", &line(&b_err));
    Ok(())
}

/// The state letter of `/proc/<pid>/stat`, or `gone`.
fn proc_state(pid: i32) -> String {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // The state follows the command name's closing parenthesis.
        Ok(stat) => stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.split(' ').next())
            .unwrap_or("?")
            .to_string(),
        Err(_) => String::from("gone"),
    }
}

/// `Init::peek` names an ended child without reaping it, and only an
/// ended one; `Init::reap_pid` then reaps it.
fn peek() -> Result<(), String> {
    let init = take()?;
    put(
        "no_child",
        &format!("{:?}", init.peek().map_err(|e| e.to_string())?),
    );
    let sleeper = init
        .spawn(&program("/bin/sh", &["-c", "exec sleep 60"])?)
        .map_err(|e| format!("spawn: {e}"))?;
    let pid = init
        .spawn(&program("/bin/sh", &["-c", "exit 3"])?)
        .map_err(|e| format!("spawn: {e}"))?;
    let deadline = Instant::now() + BOUND;
    let first = loop {
        if let Some(found) = init.peek().map_err(|e| format!("peek: {e}"))? {
            break found;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no ended child after {BOUND:?}"));
        }
        let mut fds = [PollFd::new(init.as_fd(), Events::READ)];
        poll(&mut fds, Some(left)).map_err(|e| format!("poll: {e}"))?;
        while init
            .next_signal()
            .map_err(|e| format!("next_signal: {e}"))?
            .is_some()
        {}
    };
    put("first_is_ended", &(first == pid).to_string());
    put("state", &proc_state(pid));
    let again = init.peek().map_err(|e| format!("peek: {e}"))?;
    put("again_is_ended", &(again == Some(pid)).to_string());
    let status = init.reap_pid(pid).map_err(|e| format!("reap_pid: {e}"))?;
    put("status", &format!("{status:?}"));
    put("state_after", &proc_state(pid));
    put(
        "running_only",
        &format!("{:?}", init.peek().map_err(|e| e.to_string())?),
    );
    init.forward(sleeper, libc::SIGKILL)
        .map_err(|e| format!("kill: {e}"))?;
    let killed = init
        .reap_pid(sleeper)
        .map_err(|e| format!("reap_pid: {e}"))?;
    put("sleeper", &format!("{killed:?}"));
    put(
        "none_left",
        &format!("{:?}", init.peek().map_err(|e| e.to_string())?),
    );
    Ok(())
}

/// `prctl(PR_GET_DUMPABLE)`.
fn dumpable_flag() -> String {
    // SAFETY: PR_GET_DUMPABLE takes no further argument.
    let flag = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    flag.to_string()
}

/// The observer `observe` of PID 1, started by the init, before and after
/// `set_not_dumpable`.
fn dumpable() -> Result<(), String> {
    let init = take()?;
    put("flag_before", &dumpable_flag());
    observe_from(&init, "visible")?;
    set_not_dumpable().map_err(|e| format!("set_not_dumpable: {e}"))?;
    put("flag_after", &dumpable_flag());
    observe_from(&init, "hidden")?;
    Ok(())
}

fn observe_from(init: &Init, tag: &str) -> Result<(), String> {
    let env = [
        (
            OsString::from(probe::ACTION_VAR),
            OsString::from("init-observe"),
        ),
        (OsString::from("BONELI_OBSERVE_TAG"), OsString::from(tag)),
    ];
    let observer = Program::new(Path::new(crate::support::rootfs::PROBE), &[], &env)
        .map_err(|e| format!("observer: {e}"))?;
    init.spawn(&observer)
        .map_err(|e| format!("spawn observer: {e}"))?;
    let seen = collect(init, 1, |_, _| Ok(()))?;
    put(&format!("{tag}_exit"), &format!("{:?}", seen.ended[0].1));
    Ok(())
}

/// `ok`, or the errno of `e`.
fn outcome<T>(result: std::io::Result<T>) -> String {
    match result {
        Ok(_) => String::from("ok"),
        Err(e) => e.raw_os_error().map_or(e.to_string(), |n| n.to_string()),
    }
}

/// A process of the same uid as PID 1, without capabilities: what it can
/// reach of PID 1 through `/proc`. Writes nothing to PID 1's descriptors
/// and reads nothing from them; an open is enough.
fn observe() -> Result<(), String> {
    let tag = std::env::var("BONELI_OBSERVE_TAG").map_err(|e| format!("tag: {e}"))?;
    let own = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    put(
        &format!("{tag}_cap_eff"),
        &format!("{:x}", mask(&own, "CapEff")),
    );
    let open = |write: bool| {
        std::fs::OpenOptions::new()
            .read(!write)
            .write(write)
            .custom_flags(libc::O_NONBLOCK)
            .open("/proc/1/fd/1")
    };
    for (key, result) in [
        ("fd1_link", outcome(std::fs::read_link("/proc/1/fd/1"))),
        ("fd1_read", outcome(open(false))),
        ("fd1_write", outcome(open(true))),
        ("environ", outcome(std::fs::read("/proc/1/environ"))),
        ("maps", outcome(std::fs::read("/proc/1/maps"))),
        ("cmdline", outcome(std::fs::read("/proc/1/cmdline"))),
        ("status", outcome(std::fs::read("/proc/1/status"))),
    ] {
        put(&format!("{tag}_{key}"), &result);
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

/// The two rules of [`SHOW_OUTPUT`]. A run does not always show a broken
/// one: a pipeline shows only when the shell is slow between two forks, and
/// `ls` as the last command only when the shell execs it (bash does, dash
/// does not). So this reads the script instead of running it.
#[test]
fn show_output_script_forks_no_pipe() {
    for construct in ["|", "$(", "`", "<(", ">(", "*"] {
        assert!(
            !SHOW_OUTPUT.contains(construct),
            "{construct:?} gives the shell a descriptor of its own: {SHOW_OUTPUT}"
        );
    }
    let last = SHOW_OUTPUT
        .split([';', '\n'])
        .map(str::trim)
        .rfind(|command| !command.is_empty())
        .expect("a command");
    assert!(
        !last.split_whitespace().any(|word| word == "ls"),
        "the shell may exec its last command, and $$ is then ls: {last}"
    );
}

/// The output `SHOW_OUTPUT` must print on the given sockets: each stream
/// carries its own link, and the program holds 0, 1 and 2 only. The list
/// is compared whole: a descriptor `spawn` leaked would be one more line.
fn assert_shown_output(p: &crate::support::Probe) {
    assert_eq!(p.get("status"), "Exited(0)", "{}", p.raw);
    assert_eq!(
        p.get("stdout"),
        format!("out|{}|0|1|2|", p.get("given_out")),
        "{}",
        p.raw
    );
    assert_eq!(
        p.get("stderr"),
        format!("err|{}|", p.get("given_err")),
        "{}",
        p.raw
    );
    assert_eq!(
        p.get("eof"),
        "true,true",
        "the parent kept no copy: {}",
        p.raw
    );
}

/// `with_output` puts the sockets on the program's 1 and 2, and `spawn`
/// closes this process's copies on success and on a failed exec: the
/// ends this process keeps then reach their end of stream. A second spawn
/// of the same program is refused without a fork (ADR-062).
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn spawn_hands_the_output_and_keeps_no_copy() {
    let p = run_probe("init-output", ids(0, 0), &[("BONELI_INIT_MODE", "handed")]);
    p.assert_ok();
    assert_shown_output(&p);
    assert_eq!(p.get("second"), "OutputSpent", "{}", p.raw);
    assert_eq!(
        p.get("missing_errno"),
        libc::ENOENT.to_string(),
        "{}",
        p.raw
    );
    assert_eq!(p.get("missing_bytes"), "0", "{}", p.raw);
    assert_eq!(p.get("missing_eof"), "true,true", "{}", p.raw);
    assert_eq!(p.get("others"), "0", "{}", p.raw);
}

/// Given descriptors that already sit on 1 and 2, close-on-exec: the
/// program still gets them (the flag is cleared, `dup2(n, n)` would not),
/// also when they are crossed (stdout on 2, stderr on 1).
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn spawn_output_on_its_own_number() {
    for mode in ["own-number", "swapped"] {
        let p = run_probe("init-output", ids(0, 0), &[("BONELI_INIT_MODE", mode)]);
        p.assert_ok();
        assert_shown_output(&p);
    }
}

/// With this process's 1 and 2 closed, the spawn's report pipe takes
/// those numbers; the child moves it before it places the output, so a
/// failed exec is still reported, and nothing of the report reaches the
/// program's stderr.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn spawn_output_moves_the_report() {
    let p = run_probe(
        "init-output",
        ids(0, 0),
        &[("BONELI_INIT_MODE", "report-low")],
    );
    p.assert_ok();
    assert_eq!(
        p.get("missing_errno"),
        libc::ENOENT.to_string(),
        "{}",
        p.raw
    );
    assert_eq!(p.get("missing_bytes"), "0", "{}", p.raw);
    assert_eq!(p.get("status"), "Exited(0)", "{}", p.raw);
    assert_eq!(p.get("stdout"), "out", "{}", p.raw);
    assert_eq!(p.get("stderr"), "err", "{}", p.raw);
}

/// `peek` names the ended child, leaves it a zombie and names it again;
/// a running child is never named; `reap_pid` reaps the one named.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn peek_leaves_the_child_unreaped() {
    let p = run_probe("init-peek", ids(0, 0), &[]);
    p.assert_ok();
    assert_eq!(p.get("no_child"), "None", "{}", p.raw);
    assert_eq!(p.get("first_is_ended"), "true", "{}", p.raw);
    assert_eq!(p.get("state"), "Z", "still a zombie: {}", p.raw);
    assert_eq!(p.get("again_is_ended"), "true", "{}", p.raw);
    assert_eq!(p.get("status"), "Exited(3)", "{}", p.raw);
    assert_eq!(p.get("state_after"), "gone", "{}", p.raw);
    assert_eq!(p.get("running_only"), "None", "{}", p.raw);
    assert_eq!(
        p.get("sleeper"),
        format!("{:?}", ExitStatus::Signaled(libc::SIGKILL)),
        "{}",
        p.raw
    );
    assert_eq!(p.get("none_left"), "None", "{}", p.raw);
}

/// M2 of ADR-062 in the sandbox: a process of the same uid without
/// capabilities reopens PID 1's fd 1 and reads its `environ` and `maps`
/// while PID 1 is dumpable, and gets EACCES for all of them once it is
/// not; `cmdline` and `status` stay readable.
#[test]
#[ignore = "host: unprivileged user namespaces"]
fn not_dumpable_hides_fds_and_environ() {
    let p = run_probe("init-dumpable", ids(0, 0), &[]);
    p.assert_ok();
    assert_eq!(p.get("flag_before"), "1", "{}", p.raw);
    assert_eq!(p.get("flag_after"), "0", "{}", p.raw);
    let eacces = libc::EACCES.to_string();
    for tag in ["visible", "hidden"] {
        assert_eq!(p.get(&format!("{tag}_exit")), "Exited(0)", "{}", p.raw);
        assert_eq!(p.get(&format!("{tag}_cap_eff")), "0", "{}", p.raw);
        for key in ["cmdline", "status"] {
            assert_eq!(
                p.get(&format!("{tag}_{key}")),
                "ok",
                "{tag} {key}: {}",
                p.raw
            );
        }
    }
    for key in ["fd1_link", "fd1_read", "fd1_write", "environ", "maps"] {
        assert_eq!(
            p.get(&format!("visible_{key}")),
            "ok",
            "control {key}: {}",
            p.raw
        );
        assert_eq!(p.get(&format!("hidden_{key}")), eacces, "{key}: {}", p.raw);
    }
}
