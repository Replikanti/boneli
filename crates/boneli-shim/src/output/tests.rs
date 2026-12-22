//! The output relay on real sockets and pipes, driven by [`Relay::step`]
//! on the test's thread with no forward, while helper threads play the
//! program's writers and the runner's readers. The "program" is this test
//! process: every thread of it writes with its pid. Time only bounds a
//! hang.

use super::*;
use crate::relay::Relay;
use std::io::Read;
use std::panic;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

/// A hang bound: no test here needs more than a fraction of it.
const HANG: Duration = Duration::from_secs(60);

/// One poll's wait in the loops below.
const TICK: Duration = Duration::from_millis(20);

/// Keeps this binary's forks out of a test that needs its descriptors to
/// be the last copies: a child between `fork` and `exec` holds a copy of
/// every descriptor of the process, the other tests' included (#409).
static FORKS: Mutex<()> = Mutex::new(());

/// Holds [`FORKS`]; a test that panicked while holding it does not fail
/// the others.
fn quiet() -> MutexGuard<'static, ()> {
    FORKS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts `/bin/sh -c script` with `stdout` as its standard output, under
/// [`FORKS`]: `spawn` returns only after the child's `exec`, which closes
/// its copies of the process's descriptors (all close-on-exec). The one
/// `Command` of these tests (`unit_tests_fork_only_through_spawn_sh`).
fn spawn_sh(script: &str, stdout: OwnedFd) -> Child {
    let _quiet = quiet();
    Command::new("/bin/sh")
        .args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .spawn()
        .expect("spawn sh")
}

/// Reads `pipe` to its end on a thread of its own.
fn reader(mut pipe: io::PipeReader) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        pipe.read_to_end(&mut all).expect("read the runner's pipe");
        all
    })
}

/// A relay of this process's output into two pipes: the relay, the
/// program's two ends and the two readers.
struct Rig {
    relay: Relay,
    out: Option<UnixStream>,
    err: Option<UnixStream>,
    got_out: JoinHandle<Vec<u8>>,
    got_err: JoinHandle<Vec<u8>>,
}

fn pid() -> i32 {
    i32::try_from(std::process::id()).expect("a pid")
}

/// A relay into `stdout` and `stderr`, for this process as the program.
fn relay_into(stdout: OwnedFd, stderr: OwnedFd) -> (Relay, UnixStream, UnixStream) {
    let (prepared, out, err) = prepare(stdout, stderr).expect("prepare");
    let mut relay = Relay::new(vec![]).expect("a relay");
    relay.set_output(prepared.started(pid()));
    (relay, UnixStream::from(out), UnixStream::from(err))
}

fn rig() -> Rig {
    let (out_r, out_w) = io::pipe().expect("a pipe");
    let (err_r, err_w) = io::pipe().expect("a pipe");
    let (relay, out, err) = relay_into(out_w.into(), err_w.into());
    Rig {
        relay,
        out: Some(out),
        err: Some(err),
        got_out: reader(out_r),
        got_err: reader(err_r),
    }
}

fn output(relay: &mut Relay) -> &mut Output {
    relay.output_mut().expect("the output is relayed")
}

/// Steps until `done`, failing after [`HANG`] or at a foreign write.
fn until(relay: &mut Relay, what: &str, mut done: impl FnMut(&mut Relay) -> bool) {
    let deadline = Instant::now() + HANG;
    while !done(relay) {
        assert!(Instant::now() < deadline, "{what}: not within {HANG:?}");
        let stepped = relay.step(None, Some(TICK)).expect("step");
        assert_eq!(stepped.foreign, None, "{what}");
    }
}

/// Steps until a foreign write, failing after [`HANG`].
fn until_foreign(relay: &mut Relay) -> Foreign {
    let deadline = Instant::now() + HANG;
    loop {
        assert!(
            Instant::now() < deadline,
            "no foreign write within {HANG:?}"
        );
        if let Some(foreign) = relay.step(None, Some(TICK)).expect("step").foreign {
            return foreign;
        }
    }
}

/// A deterministic byte pattern, different per seed.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|k| (k as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect()
}

/// Writes `bytes` in pieces of 1 to 9,000 bytes from a thread of this
/// process, then closes the end.
fn writer(mut end: UnixStream, bytes: Vec<u8>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut at = 0;
        let mut size = 1;
        while at < bytes.len() {
            let n = size.min(bytes.len() - at);
            end.write_all(&bytes[at..at + n]).expect("write");
            at += n;
            size = size * 7 % 9_001 + 1;
        }
    })
}

#[test]
fn output_carries_every_byte() {
    let mut rig = rig();
    let mut want_out: Vec<u8> = (0..=255).collect();
    want_out.extend(pattern((1 << 20) + 1, 0x5a));
    let mut want_err: Vec<u8> = (0..=255).rev().collect();
    want_err.extend(pattern((1 << 20) + 1, 0xa5));
    // Two threads of the program, one per stream: each read carries this
    // process's pid, so none is foreign.
    let a = writer(rig.out.take().expect("stdout"), want_out.clone());
    let b = writer(rig.err.take().expect("stderr"), want_err.clone());
    until(&mut rig.relay, "both streams relayed", |r| output(r).done());
    a.join().expect("the stdout writer");
    b.join().expect("the stderr writer");
    drop(rig.relay);
    assert!(
        rig.got_out.join().expect("stdout") == want_out,
        "stdout differs"
    );
    assert!(
        rig.got_err.join().expect("stderr") == want_err,
        "stderr differs"
    );
}

#[test]
fn output_refuses_a_foreign_writer() {
    let mut rig = rig();
    let mut out = rig.out.take().expect("stdout");
    out.write_all(b"mine-").expect("write");
    rig.err
        .as_mut()
        .expect("stderr")
        .write_all(b"err-before\n")
        .expect("write");
    // A child that inherited the program's stdout: its bytes name its pid.
    let child_end = out.try_clone().expect("a copy for the child");
    let mut child = spawn_sh("printf FORGED", OwnedFd::from(child_end));
    let child_pid = i32::try_from(child.id()).expect("a pid");
    assert!(child.wait().expect("wait").success());
    let foreign = until_foreign(&mut rig.relay);
    assert_eq!(
        foreign,
        Foreign {
            bytes: 6,
            sender: Some(child_pid)
        }
    );
    assert_eq!(
        foreign.to_string(),
        format!("6 bytes on standard output from pid {child_pid}, not the program")
    );
    // The program's bytes before it are written out, and the stderr
    // queued now is relayed; the forged bytes never are.
    output(&mut rig.relay).settle().expect("settle");
    drop(rig.relay);
    drop(out);
    drop(rig.err);
    assert_eq!(rig.got_out.join().expect("stdout"), b"mine-");
    assert_eq!(rig.got_err.join().expect("stderr"), b"err-before\n");
    // A read that names no writer is foreign too.
    let unnamed = Foreign {
        bytes: 3,
        sender: None,
    };
    assert!(
        unnamed
            .to_string()
            .starts_with("3 bytes on standard output from a writer")
    );
}

#[test]
fn output_mirrors_a_closed_reader() {
    closed_reader_body();
}

/// The runner closes the program's stdout pipe: the program's next write
/// must fail at once.
fn closed_reader_body() {
    // A child of another test, between its fork and its exec, holds a
    // copy of the pipe's read end and of the shim's end of the program's
    // socket: the late write below would then succeed. No fork while this
    // runs (#409).
    let _quiet = quiet();
    let (out_r, out_w) = io::pipe().expect("a pipe");
    let (err_r, err_w) = io::pipe().expect("a pipe");
    let (mut relay, mut out, mut err) = relay_into(out_w.into(), err_w.into());
    let got_err = reader(err_r);
    // The runner closes its stdout: the next relayed write fails, and the
    // shim closes its end, so the program's next write fails as on the
    // pipe.
    drop(out_r);
    // A fork from outside this binary's tests could still hold a copy of
    // the read end, so the program writes on until the relay has met the
    // closed pipe.
    until(&mut relay, "stdout closed", |r| {
        let open = output(r).open(Which::Stdout);
        if open {
            let _ = out.write(b"x");
        }
        !open
    });
    let late = out.write(b"y").expect_err("the program's next write");
    assert_eq!(late.kind(), io::ErrorKind::BrokenPipe, "{late}");
    // Stderr flows on.
    err.write_all(b"still here\n").expect("write");
    drop(err);
    until(&mut relay, "stderr relayed", |r| output(r).done());
    drop(relay);
    assert_eq!(got_err.join().expect("stderr"), b"still here\n");
}

/// Sets the flag when dropped, also when the test panics.
struct Stop(Arc<AtomicBool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The cause of #409, forced: four threads fork and exec in a loop while
/// the closed-reader test runs 300 times. Without [`FORKS`] a fork lands
/// inside a round and holds the shim's end, and the late write succeeds.
#[test]
fn closed_reader_survives_sibling_forks() {
    // A test that panicked while holding the lock leaves it poisoned; the
    // rounds below still take it.
    let failed = panic::catch_unwind(|| {
        let _quiet = quiet();
        panic!("a test fails while it holds the lock");
    });
    assert!(failed.is_err());
    assert!(FORKS.is_poisoned(), "the lock is poisoned");
    let stop = Stop(Arc::new(AtomicBool::new(false)));
    let forks: Vec<JoinHandle<()>> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop.0);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let null = File::options()
                        .write(true)
                        .open("/dev/null")
                        .expect("open /dev/null");
                    let mut child = spawn_sh("true", OwnedFd::from(null));
                    assert!(child.wait().expect("wait").success());
                }
            })
        })
        .collect();
    for _ in 0..300 {
        closed_reader_body();
    }
    drop(stop);
    for fork in forks {
        fork.join().expect("a forking thread");
    }
}

/// Every `Command` of the crate's unit tests goes through [`spawn_sh`], so
/// no fork escapes [`FORKS`]. Counts the constructor call (the needle
/// below) in every `.rs` file under `src/`.
#[test]
fn unit_tests_fork_only_through_spawn_sh() {
    fn walk(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read a source folder") {
            let path = entry.expect("a folder entry").path();
            if path.is_dir() {
                walk(&path, files);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    // Built from two pieces, so this test's own text holds no needle.
    let needle = ["Command", "::new("].concat();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read a source file");
        for (at, _) in text.match_indices(&needle) {
            found.push((file.clone(), at, text.clone()));
        }
    }
    assert_eq!(
        found.len(),
        1,
        "`{needle}` outside spawn_sh: {:?}",
        found.iter().map(|(f, at, _)| (f, at)).collect::<Vec<_>>()
    );
    let (file, at, text) = &found[0];
    assert!(
        file.ends_with("output/tests.rs"),
        "the one `{needle}` is in {file:?}"
    );
    let start = text.find("\nfn spawn_sh(").expect("spawn_sh");
    let end = start + 1 + text[start + 1..].find("\n}\n").expect("spawn_sh's end");
    assert!(
        (start..end).contains(at),
        "the one `{needle}` is outside spawn_sh"
    );
}

#[test]
fn output_end_before_exit() {
    let mut rig = rig();
    // The program closes its stdout early and runs on.
    drop(rig.out.take());
    until(&mut rig.relay, "stdout ended", |r| {
        !output(r).open(Which::Stdout)
    });
    // The ended stream left `poll`: an idle loop is not woken for it.
    for _ in 0..5 {
        let stepped = rig.relay.step(None, Some(TICK)).expect("step");
        assert_eq!(stepped.ready, 0, "a wakeup for an ended stream");
    }
    let mut err = rig.err.take().expect("stderr");
    err.write_all(b"late\n").expect("write");
    drop(err);
    until(&mut rig.relay, "stderr relayed", |r| output(r).done());
    drop(rig.relay);
    assert_eq!(rig.got_out.join().expect("stdout"), b"");
    assert_eq!(rig.got_err.join().expect("stderr"), b"late\n");
}

#[test]
fn output_into_one_pipe() {
    // `2>&1`: both destinations are one pipe.
    let (pipe_r, pipe_w) = io::pipe().expect("a pipe");
    let both = reader(pipe_r);
    let copy = pipe_w.try_clone().expect("a copy");
    let (mut relay, out, err) = relay_into(pipe_w.into(), copy.into());
    let letters: Vec<u8> = (0..60_000).map(|k| b'a' + (k % 26) as u8).collect();
    let digits: Vec<u8> = (0..60_000).map(|k| b'0' + (k % 10) as u8).collect();
    let a = writer(out, letters.clone());
    let b = writer(err, digits.clone());
    until(&mut relay, "both streams relayed", |r| output(r).done());
    a.join().expect("the stdout writer");
    b.join().expect("the stderr writer");
    drop(relay);
    let got = both.join().expect("the pipe");
    assert_eq!(got.len(), letters.len() + digits.len());
    let only = |keep: fn(&u8) -> bool| got.iter().copied().filter(keep).collect::<Vec<u8>>();
    assert!(only(u8::is_ascii_lowercase) == letters, "stdout's order");
    assert!(only(u8::is_ascii_digit) == digits, "stderr's order");
}

#[test]
fn output_drain_counts_only_the_snapshot() {
    let mut rig = rig();
    let out = rig.out.as_mut().expect("stdout");
    out.write_all(b"abc").expect("write");
    rig.err
        .as_mut()
        .expect("stderr")
        .write_all(b"12345")
        .expect("write");
    let counted = output(&mut rig.relay).queued().expect("queued");
    assert_eq!(counted, [3, 5]);
    // Written after the count, by a writer that keeps its end open.
    rig.out
        .as_mut()
        .expect("stdout")
        .write_all(b"def")
        .expect("write");
    rig.err
        .as_mut()
        .expect("stderr")
        .write_all(b"678")
        .expect("write");
    let drained = output(&mut rig.relay).drain(counted).expect("drain");
    assert_eq!(drained, None);
    drop(rig.relay);
    assert_eq!(rig.got_out.join().expect("stdout"), b"abc");
    assert_eq!(rig.got_err.join().expect("stderr"), b"12345");
    drop(rig.out);
    drop(rig.err);
}

#[test]
fn output_drain_judges_the_writer() {
    let mut rig = rig();
    let out = rig.out.take().expect("stdout");
    let child_end = out.try_clone().expect("a copy for the child");
    let mut child = spawn_sh("printf X", OwnedFd::from(child_end));
    let child_pid = i32::try_from(child.id()).expect("a pid");
    assert!(child.wait().expect("wait").success());
    let counted = output(&mut rig.relay).queued().expect("queued");
    assert_eq!(counted, [1, 0]);
    assert_eq!(
        output(&mut rig.relay).drain(counted).expect("drain"),
        Some(Foreign {
            bytes: 1,
            sender: Some(child_pid)
        })
    );
    drop(rig.relay);
    drop(out);
    drop(rig.err);
    assert_eq!(rig.got_out.join().expect("stdout"), b"");
    assert_eq!(rig.got_err.join().expect("stderr"), b"");
}
