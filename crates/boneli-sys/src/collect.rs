//! Waiting for a program with a wall limit and an output limit (ADR-042,
//! D8): [`Child::collect`], one poll loop over the program's pidfd and the
//! read ends of its two output pipes.
//!
//! The loop never waits for the end of a stream. A program can hand its
//! output descriptor to another process of its pod over a Unix socket and
//! exit, and a descriptor kept open that way would otherwise hold the caller
//! past the wall limit. What counts is the program's exit. Once it is
//! reaped, each pipe is read for the bytes it holds at that moment, not
//! until it is empty: a process that kept the write end can refill it
//! faster than it is read, so an empty pipe may never come (review run 1 of
//! part 5 measured 2.93 s on a wall limit of 1 s).

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::raw::c_int;
use std::time::{Duration, Instant};

use crate::error::{Error, Result, errno};
use crate::spawn::{Child, ExitStatus, send_kill};

/// How many bytes one read of a stream asks for: the capacity of a pipe
/// that was not resized (65,536 bytes, `PIPE_DEF_BUFFERS` pages of 4 KiB),
/// so one read takes whatever is queued. A stream is read once per turn, so
/// a program that writes as fast as it is read holds back neither the look
/// at its exit nor the deadline for more than one such read.
const CHUNK: usize = 64 * 1024;

/// One of a program's two output streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Error output.
    Stderr,
}

/// How [`Child::collect`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The program exited within the wall limit.
    Exited(ExitStatus),
    /// It ran past the wall limit and was killed.
    TimedOut,
    /// This stream carried more than the output limit, and it was killed
    /// if it still ran. Of two such streams, the standard output.
    OverCap(Stream),
}

/// What [`Child::collect`] returned: how the program ended, after it was
/// reaped, and its output, at most the output limit of each stream. After
/// [`End::OverCap`] the named stream is cut off at the limit; after the
/// other two ends both are whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    /// How it ended.
    pub end: End,
    /// Its standard output.
    pub stdout: Vec<u8>,
    /// Its error output.
    pub stderr: Vec<u8>,
}

/// The read end of a stream and what it carried so far.
struct Reader {
    /// `None` once the stream ended: an ended stream is not polled again,
    /// or it would wake every turn until the program exits.
    fd: Option<OwnedFd>,
    data: Vec<u8>,
    /// The output limit.
    cap: u64,
}

impl Reader {
    /// Takes the read end and sets it non-blocking. Only the read end's
    /// open file description gets the flag; a pipe's write end has its own.
    fn new(fd: OwnedFd, cap: u64) -> Result<Reader> {
        // SAFETY: F_GETFL takes a descriptor and no argument.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(Error::last("fcntl(F_GETFL)"));
        }
        // SAFETY: F_SETFL takes a descriptor and plain flags.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(Error::last("fcntl(F_SETFL)"));
        }
        Ok(Reader {
            fd: Some(fd),
            data: Vec::new(),
            cap,
        })
    }

    /// The descriptor for `poll`, which ignores a negative one.
    fn poll_fd(&self) -> c_int {
        self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    /// Whether the stream carried more than the limit.
    fn over(&self) -> bool {
        u64::try_from(self.data.len()).is_ok_and(|n| n > self.cap)
    }

    /// Reads once, at most `most` and [`CHUNK`] bytes and one byte past the
    /// limit, and returns how many; 0 when nothing was there: the pipe is
    /// empty or ended.
    fn read_once(&mut self, most: usize) -> Result<usize> {
        let Some(fd) = &self.fd else {
            return Ok(0);
        };
        let held = self.data.len() as u64;
        let room = self.cap.saturating_sub(held).saturating_add(1);
        let want = usize::try_from(room)
            .map_or(CHUNK, |n| n.min(CHUNK))
            .min(most);
        let mut buf = [0u8; CHUNK];
        loop {
            // SAFETY: buf is valid writable memory of at least `want` bytes.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), want) };
            if n < 0 {
                match errno() {
                    libc::EINTR => continue,
                    libc::EAGAIN => return Ok(0),
                    _ => return Err(Error::last("read(output)")),
                }
            }
            if n == 0 {
                self.fd = None;
                return Ok(0);
            }
            self.data.extend_from_slice(&buf[..n as usize]);
            return Ok(n as usize);
        }
    }

    /// Reads what the pipe holds now, for after the program's exit
    /// ([`Reader::drain_with`]).
    fn drain(&mut self) -> Result<()> {
        self.drain_with(|| {})
    }

    /// [`Reader::drain`], calling `before` before every read, for the unit
    /// tests.
    ///
    /// A process that kept the write end can refill the pipe after every
    /// read, so this takes no more bytes than the pipe holds at its start
    /// (`FIONREAD`). A pipe is first in, first out, so those are the
    /// program's own, and what came after its exit stays unread. A process
    /// that also reads the pipe can take them out and put packets of one
    /// byte back, so the reads are counted too: one empties at least one
    /// slot of the pipe or returns [`CHUNK`] bytes, so the slots plus one
    /// read per [`CHUNK`] are enough for what was there. Neither bound
    /// depends on the output limit, which ends the drain as well.
    fn drain_with(&mut self, mut before: impl FnMut()) -> Result<()> {
        let Some(fd) = &self.fd else {
            return Ok(());
        };
        let mut left = queued(fd)?;
        let mut reads = slots(fd)?.saturating_add(left / CHUNK).saturating_add(1);
        while left > 0 && reads > 0 && !self.over() {
            before();
            let n = self.read_once(left)?;
            if n == 0 {
                break;
            }
            left = left.saturating_sub(n);
            reads -= 1;
        }
        Ok(())
    }

    /// What it carried, cut off at the limit.
    fn into_data(mut self) -> Vec<u8> {
        if let Ok(cap) = usize::try_from(self.cap) {
            self.data.truncate(cap);
        }
        self.data
    }
}

/// The bytes the pipe holds (`FIONREAD`).
fn queued(fd: &OwnedFd) -> Result<usize> {
    let mut n: c_int = 0;
    // SAFETY: FIONREAD writes one int through the pointer, which is valid
    // for the call's duration.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &mut n as *mut c_int) };
    if rc < 0 {
        return Err(Error::last("ioctl(FIONREAD)"));
    }
    Ok(usize::try_from(n).unwrap_or(0))
}

/// The slots of the pipe: its size in pages, each of which is one slot.
fn slots(fd: &OwnedFd) -> Result<usize> {
    // SAFETY: F_GETPIPE_SZ takes a descriptor and no argument.
    let size = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPIPE_SZ) };
    if size < 0 {
        return Err(Error::last("fcntl(F_GETPIPE_SZ)"));
    }
    let page = usize::try_from(crate::cgroup::page_size()).unwrap_or(4096);
    Ok(usize::try_from(size).unwrap_or(0).div_ceil(page))
}

/// The milliseconds `poll` may wait until `deadline`; -1 without one.
fn poll_ms(deadline: Option<Instant>) -> c_int {
    deadline.map_or(-1, |at| {
        round_up_ms(at.saturating_duration_since(Instant::now()))
    })
}

/// `left` in milliseconds, rounded up so that less than one does not poll
/// with 0 and spin.
fn round_up_ms(left: Duration) -> c_int {
    left.as_nanos().div_ceil(1_000_000).min(c_int::MAX as u128) as c_int
}

/// Whether `deadline` has passed; without one it never has.
fn passed(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|at| at <= Instant::now())
}

fn poll(fds: &mut [libc::pollfd], ms: c_int) -> Result<()> {
    // SAFETY: fds is a valid slice of pollfds for the call's duration.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    if rc < 0 {
        if errno() == libc::EINTR {
            for fd in fds {
                fd.revents = 0;
            }
            return Ok(());
        }
        return Err(Error::last("poll"));
    }
    Ok(())
}

fn pollfd(fd: c_int) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

/// Whether the process behind `pidfd` has exited, without waiting: a pidfd
/// is readable from the exit on, reaped or not.
pub(crate) fn has_exited(pidfd: &OwnedFd) -> Result<bool> {
    loop {
        let mut fds = [pollfd(pidfd.as_raw_fd())];
        // SAFETY: fds is one valid pollfd for the call's duration.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) };
        if rc < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(Error::last("poll"));
        }
        return Ok(rc > 0);
    }
}

/// What [`Child::collect`] holds a program to.
struct Bounds {
    wall: Duration,
    output_bytes: u64,
    kill_bound: Duration,
    /// How a program is killed: through its pidfd. The unit tests pass a
    /// kill that does nothing, for one that does not end the program.
    kill: fn(&OwnedFd) -> Result<()>,
}

impl Child {
    /// Runs the program to its end and returns its output (ADR-042, D8).
    /// `stdout` and `stderr` are the read ends of the pipes whose write
    /// ends it was started with; the caller has closed its own copies of
    /// the write ends. They are read together, so a program that fills
    /// both does not block on one.
    ///
    /// The wall limit counts from this call, which follows the setup. A
    /// program that runs past `wall`, or writes more than `output_bytes` to
    /// one stream, is killed through its pidfd, which ends its whole PID
    /// namespace, and reaped. An exit seen in the same turn as the deadline
    /// is the exit. Output that only the last read brings past
    /// `output_bytes` is [`End::OverCap`] too, whatever ended the program,
    /// so a cut transcript never passes for a whole one. A `wall` past the
    /// end of the clock is no limit. While the program runs, its output is
    /// held up to `output_bytes` of each stream; after its exit at most what
    /// the two pipes hold is added, also where `output_bytes` is
    /// `u64::MAX`, and what another process writes to them later is not
    /// read.
    ///
    /// Once it returned, [`Child::wait`] is [`Error::AlreadyWaited`] and
    /// [`Child::denials`] is final. [`Error::KillTimeout`] means the kill
    /// did not end the program within `kill_bound`: it was not reaped, and
    /// a drop would wait for it without a bound. Any other error leaves the
    /// program killed and, within `kill_bound`, reaped.
    pub fn collect(
        &mut self,
        stdout: OwnedFd,
        stderr: OwnedFd,
        wall: Duration,
        output_bytes: u64,
        kill_bound: Duration,
    ) -> Result<Collected> {
        let bounds = Bounds {
            wall,
            output_bytes,
            kill_bound,
            kill: send_kill,
        };
        self.collect_within(stdout, stderr, &bounds, &mut 0)
    }

    /// [`Child::collect`], counting the loop's turns for the unit tests.
    fn collect_within(
        &mut self,
        stdout: OwnedFd,
        stderr: OwnedFd,
        bounds: &Bounds,
        turns: &mut u64,
    ) -> Result<Collected> {
        if self.is_waited() {
            return Err(Error::AlreadyWaited);
        }
        match self.run_to_end(stdout, stderr, bounds, turns) {
            Err(e) if !matches!(e, Error::KillTimeout(_)) && !self.is_waited() => {
                // The loop itself failed, so nothing watches the program
                // any more; a kill that does not end it outranks the cause.
                match self.kill_within(bounds) {
                    Err(timeout @ Error::KillTimeout(_)) => Err(timeout),
                    _ => Err(e),
                }
            }
            other => other,
        }
    }

    fn run_to_end(
        &mut self,
        stdout: OwnedFd,
        stderr: OwnedFd,
        bounds: &Bounds,
        turns: &mut u64,
    ) -> Result<Collected> {
        let deadline = Instant::now().checked_add(bounds.wall);
        let mut out = Reader::new(stdout, bounds.output_bytes)?;
        let mut err = Reader::new(stderr, bounds.output_bytes)?;
        let end = loop {
            *turns = turns.saturating_add(1);
            let mut fds = [
                pollfd(self.owned_pidfd().as_raw_fd()),
                pollfd(out.poll_fd()),
                pollfd(err.poll_fd()),
            ];
            poll(&mut fds, poll_ms(deadline))?;
            if fds[1].revents != 0 {
                out.read_once(CHUNK)?;
            }
            if fds[2].revents != 0 {
                err.read_once(CHUNK)?;
            }
            // The exit first: it wins over the deadline.
            if fds[0].revents != 0 {
                break End::Exited(self.wait()?);
            }
            if out.over() || err.over() || passed(deadline) {
                self.kill_within(bounds)?;
                break End::TimedOut;
            }
        };
        // The program is gone; a write end it handed on may not be, so the
        // pipes are read for what they hold now, not until they are empty
        // or end.
        out.drain()?;
        err.drain()?;
        let end = if out.over() {
            End::OverCap(Stream::Stdout)
        } else if err.over() {
            End::OverCap(Stream::Stderr)
        } else {
            end
        };
        Ok(Collected {
            end,
            stdout: out.into_data(),
            stderr: err.into_data(),
        })
    }

    /// Kills the program and waits at most the kill bound for its exit, then
    /// reaps it; past the bound it is left unreaped
    /// ([`Error::KillTimeout`]).
    fn kill_within(&mut self, bounds: &Bounds) -> Result<ExitStatus> {
        (bounds.kill)(self.owned_pidfd())?;
        let deadline = Instant::now().checked_add(bounds.kill_bound);
        loop {
            let mut fds = [pollfd(self.owned_pidfd().as_raw_fd())];
            poll(&mut fds, poll_ms(deadline))?;
            if fds[0].revents != 0 {
                return self.wait();
            }
            if passed(deadline) {
                return Err(Error::KillTimeout(bounds.kill_bound));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The loop on plain processes of this host, so it runs in every
    //! `cargo test`; `tests/boneli_sys_tests/anchors.rs` runs it on a pod's
    //! commands. The one duration asserted is 30 s, a hang bound, and what
    //! must not happen is counted or cannot happen at all.

    use super::*;
    use crate::spawn::Launched;
    use std::os::fd::FromRawFd;
    use std::process::{Command, Stdio};

    const HANG_BOUND: Duration = Duration::from_secs(30);

    /// The kill bound of a test that expects the kill to work.
    const KILL_BOUND: Duration = Duration::from_secs(30);

    fn no_kill(_: &OwnedFd) -> Result<()> {
        Ok(())
    }

    /// `/bin/sh -c script` as a [`Child`] and the read ends of its output.
    fn sh(script: &str) -> (Child, OwnedFd, OwnedFd) {
        crate::test_guard::assert_children_shared();
        let (out_r, out_w) = std::io::pipe().expect("pipe");
        let (err_r, err_w) = std::io::pipe().expect("pipe");
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(out_w)
            .stderr(err_w);
        let child = command.spawn().expect("spawn sh");
        // Closes this process's copies of the write ends.
        drop(command);
        let pid = child.id() as libc::pid_t;
        // Never waited for by std: the Child below reaps it.
        std::mem::forget(child);
        // SAFETY: pidfd_open takes plain integers; the pid is an unreaped
        // child of this process.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        assert!(fd >= 0, "pidfd_open: errno {}", errno());
        // SAFETY: pidfd_open returned a new descriptor that nothing owns.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as c_int) };
        let child = Child::from_launched(Launched { pid, pidfd });
        (child, out_r.into(), err_r.into())
    }

    fn bounds(wall: Duration, output_bytes: u64) -> Bounds {
        Bounds {
            wall,
            output_bytes,
            kill_bound: KILL_BOUND,
            kill: send_kill,
        }
    }

    /// Runs `script` under these limits and returns what came of it, the
    /// turns, after checking that the program was reaped and that the
    /// collection took less than the hang bound: an end that only a wall
    /// limit of that length brought about came too late.
    fn run(script: &str, wall: Duration, output_bytes: u64) -> (Collected, u64) {
        let (mut child, out, err) = sh(script);
        let started = Instant::now();
        let mut turns = 0;
        let got = child
            .collect_within(out, err, &bounds(wall, output_bytes), &mut turns)
            .unwrap_or_else(|e| panic!("{script}: {e}"));
        assert!(started.elapsed() < HANG_BOUND, "{script}: too late");
        assert!(
            matches!(child.wait(), Err(Error::AlreadyWaited)),
            "{script}: reaped"
        );
        assert!(
            !std::path::Path::new(&format!("/proc/{}", child.pid())).exists(),
            "{script}: no zombie"
        );
        (got, turns)
    }

    /// Waits until the program has exited, not reaping it.
    fn await_exit(child: &Child) {
        let deadline = Instant::now() + HANG_BOUND;
        while !child.exited().expect("poll the pidfd") {
            assert!(Instant::now() < deadline, "still running");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Makes the pipe hold 256 KiB, four times what one read takes.
    fn grow(fd: &OwnedFd) {
        // SAFETY: F_SETPIPE_SZ takes a descriptor and a size.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETPIPE_SZ, 1 << 18) };
        assert!(rc >= 1 << 18, "F_SETPIPE_SZ: errno {}", errno());
    }

    /// Waits until the stream holds something.
    fn await_written(fd: &OwnedFd) {
        let mut written = [pollfd(fd.as_raw_fd())];
        poll(
            &mut written,
            poll_ms(Instant::now().checked_add(HANG_BOUND)),
        )
        .expect("poll");
        assert_ne!(written[0].revents, 0, "nothing written");
    }

    #[test]
    fn poll_waits_are_rounded_up() {
        let _kids = crate::test_guard::share_children();
        for (left, ms) in [
            (Duration::ZERO, 0),
            (Duration::from_nanos(1), 1),
            (Duration::from_micros(400), 1),
            (Duration::from_nanos(999_999), 1),
            (Duration::from_millis(1), 1),
            (Duration::from_nanos(1_000_001), 2),
            (Duration::from_millis(c_int::MAX as u64), c_int::MAX),
            (Duration::MAX, c_int::MAX),
        ] {
            assert_eq!(round_up_ms(left), ms, "{left:?}");
        }
        assert_eq!(poll_ms(None), -1);
    }

    #[test]
    fn collect_returns_status_and_streams() {
        let _kids = crate::test_guard::share_children();
        let (got, _) = run("printf out; printf err >&2; exit 3", HANG_BOUND, 1 << 20);
        assert_eq!(
            got,
            Collected {
                end: End::Exited(ExitStatus::Exited(3)),
                stdout: b"out".to_vec(),
                stderr: b"err".to_vec(),
            }
        );
        let (got, _) = run("kill -9 $$", HANG_BOUND, 0);
        assert_eq!(
            got.end,
            End::Exited(ExitStatus::Signaled(libc::SIGKILL)),
            "a kill of its own is no TimedOut"
        );
    }

    /// Output of exactly the limit passes and one byte more kills, on each
    /// stream; a limit of 0 admits a silent program.
    #[test]
    fn collect_cap_inclusive() {
        let _kids = crate::test_guard::share_children();
        let streams = [("", Stream::Stdout), (" >&2", Stream::Stderr)];
        for (redirect, stream) in streams {
            // The program sleeps on after its output, so it is the limit
            // that ends it, far before the wall limit.
            for (cap, ends) in [(8, false), (7, true), (0, true)] {
                let then = if ends { "; sleep 600" } else { "" };
                let script = format!("printf 12345678{redirect}{then}");
                let (got, _) = run(&script, HANG_BOUND, cap);
                let (data, quiet) = match stream {
                    Stream::Stdout => (&got.stdout, &got.stderr),
                    Stream::Stderr => (&got.stderr, &got.stdout),
                };
                let end = if ends {
                    End::OverCap(stream)
                } else {
                    End::Exited(ExitStatus::Exited(0))
                };
                assert_eq!(got.end, end, "{script} under {cap}");
                assert_eq!(*data, b"12345678"[..cap as usize], "{script} under {cap}");
                assert!(quiet.is_empty(), "{script} under {cap}");
            }
        }
        let (got, _) = run("exit 0", HANG_BOUND, 0);
        assert_eq!(got.end, End::Exited(ExitStatus::Exited(0)));
        let (got, _) = run("printf 1; printf 2 >&2", HANG_BOUND, u64::MAX);
        assert_eq!((got.stdout, got.stderr), (b"1".to_vec(), b"2".to_vec()));
    }

    /// A program that wrote past the limit and then ended, however it
    /// ended, is over the limit: its transcript is cut.
    #[test]
    fn collect_over_cap_outranks_the_end() {
        let _kids = crate::test_guard::share_children();
        for wall in [Duration::ZERO, HANG_BOUND] {
            let (mut child, out, err) = sh("printf 123 >&2; exit 3");
            await_exit(&child);
            let got = child
                .collect(out, err, wall, 2, KILL_BOUND)
                .expect("collect");
            assert_eq!(got.end, End::OverCap(Stream::Stderr), "{wall:?}");
            assert_eq!(got.stderr, b"12");
        }
        // And so is one that the deadline finds running, its output in the
        // pipe.
        let (mut child, out, err) = sh("printf 123; sleep 600");
        await_written(&out);
        let got = child
            .collect(out, err, Duration::ZERO, 2, KILL_BOUND)
            .expect("collect");
        assert_eq!(got.end, End::OverCap(Stream::Stdout));
        assert_eq!(got.stdout, b"12");
    }

    /// What a program left in its pipes is read after its exit, all of it,
    /// also where one read does not take it, and against the limit.
    #[test]
    fn collect_drains_after_the_exit() {
        let _kids = crate::test_guard::share_children();
        for (redirect, stream) in [("", Stream::Stdout), (" >&2", Stream::Stderr)] {
            for (cap, over) in [(200_000, false), (199_999, true)] {
                let (mut child, out, err) =
                    sh(&format!("head -c 200000 /dev/zero{redirect}; exit 8"));
                grow(&out);
                grow(&err);
                await_exit(&child);
                let got = child
                    .collect(out, err, HANG_BOUND, cap, KILL_BOUND)
                    .expect("collect");
                let end = if over {
                    End::OverCap(stream)
                } else {
                    End::Exited(ExitStatus::Exited(8))
                };
                assert_eq!(got.end, end, "{stream:?} under {cap}");
                let data = match stream {
                    Stream::Stdout => got.stdout,
                    Stream::Stderr => got.stderr,
                };
                assert_eq!(data.len() as u64, cap, "{stream:?}");
            }
        }
    }

    /// A pipe whose write end outlived the program: `n` bytes in it, in
    /// packets of one byte if `packets`, and the two ends.
    fn leaked(n: usize, packets: bool) -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        let flags = libc::O_CLOEXEC | if packets { libc::O_DIRECT } else { 0 };
        // SAFETY: fds is a valid array of two ints for pipe2 to fill.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), flags) }, 0);
        // SAFETY: pipe2 succeeded, so the descriptor is open and unowned.
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: as above, for the write end.
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for _ in 0..n {
            put(&write, 1);
        }
        (read, write)
    }

    /// Writes `n` bytes to the pipe, which has room for them.
    fn put(write: &OwnedFd, n: usize) {
        let bytes = vec![b'r'; n];
        // SAFETY: bytes is valid for its length.
        let rc = unsafe { libc::write(write.as_raw_fd(), bytes.as_ptr().cast(), n) };
        assert_eq!(rc, n as isize, "errno {}", errno());
    }

    /// The drain after the exit takes what the pipe held then and no more,
    /// whatever the output limit: a process that kept the write end and
    /// refills the pipe after every read, with one byte or with as much as
    /// was read, neither extends it nor grows the output.
    #[test]
    fn collect_drain_ends_under_a_refilled_pipe() {
        let _kids = crate::test_guard::share_children();
        for (held, refill) in [(1000, 1), (1000, 1000), (1, 1)] {
            let (read, write) = leaked(held, false);
            let mut out = Reader::new(read, u64::MAX).expect("reader");
            let mut reads = 0;
            out.drain_with(|| {
                reads += 1;
                assert!(reads < 10_000, "the drain goes on");
                // Once the first read has emptied it.
                if reads > 1 {
                    put(&write, refill);
                }
            })
            .expect("drain");
            assert_eq!(out.data.len(), held, "refilled by {refill}");
        }
        // Refilled before the first read too, the held bytes come first.
        let (read, write) = leaked(1000, false);
        let mut out = Reader::new(read, u64::MAX).expect("reader");
        let mut reads = 0;
        out.drain_with(|| {
            reads += 1;
            assert!(reads < 10_000, "the drain goes on");
            put(&write, 1000);
        })
        .expect("drain");
        assert_eq!(out.data.len(), 1000);
    }

    /// Nor does one that takes the program's output out and puts single
    /// bytes back: the reads are bounded by the pipe's slots.
    #[test]
    fn collect_drain_counts_its_reads() {
        let _kids = crate::test_guard::share_children();
        let (read, write) = leaked(60_000, false);
        let mut out = Reader::new(read, u64::MAX).expect("reader");
        let thief = out.fd.as_ref().expect("open").try_clone().expect("dup");
        let mut reads = 0;
        out.drain_with(|| {
            if reads == 0 {
                let mut all = vec![0u8; 60_000];
                // SAFETY: all is valid writable memory of its length.
                let n =
                    unsafe { libc::read(thief.as_raw_fd(), all.as_mut_ptr().cast(), all.len()) };
                assert_eq!(n, 60_000);
            }
            reads += 1;
            assert!(reads < 10_000, "the drain goes on");
            put(&write, 1);
        })
        .expect("drain");
        // 16 slots of a pipe nobody resized, and room for the arithmetic.
        assert!(reads <= 32, "{reads} reads");
    }

    /// A process that takes the output out between the look at the pipe and
    /// the read leaves nothing to read: the drain returns, it does not wait
    /// for a write end that nobody writes to.
    #[test]
    fn collect_drain_never_blocks() {
        let _kids = crate::test_guard::share_children();
        let (read, write) = leaked(1000, false);
        let (returned, wait) = std::sync::mpsc::channel();
        let drain = std::thread::spawn(move || {
            let mut out = Reader::new(read, u64::MAX).expect("reader");
            let thief = out.fd.as_ref().expect("open").try_clone().expect("dup");
            out.drain_with(|| {
                let mut all = vec![0u8; 1000];
                // SAFETY: all is valid writable memory of its length.
                let n =
                    unsafe { libc::read(thief.as_raw_fd(), all.as_mut_ptr().cast(), all.len()) };
                assert_eq!(n, 1000);
            })
            .expect("drain");
            let _ = returned.send(());
            out.data.len()
        });
        let in_time = wait.recv_timeout(HANG_BOUND).is_ok();
        // Ends a read that blocked.
        drop(write);
        let len = drain.join().expect("the draining thread");
        assert!(in_time, "the drain waited for the write end");
        assert_eq!(len, 0);
    }

    /// Every packet of a pipe in packet mode is one read; all of those the
    /// program left are taken.
    #[test]
    fn collect_drains_every_packet() {
        let _kids = crate::test_guard::share_children();
        let (read, _write) = leaked(16, true);
        let mut out = Reader::new(read, 16).expect("reader");
        out.drain().expect("drain");
        assert_eq!(out.data.len(), 16);
    }

    /// An exit that is there when the deadline is, is the exit, with its
    /// output.
    #[test]
    fn collect_exit_wins_over_the_deadline() {
        let _kids = crate::test_guard::share_children();
        let (mut child, out, err) = sh("printf done; exit 7");
        await_exit(&child);
        let got = child
            .collect(out, err, Duration::ZERO, 16, KILL_BOUND)
            .expect("collect");
        assert_eq!(got.end, End::Exited(ExitStatus::Exited(7)));
        assert_eq!(got.stdout, b"done");
    }

    #[test]
    fn collect_zero_wall_times_out() {
        let _kids = crate::test_guard::share_children();
        let (got, turns) = run("sleep 600", Duration::ZERO, 16);
        assert_eq!(got.end, End::TimedOut);
        assert_eq!(turns, 1);
    }

    /// The deadline ends a program that goes on, and what it wrote until
    /// then is returned.
    #[test]
    fn collect_times_out_with_the_output_so_far() {
        let _kids = crate::test_guard::share_children();
        let (mut child, out, err) = sh("printf early; sleep 600");
        // Written, so that the deadline can pass at once.
        await_written(&out);
        let got = child
            .collect(out, err, Duration::ZERO, 16, KILL_BOUND)
            .expect("collect");
        assert_eq!(got.end, End::TimedOut);
        assert_eq!(got.stdout, b"early");
    }

    /// A stream that always holds more does not keep the loop from looking
    /// at the exit and the deadline: it is read once per turn. The pipe
    /// holds 262,144 bytes from the start, and the limit of 200,000 is
    /// passed by the fourth read of 65,536.
    #[test]
    fn collect_reads_a_stream_once_a_turn() {
        let _kids = crate::test_guard::share_children();
        let (mut child, out, err) = sh("head -c 262144 /dev/zero; echo >&2; sleep 60");
        grow(&out);
        await_written(&err);
        let mut turns = 0;
        let got = child
            .collect_within(out, err, &bounds(HANG_BOUND, 200_000), &mut turns)
            .expect("collect");
        assert_eq!(got.end, End::OverCap(Stream::Stdout));
        assert!(turns >= 4, "{turns} turns");
    }

    /// A program that writes without end holds neither the deadline nor the
    /// limit back.
    #[test]
    fn collect_ends_a_flood() {
        let _kids = crate::test_guard::share_children();
        // 256 MiB in 20 ms would be 12.8 GiB/s, more than a pipe carries in
        // reads of 64 KiB, so the deadline comes first.
        let flood = "exec head -c 1073741824 /dev/zero";
        let (got, _) = run(flood, Duration::from_millis(20), 256 << 20);
        assert_eq!(got.end, End::TimedOut);
        let (got, _) = run("exec head -c 8388608 /dev/zero", HANG_BOUND, 1 << 20);
        assert_eq!(got.end, End::OverCap(Stream::Stdout));
        assert_eq!(got.stdout.len(), 1 << 20);
    }

    #[test]
    fn collect_huge_wall_does_not_overflow() {
        let _kids = crate::test_guard::share_children();
        for wall in [Duration::from_millis(u64::MAX), Duration::MAX] {
            let (got, _) = run("exit 5", wall, 16);
            assert_eq!(got.end, End::Exited(ExitStatus::Exited(5)), "{wall:?}");
        }
        // Nor does a kill bound.
        let (mut child, out, err) = sh("sleep 60");
        let got = child
            .collect(out, err, Duration::ZERO, 16, Duration::MAX)
            .expect("collect");
        assert_eq!(got.end, End::TimedOut);
    }

    /// A background process keeps both write ends after the program exited:
    /// the exit ends the collection, with what was written by then.
    #[test]
    fn collect_does_not_wait_for_a_leaked_pipe() {
        let _kids = crate::test_guard::share_children();
        // The background process runs until the fifo is opened for writing,
        // which the test does once the collection returned, or after the
        // hang bound: a collection that waits for the pipes to end fails
        // instead of hanging.
        let dir = std::env::temp_dir().join(format!("boneli-collect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let fifo = dir.join("hold");
        crate::make_fifo(&fifo, 0o600).expect("mkfifo");
        let script = format!(
            "cat '{}' & printf out; printf err >&2; exit 4",
            fifo.display()
        );
        let (returned, wait) = std::sync::mpsc::channel::<()>();
        let release = {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let in_time = wait.recv_timeout(HANG_BOUND).is_ok();
                // Waits for the reader, which is there or coming.
                let hold = std::fs::File::options().write(true).open(&fifo);
                drop(hold.expect("open the fifo"));
                in_time
            })
        };
        let (got, _) = run(&script, HANG_BOUND, 1 << 20);
        let _ = returned.send(());
        assert!(
            release.join().expect("the releasing thread"),
            "the collection waited for the pipes"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.end, End::Exited(ExitStatus::Exited(4)));
        assert_eq!((got.stdout, got.stderr), (b"out".to_vec(), b"err".to_vec()));
    }

    /// A program that closes its streams and runs on is not polled in a
    /// busy loop: an ended stream is left out of the poll, so the turns are
    /// one per event, not one per microsecond.
    #[test]
    fn collect_survives_an_early_eof() {
        let _kids = crate::test_guard::share_children();
        let script = "exec >&- 2>&-; sleep 1; exit 6";
        let (got, turns) = run(script, HANG_BOUND, 16);
        assert_eq!(got.end, End::Exited(ExitStatus::Exited(6)));
        // Two ends of a stream, the exit, and room for the two to come in
        // separate wakes; a loop that polled an ended stream takes
        // thousands in the second.
        assert!(turns <= 8, "{turns} turns");
    }

    /// Both streams past what a pipe holds (64 KiB), written one after the
    /// other in either order: neither blocks the program for good.
    #[test]
    fn collect_reads_both_streams() {
        let _kids = crate::test_guard::share_children();
        let n = 1 << 20;
        for script in [
            format!("head -c {n} /dev/zero; head -c {n} /dev/zero >&2"),
            format!("head -c {n} /dev/zero >&2; head -c {n} /dev/zero"),
            format!("head -c {n} /dev/zero & head -c {n} /dev/zero >&2; wait"),
        ] {
            let (got, _) = run(&script, HANG_BOUND, n);
            assert_eq!(got.end, End::Exited(ExitStatus::Exited(0)), "{script}");
            assert_eq!(got.stdout.len() as u64, n, "{script}");
            assert_eq!(got.stderr.len() as u64, n, "{script}");
        }
    }

    /// A kill that does not end the program is a `KillTimeout` within the
    /// bound, and the child is kept, unreaped, for a later kill.
    #[test]
    fn collect_kill_bound_keeps_the_child() {
        let _kids = crate::test_guard::share_children();
        for kill_bound in [Duration::ZERO, Duration::from_millis(50)] {
            let (mut child, out, err) = sh("sleep 60");
            let bounds = Bounds {
                wall: Duration::ZERO,
                output_bytes: 16,
                kill_bound,
                kill: no_kill,
            };
            match child.collect_within(out, err, &bounds, &mut 0) {
                Err(Error::KillTimeout(t)) => assert_eq!(t, kill_bound),
                other => panic!("{other:?}"),
            }
            assert!(!child.exited().expect("poll"), "still running");
            child.kill().expect("a later kill");
            assert_eq!(
                child.wait().expect("a later wait"),
                ExitStatus::Signaled(libc::SIGKILL)
            );
        }
    }

    /// A loop that fails leaves no program behind, and says so when its
    /// kill does not end it either.
    #[test]
    fn collect_error_kills_the_program() {
        let _kids = crate::test_guard::share_children();
        // Not readable: the write end of a pipe in place of a read end.
        let wrong = || {
            let (_, w) = std::io::pipe().expect("pipe");
            OwnedFd::from(w)
        };
        let (mut child, _out, err) = sh("sleep 60");
        match child.collect(wrong(), err, HANG_BOUND, 16, KILL_BOUND) {
            Err(Error::Sys { call, errno }) => {
                assert_eq!((call, errno), ("read(output)", libc::EBADF));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(child.wait(), Err(Error::AlreadyWaited)), "reaped");
        let (mut child, _out, err) = sh("sleep 60");
        let bounds = Bounds {
            wall: HANG_BOUND,
            output_bytes: 16,
            kill_bound: Duration::ZERO,
            kill: no_kill,
        };
        assert!(matches!(
            child.collect_within(wrong(), err, &bounds, &mut 0),
            Err(Error::KillTimeout(Duration::ZERO))
        ));
        assert!(!child.exited().expect("poll"), "still running");
    }

    #[test]
    fn collect_after_wait_is_refused() {
        let _kids = crate::test_guard::share_children();
        let (mut child, out, err) = sh("exit 0");
        child.wait().expect("wait");
        assert!(matches!(
            child.collect(out, err, HANG_BOUND, 16, KILL_BOUND),
            Err(Error::AlreadyWaited)
        ));
        assert!(child.exited().expect("poll"), "exited, also once reaped");
    }
}
