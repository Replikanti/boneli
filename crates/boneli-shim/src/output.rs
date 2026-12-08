//! The program's output under `--relay-output` (ADR-062, D1 and D2).
//!
//! The shim gives its program one end of a Unix stream socketpair as fd 1
//! and the end of another as fd 2, and relays what arrives on its own ends
//! into its descriptors 1 and 2, the runner's pipes, in the relay's one
//! `poll` loop. A socket cannot be opened through `/proc/<pid>/fd` (ENXIO),
//! so no process of the exec can reopen the program's output to read it or
//! to write into it, and the shim's own descriptors are hidden by the
//! shim being not dumpable (D3).
//!
//! - **The writer rule, on stdout only** (D2). Every read names its
//!   writer (`SO_PASSCRED`, set before the program starts, so its first
//!   byte carries a credential too), and a read never joins the bytes of
//!   two writers. A read whose writer is not the program's pid, or that
//!   names none, is a [`Foreign`] write: the caller kills the program and
//!   fails with 125. The program's threads and a program it `exec`s keep
//!   its pid and pass. Stderr names no writer and has no rule: a process
//!   that inherited fd 2 can add text there (D5 (b)).
//! - Both ends read out-of-band bytes in line (`SO_OOBINLINE`), so every
//!   byte `queued` counts is one a read returns, and the end of the
//!   program cannot wait for a byte that never comes (D1).
//! - [`OUTPUT_BUFFER`] of 64 KiB per stream (D4). A stream whose buffer is
//!   full is not read, so the program blocks on its write as on a full
//!   pipe.
//! - The runner's pipes stay as they are, in blocking mode, so a write
//!   there must not wait: the relay writes at most [`WRITE_CHUNK`] bytes,
//!   `PIPE_BUF`, and only once `poll` says the pipe is writable. A pipe
//!   that is writable has a free slot, and a write of at most `PIPE_BUF`
//!   bytes into a free slot completes at once (pipe(7)); the shim is the
//!   only writer of its 1 and 2 under the flag, because the program got
//!   sockets.
//! - The end of a socket's stream (the program and every process that
//!   inherited the end have closed it) ends that direction: it leaves the
//!   `poll` set, and what is held is still written out. A destination that
//!   fails (`EPIPE`, the runner closed its end) closes the shim's socket
//!   end, so the program's next write there fails with `EPIPE` as it would
//!   on the pipe.
//! - At the program's end the caller counts what is queued on both
//!   sockets ([`Output::queued`]) before it reaps the program, and
//!   [`Output::drain`] relays exactly that many bytes and writes them out.
//!   Bytes written after the count die with the namespace, so a descendant
//!   that keeps a socket open and writes cannot hold the shim.

use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use boneli_sys::Error;
use boneli_sys::init::{
    Events, PollFd, inline_out_of_band, pass_credentials, poll, queued, receive,
};

/// The bytes one stream holds: a Linux pipe's default capacity (pipe(7)),
/// so the relay can refill an empty runner pipe at once (ADR-062, D4).
pub const OUTPUT_BUFFER: usize = 64 * 1024;

/// The most bytes one write into a runner pipe carries: `PIPE_BUF`, which
/// a writable pipe takes whole without waiting.
pub const WRITE_CHUNK: usize = 4096;

/// How many reads one pump of a stream makes before the loop polls again,
/// so a busy stream cannot hold up the forwards and the signals.
const READ_ROUNDS: usize = 16;

/// One of the program's two output streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// Its descriptor 1, under the writer rule.
    Stdout,
    /// Its descriptor 2.
    Stderr,
}

/// A read on the program's stdout whose writer is not the program
/// (ADR-062, D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Foreign {
    /// The bytes of that read, which are dropped.
    pub bytes: usize,
    /// Its writer's pid as the shim's PID namespace numbers it (0 for a
    /// writer outside it); `None` when the read named no writer.
    pub sender: Option<i32>,
}

impl fmt::Display for Foreign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.sender {
            Some(pid) => write!(
                f,
                "{} bytes on standard output from pid {pid}, not the program",
                self.bytes
            ),
            None => write!(
                f,
                "{} bytes on standard output from a writer the read does not name, not the program",
                self.bytes
            ),
        }
    }
}

/// One stream: the shim's socket end, the runner's pipe, what is held.
struct Stream {
    /// The shim's end of the pair; `None` once its stream has ended or
    /// the destination failed.
    source: Option<UnixStream>,
    /// A copy of the shim's descriptor 1 or 2.
    dest: File,
    data: Box<[u8]>,
    start: usize,
    end: usize,
    /// Whether every read must be the program's (stdout).
    judged: bool,
}

impl Stream {
    fn new(source: UnixStream, dest: OwnedFd, judged: bool) -> Stream {
        Stream {
            source: Some(source),
            dest: File::from(dest),
            data: vec![0; OUTPUT_BUFFER].into_boxed_slice(),
            start: 0,
            end: 0,
            judged,
        }
    }

    fn held(&self) -> usize {
        self.end - self.start
    }

    fn room(&self) -> usize {
        OUTPUT_BUFFER - self.held()
    }

    fn wants_read(&self) -> bool {
        self.source.is_some() && self.room() > 0
    }

    fn wants_write(&self) -> bool {
        self.held() > 0
    }

    /// Ends the stream: the program's next write gets `EPIPE`, and what
    /// is held is dropped.
    fn close(&mut self) {
        self.source = None;
        self.start = 0;
        self.end = 0;
    }

    /// Reads at most `max` bytes, in up to [`READ_ROUNDS`] reads, and
    /// returns how many it took; stops at a foreign write.
    fn read(&mut self, max: usize, program: i32) -> (usize, Option<Foreign>) {
        let mut taken = 0;
        for _ in 0..READ_ROUNDS {
            let room = self.room().min(max - taken);
            let Some(source) = &self.source else { break };
            if room == 0 {
                break;
            }
            if self.start > 0 {
                self.data.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            let space = &mut self.data[self.end..self.end + room];
            match receive(source.as_fd(), space) {
                Ok(None) => break,
                Ok(Some(read)) if read.len == 0 => {
                    // Everyone who held the program's end has closed it.
                    self.source = None;
                    break;
                }
                Ok(Some(read)) => {
                    if self.judged && read.sender != Some(program) {
                        return (
                            taken,
                            Some(Foreign {
                                bytes: read.len,
                                sender: read.sender,
                            }),
                        );
                    }
                    self.end += read.len;
                    taken += read.len;
                }
                // A socket that fails to read is at its end.
                Err(_) => {
                    self.source = None;
                    break;
                }
            }
        }
        (taken, None)
    }

    /// Writes what is held into the destination for as long as it is
    /// writable, [`WRITE_CHUNK`] bytes at a time; returns whether anything
    /// moved.
    fn write(&mut self) -> Result<bool, Error> {
        let mut moved = false;
        while self.wants_write() && writable(self.dest.as_fd(), Some(Duration::ZERO))? {
            let n = self.held().min(WRITE_CHUNK);
            match (&self.dest).write(&self.data[self.start..self.start + n]) {
                Ok(0) => {
                    self.close();
                    return Ok(true);
                }
                Ok(k) => {
                    self.start += k;
                    if self.start == self.end {
                        self.start = 0;
                        self.end = 0;
                    }
                    moved = true;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // EPIPE, the runner closed its end, or any other failure:
                // the program learns it on its next write.
                Err(_) => {
                    self.close();
                    return Ok(true);
                }
            }
        }
        Ok(moved)
    }

    /// The bytes queued on the shim's end; 0 once it has ended.
    fn queued(&self) -> Result<usize, Error> {
        match &self.source {
            Some(source) => queued(source.as_fd()),
            None => Ok(0),
        }
    }

    /// Relays exactly `left` more bytes, or fewer when the stream ends
    /// or nothing more can be read, and writes out everything held,
    /// waiting for the destination.
    fn drain(&mut self, mut left: usize, program: i32) -> Result<Option<Foreign>, Error> {
        loop {
            if left > 0 && self.source.is_none() {
                left = 0;
            }
            if left > 0 && self.room() > 0 {
                let (taken, foreign) = self.read(left, program);
                if foreign.is_some() {
                    return Ok(foreign);
                }
                // The count named bytes that were queued; a read that finds
                // none means none will come, so the drain does not wait.
                left = if taken == 0 { 0 } else { left - taken };
            }
            if !self.wants_write() {
                if left == 0 {
                    return Ok(None);
                }
                continue;
            }
            writable(self.dest.as_fd(), None)?;
            self.write()?;
        }
    }
}

/// Whether `fd` takes a write now, or within `timeout` (`None`: waits).
/// A failed destination counts as writable: its write reports why.
fn writable(fd: BorrowedFd<'_>, timeout: Option<Duration>) -> Result<bool, Error> {
    let mut fds = [PollFd::new(fd, Events::WRITE)];
    Ok(poll(&mut fds, timeout)? > 0 && !fds[0].found().is_empty())
}

/// The two streams before the program starts: [`prepare`]'s result.
pub struct Prepared {
    stdout: Stream,
    stderr: Stream,
}

/// Makes the two socketpairs, sets `SO_PASSCRED` and `SO_OOBINLINE` on the
/// shim's stdout end and `SO_OOBINLINE` on its stderr end (ADR-062, D1),
/// and returns them with the program's two ends, for
/// `Program::with_output`. `stdout` and `stderr` are where the relay
/// writes: copies of the shim's own 1 and 2. Every descriptor is
/// close-on-exec.
pub fn prepare(stdout: OwnedFd, stderr: OwnedFd) -> io::Result<(Prepared, OwnedFd, OwnedFd)> {
    let (shim_out, program_out) = UnixStream::pair()?;
    pass_credentials(shim_out.as_fd()).map_err(io::Error::other)?;
    let (shim_err, program_err) = UnixStream::pair()?;
    inline_out_of_band(shim_err.as_fd()).map_err(io::Error::other)?;
    Ok((
        Prepared {
            stdout: Stream::new(shim_out, stdout, true),
            stderr: Stream::new(shim_err, stderr, false),
        },
        program_out.into(),
        program_err.into(),
    ))
}

impl Prepared {
    /// The relay of the program `program`, its pid as `Init::spawn`
    /// returned it.
    pub fn started(self, program: i32) -> Output {
        Output {
            stdout: self.stdout,
            stderr: self.stderr,
            program,
        }
    }
}

/// The relay of the program's output.
pub struct Output {
    stdout: Stream,
    stderr: Stream,
    program: i32,
}

impl Output {
    fn stream(&mut self, which: Which) -> &mut Stream {
        match which {
            Which::Stdout => &mut self.stdout,
            Which::Stderr => &mut self.stderr,
        }
    }

    /// What `poll` waits for now: each source with room to read into, and
    /// each destination with bytes to write. A stream that waits for
    /// nothing is left out, so a hang-up does not wake the loop for it.
    pub fn wanted(&self) -> Vec<(Which, BorrowedFd<'_>, Events)> {
        let mut out = Vec::new();
        for (which, stream) in [(Which::Stdout, &self.stdout), (Which::Stderr, &self.stderr)] {
            if stream.wants_read()
                && let Some(source) = &stream.source
            {
                out.push((which, source.as_fd(), Events::READ));
            }
            if stream.wants_write() {
                out.push((which, stream.dest.as_fd(), Events::WRITE));
            }
        }
        out
    }

    /// Reads and writes what `which` can without waiting. A foreign write
    /// on stdout stops it and is returned; the caller fails the exec.
    pub fn pump(&mut self, which: Which) -> Result<Option<Foreign>, Error> {
        let program = self.program;
        let stream = self.stream(which);
        let (_, foreign) = stream.read(usize::MAX, program);
        if foreign.is_some() {
            return Ok(foreign);
        }
        stream.write()?;
        Ok(None)
    }

    /// The bytes queued on the stdout and stderr sockets: the count to
    /// take before the program is reaped.
    pub fn queued(&self) -> Result<[usize; 2], Error> {
        Ok([self.stdout.queued()?, self.stderr.queued()?])
    }

    /// Relays exactly `counted` bytes of stdout and of stderr, as
    /// [`Output::queued`] gave them, under the writer rule, and writes
    /// everything out, waiting for the runner to read.
    pub fn drain(&mut self, counted: [usize; 2]) -> Result<Option<Foreign>, Error> {
        let program = self.program;
        if let Some(foreign) = self.stdout.drain(counted[0], program)? {
            return Ok(Some(foreign));
        }
        self.stderr.drain(counted[1], program)
    }

    /// After a foreign write: writes out the program's stdout bytes held
    /// before it, and relays what is queued on stderr now, so the shim's
    /// diagnostic comes after the relayed error output.
    pub fn settle(&mut self) -> Result<(), Error> {
        let program = self.program;
        self.stdout.drain(0, program)?;
        let left = self.stderr.queued()?;
        self.stderr.drain(left, program)?;
        Ok(())
    }

    /// Whether both streams have ended and hold nothing.
    #[cfg(test)]
    pub(crate) fn done(&self) -> bool {
        [&self.stdout, &self.stderr]
            .iter()
            .all(|s| s.source.is_none() && !s.wants_write())
    }

    /// Whether the shim still reads `which`.
    #[cfg(test)]
    pub(crate) fn open(&self, which: Which) -> bool {
        match which {
            Which::Stdout => self.stdout.source.is_some(),
            Which::Stderr => self.stderr.source.is_some(),
        }
    }
}

#[cfg(test)]
mod tests;
