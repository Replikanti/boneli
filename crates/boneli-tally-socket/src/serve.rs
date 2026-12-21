//! One session's thread: one `poll` loop over the listener, every
//! connection it holds and the wake-up end `close` writes to.

use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES, TALLY_CLOSE_WAIT_MS, TallyRecord,
};
use boneli_sys::init::{Events, PollFd, inline_out_of_band, poll, receive_no_control};

use crate::{MAX_TALLY_SESSION_ACCEPTS, MAX_TALLY_SESSION_BYTES};

/// How long one `poll` waits before the loop looks again: the wake-up byte
/// of `close` ends a wait at once, so this only bounds a missed wake-up.
const TICK: Duration = Duration::from_millis(200);

/// One read: what a pipe holds by default would do as well; 8 KiB keeps
/// the session's own memory small.
const READ_BYTES: usize = 8_192;

/// What the session's thread and `close` share: the lines kept so far and
/// how many connections were accepted.
#[derive(Debug)]
pub(crate) struct Shared {
    kept: Mutex<Kept>,
    pub(crate) accepted: AtomicU64,
}

impl Shared {
    pub(crate) fn new() -> Shared {
        Shared {
            kept: Mutex::new(Kept {
                lines: Vec::new(),
                complete: true,
            }),
            accepted: AtomicU64::new(0),
        }
    }

    pub(crate) fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The record is not whole: something was dropped or not read.
    pub(crate) fn mark_incomplete(&self) {
        self.kept().complete = false;
    }

    /// The record as it stands; the lines move out.
    pub(crate) fn take(&self) -> TallyRecord {
        let mut kept = self.kept();
        TallyRecord {
            lines: std::mem::take(&mut kept.lines),
            complete: kept.complete,
        }
    }
}

/// What a session has kept so far.
#[derive(Debug)]
pub(crate) struct Kept {
    pub(crate) lines: Vec<String>,
    pub(crate) complete: bool,
}

impl Kept {
    /// One line, without its `\n`, under the port's bounds.
    fn line(&mut self, bytes: &[u8], over: bool) {
        if over || bytes.len() > MAX_TALLY_LINE_BYTES {
            self.complete = false;
            return;
        }
        match std::str::from_utf8(bytes) {
            Ok(text) if self.lines.len() < MAX_TALLY_LINES => self.lines.push(text.to_owned()),
            _ => self.complete = false,
        }
    }
}

/// The seams the tests use; empty outside them.
#[derive(Clone, Debug, Default)]
pub(crate) struct Hooks {
    /// While set, the thread stops in its read path, as a starved runner
    /// does.
    #[cfg(test)]
    pub(crate) stall: Arc<std::sync::atomic::AtomicBool>,
    /// When set, the kernel reads as one without `SO_PASSRIGHTS`.
    #[cfg(test)]
    pub(crate) no_pass_rights: Arc<std::sync::atomic::AtomicBool>,
}

impl Hooks {
    /// [`boneli_sys::init::refuse_descriptors`] on `fd`, but `Ok(false)`
    /// when a test says the kernel lacks the option.
    pub(crate) fn refuse_descriptors(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> boneli_sys::Result<bool> {
        #[cfg(test)]
        if self.no_pass_rights.load(Ordering::SeqCst) {
            return Ok(false);
        }
        boneli_sys::init::refuse_descriptors(fd)
    }

    /// [`boneli_sys::init::listen_refusing_descriptors`] at `path`, but
    /// `Ok(None)`, nothing bound, when a test says the kernel lacks the
    /// option.
    pub(crate) fn listen(
        &self,
        path: &std::path::Path,
    ) -> boneli_sys::Result<Option<UnixListener>> {
        #[cfg(test)]
        if self.no_pass_rights.load(Ordering::SeqCst) {
            return Ok(None);
        }
        boneli_sys::init::listen_refusing_descriptors(path)
    }

    fn before_read(&self) {
        #[cfg(test)]
        while self.stall.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Counts the session's thread as live until it ends, however it ends.
pub(crate) struct Alive(pub(crate) Arc<AtomicUsize>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One connection's unfinished line: at most one byte over the bound is
/// kept, the rest up to the next `\n` is dropped.
pub(crate) struct Connection {
    pub(crate) stream: UnixStream,
    pub(crate) line: Vec<u8>,
    pub(crate) over: bool,
}

/// How a read of one connection ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Read {
    /// Nothing more is there now; the connection stays.
    Open,
    /// The peer ended the stream, or the read failed (the record is then
    /// marked).
    Ended,
    /// The session read past [`MAX_TALLY_SESSION_BYTES`].
    Flooded,
}

impl Connection {
    pub(crate) fn new(stream: UnixStream) -> Connection {
        Connection {
            stream,
            line: Vec::new(),
            over: false,
        }
    }

    /// Feeds what was read; complete lines go to `kept`.
    fn feed(&mut self, bytes: &[u8], kept: &mut Kept) {
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line);
                kept.line(&line, self.over);
                self.over = false;
            } else if self.line.len() <= MAX_TALLY_LINE_BYTES {
                self.line.push(b);
            } else {
                self.over = true;
            }
        }
    }

    /// The bytes after the last `\n` are a line too.
    fn end(&mut self, kept: &mut Kept) {
        if !self.line.is_empty() || self.over {
            let line = std::mem::take(&mut self.line);
            kept.line(&line, self.over);
        }
    }

    /// Reads what is there through `receive_no_control`, never more than
    /// one byte past the session's cap: `read` counts the session's bytes
    /// so far. A read that carried ancillary data marks the record: with
    /// descriptors refused none should arrive.
    pub(crate) fn read(&mut self, read: &mut usize, shared: &Shared, hooks: &Hooks) -> Read {
        let mut buf = [0u8; READ_BYTES];
        loop {
            hooks.before_read();
            let room = (MAX_TALLY_SESSION_BYTES + 1)
                .saturating_sub(*read)
                .clamp(1, READ_BYTES);
            match receive_no_control(self.stream.as_fd(), &mut buf[..room]) {
                Ok(None) => return Read::Open,
                // The end of the stream: a stream socket carries ancillary
                // data only with bytes, so this read has none.
                Ok(Some(got)) if got.len == 0 => {
                    self.end(&mut shared.kept());
                    return Read::Ended;
                }
                Ok(Some(got)) => {
                    *read += got.len;
                    let mut kept = shared.kept();
                    if got.control {
                        kept.complete = false;
                    }
                    if *read > MAX_TALLY_SESSION_BYTES {
                        let keep = got.len - (*read - MAX_TALLY_SESSION_BYTES).min(got.len);
                        self.feed(&buf[..keep], &mut kept);
                        kept.complete = false;
                        return Read::Flooded;
                    }
                    self.feed(&buf[..got.len], &mut kept);
                }
                Err(_) => {
                    // A connection that failed did not deliver all it
                    // sent: nothing proves the record whole.
                    shared.mark_incomplete();
                    return Read::Ended;
                }
            }
        }
    }
}

/// The connections a session holds and the bytes it has read.
struct State {
    open: Vec<Connection>,
    read: usize,
}

/// Reads every connection that `poll` found ready, before anything is
/// accepted, so that a connection that ended frees its place first.
/// `true` once the session is flooded.
fn read_ready(found: &[Events], state: &mut State, shared: &Shared, hooks: &Hooks) -> bool {
    let mut flooded = false;
    let mut index = 0;
    let read = &mut state.read;
    state.open.retain_mut(|connection| {
        let events = found.get(index).copied().unwrap_or(Events::NONE);
        index += 1;
        if flooded || events.is_empty() {
            return true;
        }
        match connection.read(read, shared, hooks) {
            Read::Open => true,
            Read::Ended => false,
            Read::Flooded => {
                flooded = true;
                true
            }
        }
    });
    flooded
}

/// What [`accept_one`] did.
#[derive(Debug, PartialEq, Eq)]
enum Accepted {
    /// The backlog was empty, or the accept failed (the record marked).
    None,
    /// One connection was taken: held, or closed over the cap.
    One,
    /// One past [`MAX_TALLY_SESSION_ACCEPTS`]: the session stops.
    Flooded,
}

/// Accepts one connection from the backlog: under the cap it is held,
/// over it closed at once and the record marked. One at a time, so that
/// the connections that ended before the next one connected are read
/// first. Past [`MAX_TALLY_SESSION_ACCEPTS`] the connection is closed and
/// the session floods, as past its byte cap.
fn accept_one(listener: &UnixListener, state: &mut State, shared: &Shared) -> Accepted {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let count = shared.accepted.fetch_add(1, Ordering::SeqCst) + 1;
                if count > MAX_TALLY_SESSION_ACCEPTS {
                    shared.mark_incomplete();
                    drop(stream);
                    return Accepted::Flooded;
                }
                if state.open.len() >= MAX_TALLY_CONNECTIONS
                    || inline_out_of_band(stream.as_fd()).is_err()
                {
                    shared.mark_incomplete();
                    drop(stream);
                } else {
                    state.open.push(Connection::new(stream));
                }
                return Accepted::One;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Accepted::None,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                shared.mark_incomplete();
                return Accepted::None;
            }
        }
    }
}

/// What one round of the loop saw.
struct Round {
    accepted: bool,
    wake: bool,
    flooded: bool,
}

/// One round: waits up to `wait` for the connections, the listener and
/// the wake-up end, reads the ready connections, then accepts at most one
/// connection.
fn round(
    listener: &UnixListener,
    woken: &UnixStream,
    state: &mut State,
    shared: &Shared,
    hooks: &Hooks,
    wait: Duration,
) -> Round {
    let found: Vec<Events> = {
        let mut fds: Vec<PollFd<'_>> = state
            .open
            .iter()
            .map(|c| PollFd::new(c.stream.as_fd(), Events::READ))
            .collect();
        fds.push(PollFd::new(listener.as_fd(), Events::READ));
        fds.push(PollFd::new(woken.as_fd(), Events::READ));
        if poll(&mut fds, Some(wait)).is_err() {
            shared.mark_incomplete();
            return Round {
                accepted: false,
                wake: true,
                flooded: false,
            };
        }
        fds.iter().map(PollFd::found).collect()
    };
    let n = found.len();
    if read_ready(&found[..n - 2], state, shared, hooks) {
        return Round {
            accepted: false,
            wake: false,
            flooded: true,
        };
    }
    let wake = !found[n - 1].is_empty();
    let accepted = if found[n - 2].is_empty() {
        Accepted::None
    } else {
        accept_one(listener, state, shared)
    };
    Round {
        accepted: accepted == Accepted::One,
        wake,
        flooded: accepted == Accepted::Flooded,
    }
}

/// Waits until `close` wakes the thread, reading nothing.
fn wait_for_wake(woken: &UnixStream) {
    loop {
        let mut fds = [PollFd::new(woken.as_fd(), Events::READ)];
        match poll(&mut fds, Some(TICK)) {
            Ok(_) if !fds[0].found().is_empty() => return,
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

/// The session's loop: until `close` wakes it, rounds of reading the
/// ready connections and accepting the next one; then the rounds go on
/// without a wait until the backlog, every connection made before
/// `close`, is empty, and the connections are read until each has ended
/// or [`TALLY_CLOSE_WAIT_MS`] has passed. A session that reads past
/// [`MAX_TALLY_SESSION_BYTES`] or accepts past
/// [`MAX_TALLY_SESSION_ACCEPTS`] closes every connection and its listener
/// at once and only waits for `close`. It returns once every connection
/// and the listener are closed.
pub(crate) fn serve(listener: UnixListener, woken: UnixStream, shared: &Shared, hooks: &Hooks) {
    let mut state = State {
        open: Vec::new(),
        read: 0,
    };
    // The wake-up byte, or the end of the stream when `close`'s end is
    // gone, stays readable, so every later round sees it.
    loop {
        let seen = round(&listener, &woken, &mut state, shared, hooks, TICK);
        if seen.flooded {
            // The listener first: a writer that sees its connection end
            // must find no listener behind it.
            drop(listener);
            drop(state);
            wait_for_wake(&woken);
            return;
        }
        if seen.wake {
            break;
        }
    }
    loop {
        let seen = round(&listener, &woken, &mut state, shared, hooks, Duration::ZERO);
        if seen.flooded {
            drop(listener);
            drop(state);
            return;
        }
        if !seen.accepted {
            break;
        }
    }
    drop(listener);
    let deadline = Instant::now() + Duration::from_millis(TALLY_CLOSE_WAIT_MS);
    while !state.open.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let found: Vec<Events> = {
            let mut fds: Vec<PollFd<'_>> = state
                .open
                .iter()
                .map(|c| PollFd::new(c.stream.as_fd(), Events::READ))
                .collect();
            if poll(&mut fds, Some(left)).is_err() {
                shared.mark_incomplete();
                break;
            }
            fds.iter().map(PollFd::found).collect()
        };
        if read_ready(&found, &mut state, shared, hooks) {
            return;
        }
    }
    if !state.open.is_empty() {
        shared.mark_incomplete();
    }
}
