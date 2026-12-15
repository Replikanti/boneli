//! `SocketTally`: the `Tally` port (ADR-072, D12) on real Unix sockets,
//! the test adapter the env builder's pod runs use until the runner's own
//! (#32). Each session binds a socket of its own and serves it from one
//! thread with one `poll` loop over the listener and every connection it
//! holds, so the port's bounds are decided in one place and in the order
//! the kernel reports them: a connection's end is read before the next
//! connection is accepted, and a connection over
//! [`MAX_TALLY_CONNECTIONS`] is accepted and closed at once, its bytes
//! never read.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boneli_app::{
    Broker, BrokerName, MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES, TALLY_BROKER,
    TALLY_CLOSE_WAIT_MS, Tally, TallyError, TallyRecord, TallySession, TallySessionId,
};
use boneli_sys::init::{Events, PollFd, poll};

/// The longest socket path the kernel takes is 107 bytes; a deep target
/// directory passes it, so the sockets then lie under the runtime
/// directory, as the egress's do (`egress.rs`).
const SHORT_PATH: usize = 90;

/// How long one `poll` waits before the loop looks at its stop flag: the
/// wake-up byte of `close` ends a wait at once, so this only bounds a
/// missed wake-up.
const TICK: Duration = Duration::from_millis(200);

/// One session's thread and its wake-up end.
struct Running {
    socket: PathBuf,
    accepted: Arc<AtomicU64>,
    wake: UnixStream,
    thread: JoinHandle<TallyRecord>,
}

/// Tally sessions on Unix sockets in a directory of the test's own.
pub struct SocketTally {
    dir: PathBuf,
    next: AtomicU64,
    sessions: Mutex<BTreeMap<String, Running>>,
    /// Every closed session's record, in the order closed.
    closed: Mutex<Vec<TallyRecord>>,
}

impl SocketTally {
    /// Sessions with their sockets in `dir`, made afresh with mode 0700,
    /// or under the runtime directory when `dir` is too deep for a socket
    /// path; `tag` names that fallback.
    pub fn new(dir: PathBuf, tag: &str) -> SocketTally {
        let dir = if dir.as_os_str().len() > SHORT_PATH {
            std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join(format!("bacc-{tag}-{}", std::process::id()))
        } else {
            dir
        };
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("the tally directory");
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("chmod the tally directory");
        SocketTally {
            dir,
            next: AtomicU64::new(1),
            sessions: Mutex::new(BTreeMap::new()),
            closed: Mutex::new(Vec::new()),
        }
    }

    /// How many connections the open session has accepted so far, held or
    /// closed over the cap; `None` for a session not open. A test's writer
    /// waits on it, so that the order the test makes its connections in is
    /// the order the session sees them in (the contract's
    /// `connections-are-bounded` holds connections, writes one more and
    /// then ends the held ones, which a session that accepts later could
    /// not tell apart).
    pub fn accepted(&self, session: &TallySession) -> Option<u64> {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session.id.as_str())
            .map(|r| r.accepted.load(Ordering::SeqCst))
    }

    /// Every closed session's record, in the order closed.
    pub fn closed(&self) -> Vec<TallyRecord> {
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many sessions are open now.
    pub fn open_sessions(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl Drop for SocketTally {
    fn drop(&mut self) {
        let open: Vec<Running> =
            std::mem::take(&mut *self.sessions.lock().unwrap_or_else(PoisonError::into_inner))
                .into_values()
                .collect();
        for running in open {
            let _ = stop(running);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn failed(detail: String) -> TallyError {
    TallyError::Failed { detail }
}

/// Wakes the session's thread, waits for its record and removes the
/// socket.
fn stop(running: Running) -> Result<TallyRecord, TallyError> {
    let Running {
        socket,
        accepted: _,
        mut wake,
        thread,
    } = running;
    // The thread's end of the pair reads the byte or the end of the
    // stream; either wakes it.
    let _ = wake.write_all(b"x");
    drop(wake);
    let record = thread
        .join()
        .map_err(|_| failed("the session's thread panicked".to_owned()))?;
    let _ = fs::remove_file(&socket);
    Ok(record)
}

impl Tally for SocketTally {
    fn open(&self) -> Result<TallySession, TallyError> {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let socket = self.dir.join(format!("t{n}.sock"));
        let listener = UnixListener::bind(&socket)
            .map_err(|e| failed(format!("bind {}: {e}", socket.display())))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| failed(format!("a non-blocking listener: {e}")))?;
        let (wake, woken) =
            UnixStream::pair().map_err(|e| failed(format!("the wake-up pair: {e}")))?;
        woken
            .set_nonblocking(true)
            .map_err(|e| failed(format!("a non-blocking wake-up end: {e}")))?;
        let accepted = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&accepted);
        let thread = std::thread::Builder::new()
            .name(format!("tally-{n}"))
            .spawn(move || serve(listener, woken, &counter))
            .map_err(|e| failed(format!("the session's thread: {e}")))?;
        let path = socket
            .to_str()
            .ok_or_else(|| failed("the socket path is not UTF-8".to_owned()))?
            .to_owned();
        let id = TallySessionId::new(format!("tally-{n}"));
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id.as_str().to_owned(),
                Running {
                    socket,
                    accepted,
                    wake,
                    thread,
                },
            );
        Ok(TallySession {
            id,
            broker: Broker {
                name: BrokerName::parse(TALLY_BROKER).expect("the tally broker's name"),
                socket: path,
            },
        })
    }

    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let running = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session.id.as_str())
            .ok_or(TallyError::UnknownSession)?;
        let record = stop(running)?;
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Ok(record)
    }
}

/// One connection's unfinished line: at most one byte over the bound is
/// kept, the rest up to the next `\n` is dropped.
struct Connection {
    stream: UnixStream,
    line: Vec<u8>,
    over: bool,
}

/// What a session has kept so far.
struct Kept {
    lines: Vec<String>,
    complete: bool,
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

impl Connection {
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

    /// Reads what is there; `true` once the peer has ended the stream or
    /// it failed.
    fn read(&mut self, kept: &mut Kept) -> bool {
        let mut buf = [0u8; 8192];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.end(kept);
                    return true;
                }
                Ok(n) => self.feed(&buf[..n], kept),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    // A connection that failed did not deliver all it
                    // sent: nothing proves the record whole.
                    kept.complete = false;
                    return true;
                }
            }
        }
    }
}

/// What one accept found.
enum Accepted {
    /// A connection was taken: held, or over the cap and closed.
    One,
    /// The backlog is empty.
    None,
}

/// Accepts one connection from the backlog: under the cap it is held,
/// over it closed at once and the record marked. One at a time, so that
/// the connections that ended before the next one connected are read
/// first: a writer that closes its connections and then connects again
/// finds its places free.
fn accept_one(
    listener: &UnixListener,
    open: &mut Vec<Connection>,
    kept: &mut Kept,
    accepted: &AtomicU64,
) -> Accepted {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                accepted.fetch_add(1, Ordering::SeqCst);
                if open.len() >= MAX_TALLY_CONNECTIONS || stream.set_nonblocking(true).is_err() {
                    kept.complete = false;
                    drop(stream);
                } else {
                    open.push(Connection {
                        stream,
                        line: Vec::new(),
                        over: false,
                    });
                }
                return Accepted::One;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Accepted::None,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                kept.complete = false;
                return Accepted::None;
            }
        }
    }
}

/// Reads every connection that `poll` found ready, before anything is
/// accepted, so that a connection that ended frees its place first.
fn read_ready(found: &[Events], open: &mut Vec<Connection>, kept: &mut Kept) {
    let mut index = 0;
    open.retain_mut(|connection| {
        let events = found.get(index).copied().unwrap_or(Events::NONE);
        index += 1;
        if events.is_empty() {
            return true;
        }
        !connection.read(kept)
    });
}

/// What one round of the loop saw.
struct Round {
    listener: bool,
    wake: bool,
}

/// One round: waits up to `wait` for the connections, the listener and
/// the wake-up end, reads the ready connections, then accepts at most one
/// connection.
fn round(
    listener: &UnixListener,
    woken: &UnixStream,
    open: &mut Vec<Connection>,
    kept: &mut Kept,
    accepted: &AtomicU64,
    wait: Duration,
) -> Round {
    let found: Vec<Events> = {
        let mut fds: Vec<PollFd<'_>> = open
            .iter()
            .map(|c| PollFd::new(c.stream.as_fd(), Events::READ))
            .collect();
        fds.push(PollFd::new(listener.as_fd(), Events::READ));
        fds.push(PollFd::new(woken.as_fd(), Events::READ));
        if poll(&mut fds, Some(wait)).is_err() {
            kept.complete = false;
            return Round {
                listener: false,
                wake: true,
            };
        }
        fds.iter().map(PollFd::found).collect()
    };
    let n = found.len();
    read_ready(&found[..n - 2], open, kept);
    let mut seen = Round {
        listener: !found[n - 2].is_empty(),
        wake: !found[n - 1].is_empty(),
    };
    if seen.listener {
        seen.listener = matches!(accept_one(listener, open, kept, accepted), Accepted::One);
    }
    seen
}

/// The session's loop: until `close` wakes it, rounds of reading the
/// ready connections and accepting the next one; then the rounds go on
/// without a wait until the backlog, every connection made before
/// `close`, is empty, and the connections are read until each has ended
/// or [`TALLY_CLOSE_WAIT_MS`] has passed.
fn serve(listener: UnixListener, woken: UnixStream, accepted: &AtomicU64) -> TallyRecord {
    let mut kept = Kept {
        lines: Vec::new(),
        complete: true,
    };
    let mut open: Vec<Connection> = Vec::new();
    // The wake-up byte, or the end of the stream when `close`'s end is
    // gone, stays readable, so every later round sees it.
    while !round(&listener, &woken, &mut open, &mut kept, accepted, TICK).wake {}
    while round(
        &listener,
        &woken,
        &mut open,
        &mut kept,
        accepted,
        Duration::ZERO,
    )
    .listener
    {}
    drop(listener);
    let deadline = Instant::now() + Duration::from_millis(TALLY_CLOSE_WAIT_MS);
    while !open.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let found: Vec<Events> = {
            let mut fds: Vec<PollFd<'_>> = open
                .iter()
                .map(|c| PollFd::new(c.stream.as_fd(), Events::READ))
                .collect();
            if poll(&mut fds, Some(left)).is_err() {
                kept.complete = false;
                break;
            }
            fds.iter().map(PollFd::found).collect()
        };
        read_ready(&found, &mut open, &mut kept);
    }
    if !open.is_empty() {
        kept.complete = false;
    }
    TallyRecord {
        lines: kept.lines,
        complete: kept.complete,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, Instant};

    use boneli_sys::init::{Events, PollFd, poll};

    use super::{Connection, Kept, serve};

    /// QA survivor T5 of #276: a connection whose read fails delivered
    /// less than it sent, so the record is not whole. The peer closes with
    /// bytes of ours unread, so the read after its line is `ECONNRESET`.
    ///
    /// The kernel resets our end only when the last descriptor of the
    /// peer's socket is closed, not when `theirs` is dropped: a child
    /// that another test thread of this binary forked and that has not
    /// reached its `exec` yet (the fixture `git` runs) holds a copy of
    /// every descriptor until `exec` closes it. The test holds such a
    /// copy itself (`held`), so the read while it lives finds the line
    /// and then nothing, not an end, and the record still whole. Once
    /// the copy is closed it waits for the reset with `poll`, as `serve`
    /// does, and the read then ends the connection through its error and
    /// marks the record.
    #[test]
    fn a_failed_read_marks_the_record() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        (&ours).write_all(b"unread\n").expect("write to the peer");
        theirs.write_all(b"tok load\n").expect("write a line");
        let held = theirs.try_clone().expect("a copy of the peer");
        drop(theirs);
        ours.set_nonblocking(true).expect("nonblocking");
        let mut kept = Kept {
            lines: Vec::new(),
            complete: true,
        };
        let mut connection = Connection {
            stream: ours,
            line: Vec::new(),
            over: false,
        };
        assert!(!connection.read(&mut kept), "an open peer read as ended");
        assert_eq!(kept.lines, ["tok load"]);
        assert!(kept.complete, "an open peer marked the record");
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "the reset connection never ended");
            let mut fds = [PollFd::new(connection.stream.as_fd(), Events::READ)];
            poll(&mut fds, Some(left)).expect("poll");
            if !fds[0].found().is_empty() {
                break;
            }
        }
        // Nothing but the reset can wake the poll: the line is read.
        assert!(connection.read(&mut kept), "the reset read as no end");
        assert_eq!(kept.lines, ["tok load"]);
        assert!(!kept.complete, "a reset connection left the record whole");
    }

    /// QA survivor T6 of #276: connections still in the backlog when
    /// `close` wakes the loop are accepted and read, not dropped with the
    /// listener. The backlog is filled and the wake byte sent before the
    /// loop starts, so its first round sees the wake-up.
    #[test]
    fn the_backlog_at_close_is_read() {
        let dir = std::env::temp_dir().join(format!("bacc-tally-t6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("a directory");
        let path = dir.join("t.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        for k in 0..10 {
            let mut writer = UnixStream::connect(&path).expect("connect");
            writer
                .write_all(format!("tok line {k}\n").as_bytes())
                .expect("write");
        }
        let (wake, woken) = UnixStream::pair().expect("a pair");
        (&wake).write_all(b"x").expect("wake");
        let accepted = AtomicU64::new(0);
        let record = serve(listener, woken, &accepted);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(record.complete);
        assert_eq!(record.lines.len(), 10, "{:?}", record.lines);
    }
}
