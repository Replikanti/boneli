//! Boneli adapter: the `Tally` port on Unix sockets (ADR-072 D12,
//! ADR-112 D1), the runner's broker that counts the planted cases'
//! executions outside the pod.
//!
//! [`UnixTally`] binds one socket per session, `t<n>.sock` in a directory
//! the caller gives (the runner's process directory), and serves it from
//! one thread with one `poll` loop over the listener and every connection
//! it holds, so the port's bounds are decided in one place and in the
//! order the kernel reports them:
//!
//! - a connection's end is read before the next connection is accepted,
//!   and a connection over [`MAX_TALLY_CONNECTIONS`] is accepted and closed
//!   at once, its bytes never read, the record marked;
//! - the listener refuses passed descriptors
//!   ([`boneli_sys::init::refuse_descriptors`], `SO_PASSRIGHTS` 0), so a
//!   writer that passes one fails in its own `sendmsg`; the option needs
//!   Linux 6.16, and on a kernel without it [`UnixTally::new`] and every
//!   `open` refuse ([`REQUIRED_KERNEL`]);
//! - every connection is read through
//!   [`boneli_sys::init::receive_no_control`] with
//!   [`boneli_sys::init::inline_out_of_band`] on it, so an out-of-band byte
//!   is an ordinary byte of the line and a read that still carried
//!   ancillary data marks the record;
//! - past [`MAX_TALLY_SESSION_BYTES`] read or [`MAX_TALLY_SESSION_ACCEPTS`]
//!   connections accepted the session stops reading, closes every
//!   connection and its listener, and the record is incomplete;
//! - nothing is ever written to a connection (ADR-050, D5).
//!
//! `close` wakes the thread, which reads the backlog and the open
//! connections for at most [`TALLY_CLOSE_WAIT_MS`]; `close` itself waits
//! at most that plus [`CLOSE_MARGIN_MS`] and otherwise returns the lines
//! read so far as an incomplete record, leaving the thread behind.
#![doc(test(attr(forbid(unsafe_code))))]

mod serve;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boneli_app::{
    Broker, BrokerName, TALLY_BROKER, TALLY_CLOSE_WAIT_MS, Tally, TallyError, TallyRecord,
    TallySession, TallySessionId,
};

pub use boneli_app::{MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES};

use crate::serve::{Hooks, Shared};

/// The most bytes one session reads, over all its connections: 16 MiB.
/// Past it the session stops reading, closes every connection and its
/// listener, and the record is incomplete (ADR-112, D1). A complete record
/// is at most 4,096 lines of 256 bytes and a `\n` each, 1,052,672 bytes,
/// and the contract's largest case is a line of 1 MiB and 8 bytes more,
/// so the cap is about 15.9 times the largest complete record; a cap at
/// or below 1,052,672 could cut one. Without a cap, a configuration that
/// writes to the socket for its whole wall time keeps one runner core
/// reading.
pub const MAX_TALLY_SESSION_BYTES: usize = 16_777_216;

/// The most connections one session accepts, held or closed over the
/// cap: [`MAX_TALLY_LINES`] + [`MAX_TALLY_CONNECTIONS`], 4,160. Past it
/// the session stops as past [`MAX_TALLY_SESSION_BYTES`] (ADR-112, D1). A
/// complete record has at most 4,096 lines, and a planted case writes its
/// line on a connection of its own, so a complete record needs at most
/// 4,096 connections; the 64 more leave room for one held open with
/// nothing written at each place of the connection cap. Without it a
/// writer that connects and closes without a byte is never charged:
/// about 90,000 such connections in 5 s cost the session's thread about
/// 2.1 s of CPU, twice the writer's (review of #339 PR 1, measured).
pub const MAX_TALLY_SESSION_ACCEPTS: u64 = (MAX_TALLY_LINES + MAX_TALLY_CONNECTIONS) as u64;

/// The kernel the adapter needs: `SO_PASSRIGHTS`, which keeps a pod's
/// descriptors out of the runner, came with Linux 6.16 (ADR-112, D1).
pub const REQUIRED_KERNEL: &str = "Linux 6.16";

/// Why the adapter cannot run on this host (ADR-112, D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// The kernel lacks `SO_PASSRIGHTS` ([`REQUIRED_KERNEL`]): it cannot
    /// refuse the descriptors a pod passes through the tally's socket, and
    /// the last close of one, which runs in the session's thread, can hold
    /// that thread past `close` and the pod's end.
    NoPassRights,
    /// The check itself failed.
    Check {
        /// What went wrong.
        detail: String,
    },
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostError::NoPassRights => write!(
                f,
                "the tally needs {REQUIRED_KERNEL} or later: this kernel cannot refuse \
                 descriptors passed to a socket (SO_PASSRIGHTS)"
            ),
            HostError::Check { detail } => {
                write!(f, "the tally could not check the kernel: {detail}")
            }
        }
    }
}

impl std::error::Error for HostError {}

/// The longest socket path: `sun_path` holds 108 bytes with its NUL.
pub const MAX_SOCKET_BYTES: usize = 107;

/// How much longer than [`TALLY_CLOSE_WAIT_MS`] `close` waits for the
/// session's thread: time for a starved runner to schedule the thread's
/// last round, the reason ADR-072 D12 gives for the 5 s itself. Past it
/// the thread is left behind (ADR-112, D1). With passed descriptors
/// refused, whose last close could hold it for a lingering socket's
/// linger time (ADR-062, D5 (c)), only a stall of the runner can.
pub const CLOSE_MARGIN_MS: u64 = 1_000;

/// Where [`UnixTally`] makes its sockets.
#[derive(Clone, Debug)]
pub struct UnixTallyConfig {
    /// An existing private directory, the runner's process directory. Each
    /// session takes `/t<n>.sock` beyond it, at most [`MAX_SOCKET_BYTES`]
    /// in all; a path that is longer, or where anything is already, is
    /// refused and left alone.
    pub sockets: PathBuf,
}

/// The `Tally` port on Unix sockets, one socket and one thread per
/// session. Dropping it ends every session still open, each within the
/// bound `close` has, and removes their sockets.
#[derive(Debug)]
pub struct UnixTally {
    config: UnixTallyConfig,
    next: AtomicU64,
    sessions: Mutex<BTreeMap<String, Running>>,
    /// Session threads that have not ended yet, left-behind ones included.
    live: Arc<AtomicUsize>,
    hooks: Hooks,
}

/// One session's thread and what `close` needs of it.
#[derive(Debug)]
struct Running {
    socket: PathBuf,
    shared: Arc<Shared>,
    wake: UnixStream,
    done: Receiver<()>,
    thread: JoinHandle<()>,
}

fn failed(detail: String) -> TallyError {
    TallyError::Failed { detail }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl UnixTally {
    /// An adapter that makes its sockets in `config.sockets`; nothing is
    /// bound before `open`. Refused with [`HostError::NoPassRights`] on a
    /// kernel older than [`REQUIRED_KERNEL`], found on a socket pair of
    /// its own, so a runner learns it before any build starts.
    pub fn new(config: UnixTallyConfig) -> Result<UnixTally, HostError> {
        UnixTally::with_hooks(config, 1, Hooks::default())
    }

    fn with_hooks(
        config: UnixTallyConfig,
        first: u64,
        hooks: Hooks,
    ) -> Result<UnixTally, HostError> {
        let (probe, _peer) = UnixStream::pair().map_err(|e| HostError::Check {
            detail: format!("a socket pair: {e}"),
        })?;
        match hooks.refuse_descriptors(probe.as_fd()) {
            Ok(true) => {}
            Ok(false) => return Err(HostError::NoPassRights),
            Err(e) => {
                return Err(HostError::Check {
                    detail: e.to_string(),
                });
            }
        }
        Ok(UnixTally {
            config,
            next: AtomicU64::new(first),
            sessions: Mutex::new(BTreeMap::new()),
            live: Arc::new(AtomicUsize::new(0)),
            hooks,
        })
    }

    /// How many sessions are open now: opened and not yet closed.
    pub fn open_sessions(&self) -> usize {
        lock(&self.sessions).len()
    }

    /// How many connections the open session has accepted so far, held or
    /// closed over the cap; `None` for a session not open. The contract
    /// test's writer waits on it, so that the order it makes connections
    /// in is the order the session sees them in.
    #[cfg(test)]
    fn accepted(&self, session: &TallySession) -> Option<u64> {
        lock(&self.sessions)
            .get(session.id.as_str())
            .map(|r| r.shared.accepted.load(Ordering::SeqCst))
    }

    /// The socket of session `n`: a path that fits a socket address and
    /// that nothing holds. What is there already is left alone.
    fn socket(&self, n: u64) -> Result<(PathBuf, String), TallyError> {
        let socket = self.config.sockets.join(format!("t{n}.sock"));
        let text = socket
            .to_str()
            .ok_or_else(|| failed(String::from("the socket path is not UTF-8")))?
            .to_owned();
        if text.len() > MAX_SOCKET_BYTES {
            return Err(failed(format!(
                "the socket path {text} has {} bytes, at most {MAX_SOCKET_BYTES}",
                text.len()
            )));
        }
        match fs::symlink_metadata(&socket) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((socket, text)),
            Err(e) => Err(failed(format!("{text}: {e}"))),
            Ok(_) => Err(failed(format!("{text} exists already"))),
        }
    }

    /// Starts the session's thread on a bound listener; on an error the
    /// caller removes the socket.
    fn start(&self, n: u64, listener: UnixListener) -> Result<Running, TallyError> {
        listener
            .set_nonblocking(true)
            .map_err(|e| failed(format!("a non-blocking listener: {e}")))?;
        // Before the session's path is handed out, so every connection
        // inherits it, also one that writes before it is accepted.
        match self.hooks.refuse_descriptors(listener.as_fd()) {
            Ok(true) => {}
            Ok(false) => return Err(failed(HostError::NoPassRights.to_string())),
            Err(e) => return Err(failed(format!("refusing passed descriptors: {e}"))),
        }
        let (wake, woken) =
            UnixStream::pair().map_err(|e| failed(format!("the wake-up pair: {e}")))?;
        woken
            .set_nonblocking(true)
            .map_err(|e| failed(format!("a non-blocking wake-up end: {e}")))?;
        let shared = Arc::new(Shared::new());
        let (done_tx, done) = mpsc::channel();
        let thread_shared = Arc::clone(&shared);
        let live = Arc::clone(&self.live);
        let hooks = self.hooks.clone();
        live.fetch_add(1, Ordering::SeqCst);
        let spawned = std::thread::Builder::new()
            .name(format!("tally-{n}"))
            .spawn(move || {
                let _alive = serve::Alive(live);
                serve::serve(listener, woken, &thread_shared, &hooks);
                // Every connection and the listener are closed by now, so
                // whoever waits on this has nothing left to wait for.
                let _ = done_tx.send(());
            });
        match spawned {
            Ok(thread) => Ok(Running {
                socket: PathBuf::new(),
                shared,
                wake,
                done,
                thread,
            }),
            Err(e) => {
                self.live.fetch_sub(1, Ordering::SeqCst);
                Err(failed(format!("the session's thread: {e}")))
            }
        }
    }
}

impl Tally for UnixTally {
    fn open(&self) -> Result<TallySession, TallyError> {
        let name = BrokerName::parse(TALLY_BROKER)
            .map_err(|e| failed(format!("the broker name {TALLY_BROKER}: {e}")))?;
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let (socket, text) = self.socket(n)?;
        // `bind` refuses a path that exists by now as well, and never
        // replaces it; from here on the path is this session's.
        let listener =
            UnixListener::bind(&socket).map_err(|e| failed(format!("bind {text}: {e}")))?;
        let mut running = match self.start(n, listener) {
            Ok(running) => running,
            Err(e) => {
                let _ = fs::remove_file(&socket);
                return Err(e);
            }
        };
        running.socket = socket;
        let id = TallySessionId::new(format!("tally-{n}"));
        lock(&self.sessions).insert(id.as_str().to_owned(), running);
        Ok(TallySession {
            id,
            broker: Broker { name, socket: text },
        })
    }

    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let mut running = lock(&self.sessions)
            .remove(session.id.as_str())
            .ok_or(TallyError::UnknownSession)?;
        wake(&mut running);
        stop(running, deadline())
    }
}

impl Drop for UnixTally {
    fn drop(&mut self) {
        let open: Vec<Running> = std::mem::take(&mut *lock(&self.sessions))
            .into_values()
            .collect();
        let mut open = open;
        // Every thread is woken first, so all of them share one bound.
        for running in &mut open {
            wake(running);
        }
        let until = deadline();
        for running in open {
            let _ = stop(running, until);
        }
    }
}

/// When a `close` woken now stops waiting for its thread.
fn deadline() -> Instant {
    Instant::now() + Duration::from_millis(TALLY_CLOSE_WAIT_MS + CLOSE_MARGIN_MS)
}

/// Tells the session's thread to finish: its end of the pair reads the
/// byte, or the end of the stream if the write fails; either wakes it.
fn wake(running: &mut Running) {
    let _ = running.wake.write_all(b"x");
}

/// Waits for the woken thread until `until`, then gives its record and
/// removes the socket. A thread that is not done by then is left behind
/// and the record is the lines read so far, incomplete.
fn stop(running: Running, until: Instant) -> Result<TallyRecord, TallyError> {
    let Running {
        socket,
        shared,
        wake,
        done,
        thread,
    } = running;
    let left = until.saturating_duration_since(Instant::now());
    let outcome = match done.recv_timeout(left) {
        Ok(()) => thread
            .join()
            .map_err(|_| failed(String::from("the session's thread panicked"))),
        Err(RecvTimeoutError::Disconnected) => {
            let _ = thread.join();
            Err(failed(String::from("the session's thread panicked")))
        }
        Err(RecvTimeoutError::Timeout) => {
            // Left behind: its descriptors stay with it until it ends.
            drop(thread);
            shared.mark_incomplete();
            Ok(())
        }
    };
    drop(wake);
    let _ = fs::remove_file(&socket);
    outcome?;
    Ok(shared.take())
}

#[cfg(test)]
mod tests;
