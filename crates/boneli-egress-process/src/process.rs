//! The sessions: one `boneli-egress` process each, its log drained from the
//! start and its end told apart.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use boneli_app::{
    Broker, BrokerName, Egress, EgressError, EgressRecord, EgressSession, EgressSessionId,
};

use crate::log::{is_start, record};

/// The broker name a pod connects through: the name the replica format's
/// prepare and the agent's job forward to (`boneli_replica_toml`'s
/// `EGRESS_BROKER`; no adapter depends on another, so `boneli-cli`'s test
/// compares the two).
pub const EGRESS_BROKER: &str = "egress";

/// The most bytes of a session's log, 64 MiB (ADR-093, D8): past it the
/// proxy is ended and the log is the prefix of exactly this length. The
/// longest records one connection writes are 325 bytes (`allowed`), 105
/// (`open`) and 113 (`close`), so it holds at least 123,589 connections.
pub const MAX_LOG_BYTES: usize = 67_108_864;

/// How long the proxy may take to its `start` record (ADR-093, D8): its
/// NAT64 discovery is one `getaddrinfo`, 28.0 s against three dead name
/// servers, the most glibc uses (ADR-006); twice that, rounded up.
pub const READY_BOUND: Duration = Duration::from_secs(60);

/// What is kept of the proxy's standard error: its last 64 KiB.
pub const STDERR_TAIL_BYTES: usize = 65_536;

/// The longest socket path: `sun_path` holds 108 bytes with its NUL.
pub const MAX_SOCKET_BYTES: usize = 107;

/// One read of the log: what a pipe holds by default.
const READ_BYTES: usize = 65_536;

/// The signal [`Child::kill`] sends.
const SIGKILL: i32 = 9;

/// What an [`EgressProcess`] starts and where.
#[derive(Clone, Debug)]
pub struct EgressProcessConfig {
    /// The `boneli-egress` binary.
    pub binary: PathBuf,
    /// An existing private directory the session sockets are made in. Each
    /// takes `/e<n>.sock` beyond it, at most [`MAX_SOCKET_BYTES`] in all.
    pub sockets: PathBuf,
    /// The operator's NAT64 prefixes, as `--nat64-prefix` takes them. They
    /// add to the discovered ones; the proxy discovers in any case
    /// (ADR-006, D4).
    pub nat64_prefixes: Vec<String>,
}

/// The two limits, apart so a test can shorten them.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    log_bytes: usize,
    ready: Duration,
}

/// How a finished session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// The proxy served until `finish` ended it; the log is whole.
    Whole,
    /// The log reached [`MAX_LOG_BYTES`]: the proxy was ended there and the
    /// log is the prefix of that length.
    Truncated,
    /// The proxy ended by itself before `finish`; the log is what it wrote
    /// until then.
    Exited {
        /// Its exit status, as the system names it.
        status: String,
        /// The last [`STDERR_TAIL_BYTES`] of its standard error.
        stderr: String,
    },
    /// Reading the log failed; the log is what was read until then.
    Unread {
        /// The read's error.
        why: String,
    },
}

impl fmt::Display for SessionEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionEnd::Whole => f.write_str("the log is whole"),
            SessionEnd::Truncated => write!(
                f,
                "its log passed {MAX_LOG_BYTES} bytes, so it was ended there and the log cut"
            ),
            SessionEnd::Exited { status, stderr } => {
                write!(f, "it ended by itself with {status}: {}", stderr.trim_end())
            }
            SessionEnd::Unread { why } => write!(f, "its log could not be read: {why}"),
        }
    }
}

/// A finished session: its log exactly as the proxy wrote it, and how it
/// ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finished {
    /// The bytes of the proxy's standard output.
    pub log: Vec<u8>,
    /// How the session ended.
    pub end: SessionEnd,
}

/// The `Egress` port over the `boneli-egress` binary, one process per
/// session. Dropping it ends every session still open.
#[derive(Debug)]
pub struct EgressProcess {
    config: EgressProcessConfig,
    bounds: Bounds,
    next: AtomicU64,
    sessions: Mutex<BTreeMap<String, Session>>,
}

/// A running proxy.
#[derive(Debug)]
struct Session {
    proxy: Proxy,
    socket: PathBuf,
    hosts: Vec<String>,
}

/// A proxy process and the threads that read its two streams.
#[derive(Debug)]
struct Proxy {
    /// Shared with the drain, which ends the process at the log cap.
    child: Arc<Mutex<Child>>,
    drain: JoinHandle<Drained>,
    stderr: JoinHandle<Vec<u8>>,
}

/// What the drain read and why it stopped.
#[derive(Debug)]
struct Drained {
    log: Vec<u8>,
    stop: Stop,
}

#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// The proxy's end of the pipe closed.
    Eof,
    /// The log passed the cap.
    Cap,
    /// A read failed.
    Error(String),
}

fn failed(detail: String) -> EgressError {
    EgressError::Failed { detail }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl EgressProcess {
    /// An adapter that starts `config.binary`; nothing runs before `open`.
    pub fn new(config: EgressProcessConfig) -> EgressProcess {
        EgressProcess::with_bounds(
            config,
            Bounds {
                log_bytes: MAX_LOG_BYTES,
                ready: READY_BOUND,
            },
        )
    }

    fn with_bounds(config: EgressProcessConfig, bounds: Bounds) -> EgressProcess {
        EgressProcess {
            config,
            bounds,
            next: AtomicU64::new(1),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Ends the session and gives its log with how it ended, whatever that
    /// is. A session already finished or closed, or never opened, is
    /// [`EgressError::UnknownSession`].
    pub fn finish(&self, session: &EgressSession) -> Result<Finished, EgressError> {
        Ok(self.take(session)?.finish())
    }

    /// The running session, which is unknown from here on.
    fn take(&self, session: &EgressSession) -> Result<Session, EgressError> {
        lock(&self.sessions)
            .remove(session.id.as_str())
            .ok_or(EgressError::UnknownSession)
    }

    /// The socket of session `n`: a name never used before, at a path that
    /// fits a socket address and that nothing holds. What is there already
    /// is left alone; the proxy would refuse it too (ADR-006, D1).
    fn socket(&self, n: u64) -> Result<(PathBuf, String), EgressError> {
        let socket = self.config.sockets.join(format!("e{n}.sock"));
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
}

impl Egress for EgressProcess {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if hosts.is_empty() {
            return Err(EgressError::NoHosts);
        }
        let name = BrokerName::parse(EGRESS_BROKER)
            .map_err(|e| failed(format!("the broker name {EGRESS_BROKER}: {e}")))?;
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let (socket, text) = self.socket(n)?;
        let proxy = Proxy::start(&self.config, self.bounds, &socket, hosts)?;
        let id = EgressSessionId::new(format!("egress-{n}"));
        lock(&self.sessions).insert(
            id.as_str().to_owned(),
            Session {
                proxy,
                socket,
                hosts: hosts.to_vec(),
            },
        );
        Ok(EgressSession {
            id,
            broker: Broker { name, socket: text },
        })
    }

    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let mut running = self.take(session)?;
        let hosts = std::mem::take(&mut running.hosts);
        let finished = running.finish();
        match finished.end {
            SessionEnd::Whole => Ok(record(finished.log, &hosts)),
            end => Err(failed(end.to_string())),
        }
    }
}

impl Drop for EgressProcess {
    fn drop(&mut self) {
        for (_, session) in std::mem::take(&mut *lock(&self.sessions)) {
            session.finish();
        }
    }
}

impl Session {
    fn finish(self) -> Finished {
        let (finished, _) = self.proxy.end();
        // Ours: `open` found nothing at the path, and the `start` record
        // came after this proxy's bind.
        let _ = fs::remove_file(&self.socket);
        finished
    }
}

impl Proxy {
    /// Starts the binary on `socket` with `hosts` as its allowlist and
    /// waits for its `start` record. On an error nothing is left running.
    fn start(
        config: &EgressProcessConfig,
        bounds: Bounds,
        socket: &Path,
        hosts: &[String],
    ) -> Result<Proxy, EgressError> {
        let mut command = Command::new(&config.binary);
        command.arg("--socket").arg(socket);
        for host in hosts {
            command.arg("--allow").arg(host);
        }
        for prefix in &config.nat64_prefixes {
            command.arg("--nat64-prefix").arg(prefix);
        }
        // The proxy parses hostile bytes: it gets nothing of the runner's
        // environment, which it has no use for.
        let mut child = command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| failed(format!("start {}: {e}", config.binary.display())))?;
        let streams = (child.stdout.take(), child.stderr.take());
        let child = Arc::new(Mutex::new(child));
        let (started, start) = mpsc::channel();
        let threads = match streams {
            (Some(stdout), Some(stderr)) => {
                let cap = bounds.log_bytes;
                let at_cap = Arc::clone(&child);
                thread::Builder::new()
                    .name(String::from("egress-log"))
                    .spawn(move || {
                        drain(stdout, cap, started, || {
                            let _ = lock(&at_cap).kill();
                        })
                    })
                    .and_then(|log| {
                        thread::Builder::new()
                            .name(String::from("egress-stderr"))
                            .spawn(move || tail(stderr, STDERR_TAIL_BYTES))
                            .map(|stderr| (log, stderr))
                    })
            }
            _ => Err(io::Error::other("the egress has no pipes")),
        };
        let (drain, stderr) = match threads {
            Ok(threads) => threads,
            Err(e) => {
                let mut child = lock(&child);
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(format!("the threads that read the egress: {e}")));
            }
        };
        let proxy = Proxy {
            child,
            drain,
            stderr,
        };
        let why = match start.recv_timeout(bounds.ready) {
            Ok(true) => return Ok(proxy),
            Ok(false) => String::from("its first line is no start record of version 1"),
            Err(RecvTimeoutError::Timeout) => {
                format!("no start record within {:?}", bounds.ready)
            }
            Err(RecvTimeoutError::Disconnected) => String::from("it ended before its start record"),
        };
        let (finished, stderr) = proxy.end();
        let status = match finished.end {
            SessionEnd::Exited { status, .. } => format!(" ({status})"),
            _ => String::new(),
        };
        Err(failed(format!(
            "the egress did not start: {why}{status}: {}",
            stderr.trim_end()
        )))
    }

    /// Ends the process, if it has not ended, and joins both readers: the
    /// log, how the session ended and the tail of standard error.
    fn end(self) -> (Finished, String) {
        let exit = {
            let mut child = lock(&self.child);
            let before = child.try_wait();
            let _ = child.kill();
            match (before, child.wait()) {
                (Ok(None), Ok(status)) if status.signal() == Some(SIGKILL) => None,
                (_, Ok(status)) => Some(status.to_string()),
                (_, Err(e)) => Some(format!("an unknown status ({e})")),
            }
        };
        let drained = self.drain.join().unwrap_or_else(|_| Drained {
            log: Vec::new(),
            stop: Stop::Error(String::from("the thread that read it panicked")),
        });
        let stderr = self.stderr.join().unwrap_or_default();
        let stderr = String::from_utf8_lossy(&stderr).into_owned();
        let end = match (drained.stop, exit) {
            (Stop::Cap, _) => SessionEnd::Truncated,
            (Stop::Error(why), _) => SessionEnd::Unread { why },
            (Stop::Eof, Some(status)) => SessionEnd::Exited {
                status,
                stderr: stderr.clone(),
            },
            (Stop::Eof, None) => SessionEnd::Whole,
        };
        let finished = Finished {
            log: drained.log,
            end,
        };
        (finished, stderr)
    }
}

/// Reads `out` to its end, or to one byte past `cap`, where it calls `stop`
/// and keeps the prefix of `cap` bytes. Says on `started` whether the first
/// line is the `start` record, once it is there; a stream that ends before
/// drops the sender.
fn drain(mut out: impl Read, cap: usize, started: Sender<bool>, stop: impl Fn()) -> Drained {
    let mut log = Vec::new();
    let mut started = Some(started);
    let mut chunk = vec![0; READ_BYTES];
    loop {
        let n = match out.read(&mut chunk) {
            Ok(0) => {
                return Drained {
                    log,
                    stop: Stop::Eof,
                };
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                stop();
                return Drained {
                    log,
                    stop: Stop::Error(e.to_string()),
                };
            }
        };
        let before = log.len();
        let room = cap - before;
        log.extend_from_slice(&chunk[..n.min(room)]);
        if let Some(sender) = started.take() {
            match log[before..].iter().position(|&b| b == b'\n') {
                // `open` may have given up meanwhile.
                Some(at) => drop(sender.send(is_start(&log[..before + at]))),
                None => started = Some(sender),
            }
        }
        if n > room {
            stop();
            return Drained {
                log,
                stop: Stop::Cap,
            };
        }
    }
}

/// The last `keep` bytes of `from`, read to its end or first error.
fn tail(mut from: impl Read, keep: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        match from.read(&mut chunk) {
            Ok(0) => return kept,
            Ok(n) => {
                kept.extend_from_slice(&chunk[..n]);
                if kept.len() > keep {
                    kept.drain(..kept.len() - keep);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return kept,
        }
    }
}

#[cfg(test)]
mod tests;
