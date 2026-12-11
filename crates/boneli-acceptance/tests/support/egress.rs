//! The real egress proxy (ADR-006) on a socket of its own, its connection
//! log in a file: the replica test's `npm ci` and the live run of the
//! Claude Code adapter go through it. [`EgressProcess`] is the `Egress`
//! port of the env builder (ADR-072, D8) over the same binary: one proxy
//! process per session, until the runner's own adapter (#32).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    Broker, BrokerName, Egress as EgressPort, EgressError, EgressRecord, EgressSession,
    EgressSessionId,
};

use super::Scratch;

/// The variable that names the egress proxy's binary.
pub const EGRESS_VAR: &str = "BONELI_EGRESS_BINARY";

/// How the variable's binary is made.
pub const EGRESS_BUILD: &str = "the egress proxy (cargo build --release --locked -p boneli-egress)";

/// How long the egress may take to bind its socket (a hang bound).
const EGRESS_READY: Duration = Duration::from_secs(10);

/// The real egress proxy on a socket of its own, its log in a file.
pub struct Egress {
    child: Child,
    pub socket: PathBuf,
    log: PathBuf,
    dir: PathBuf,
}

impl Egress {
    /// Starts `binary` with `--allow` for each entry of `allow`; `tag`
    /// names the runtime directory a deep scratch path falls back to.
    pub fn start(binary: &Path, scratch: &Scratch, tag: &str, allow: &[String]) -> Egress {
        Egress::start_logged(binary, scratch, scratch, tag, allow)
    }

    /// [`Egress::start`] with its log and stderr under `logs`.
    pub fn start_logged(
        binary: &Path,
        scratch: &Scratch,
        logs: &Scratch,
        tag: &str,
        allow: &[String],
    ) -> Egress {
        // A socket address holds 107 bytes; a deep target directory passes
        // it, so the socket then lies in the runtime directory.
        let mut dir = scratch.path("egress");
        if dir.as_os_str().len() > 90 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            dir = base.join(format!("bacc-{tag}-{}", std::process::id()));
        }
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("the egress directory");
        let socket = dir.join("egress.sock");
        let log = logs.path("egress.log");
        let mut command = std::process::Command::new(binary);
        command.arg("--socket").arg(&socket);
        for entry in allow {
            command.arg("--allow").arg(entry);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(fs::File::create(&log).expect("the egress log"))
            .stderr(fs::File::create(logs.path("egress.err")).expect("the egress stderr"))
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", binary.display()));
        let mut egress = Egress {
            child,
            socket,
            log,
            dir,
        };
        let started = Instant::now();
        while !egress.socket.exists() {
            if let Ok(Some(status)) = egress.child.try_wait() {
                panic!(
                    "the egress exited with {status}: {}",
                    fs::read_to_string(logs.path("egress.err")).unwrap_or_default()
                );
            }
            assert!(
                started.elapsed() < EGRESS_READY,
                "the egress did not bind within {EGRESS_READY:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        egress
    }

    /// The socket's path as a string.
    pub fn socket_str(&self) -> &str {
        self.socket.to_str().expect("a UTF-8 path")
    }

    /// The records of one kind in the connection log, as their fields.
    pub fn records(&self, kind: &str) -> Vec<String> {
        fs::read_to_string(&self.log)
            .expect("the egress log")
            .lines()
            .filter_map(|l| l.strip_prefix(kind)?.strip_prefix(' ').map(str::to_owned))
            .collect()
    }

    /// The value of `key` in a record's fields, or `""`.
    pub fn field<'a>(record: &'a str, key: &str) -> &'a str {
        record
            .split(' ')
            .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or("")
    }
}

impl Drop for Egress {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The broker name a prepare pod connects through (`boneli-replica-toml`'s
/// `EGRESS_BROKER`; a support module of both targets names it here).
const EGRESS_BROKER: &str = "egress";

/// One session's proxy.
struct Session {
    child: Child,
    socket: PathBuf,
    log: PathBuf,
    hosts: Vec<String>,
}

/// The `Egress` port over the real `boneli-egress`: `open` starts the
/// binary with exactly the session's hosts as `--allow` and its own socket
/// and log, `close` stops it and reads the log. A connection is an
/// `allowed` record, a CONNECT the proxy let through to the host, whether
/// or not the tunnel then opened (the record is written before the name is
/// resolved, ADR-006 D8): it is what the prepare tried, which is what the
/// builder adopts. A refused host is a `refused` record, listed once.
pub struct EgressProcess {
    binary: PathBuf,
    sockets: PathBuf,
    logs: PathBuf,
    next: AtomicU64,
    sessions: Mutex<BTreeMap<String, Session>>,
    /// Every closed session's record, in the order closed.
    closed: Mutex<Vec<EgressRecord>>,
}

impl EgressProcess {
    /// Sessions of `binary`, their sockets under `scratch` or in a short
    /// directory of their own (`tag` names it), since a socket path holds
    /// 107 bytes; their logs under `logs`.
    pub fn new(binary: &Path, scratch: &Scratch, logs: &Scratch, tag: &str) -> EgressProcess {
        let mut sockets = scratch.path(&format!("{tag}-sockets"));
        if sockets.as_os_str().len() > 90 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            sockets = base.join(format!("bacc-{tag}-{}", std::process::id()));
        }
        let _ = fs::remove_dir_all(&sockets);
        fs::create_dir(&sockets).expect("the egress sessions' socket directory");
        let logs = logs.path(&format!("{tag}-logs"));
        fs::create_dir(&logs).expect("the egress sessions' log directory");
        EgressProcess {
            binary: binary.to_path_buf(),
            sockets,
            logs,
            next: AtomicU64::new(1),
            sessions: Mutex::new(BTreeMap::new()),
            closed: Mutex::new(Vec::new()),
        }
    }

    /// Every closed session's record, in the order closed.
    pub fn closed(&self) -> Vec<EgressRecord> {
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for EgressProcess {
    fn drop(&mut self) {
        let open =
            std::mem::take(&mut *self.sessions.lock().unwrap_or_else(PoisonError::into_inner));
        for (_, mut session) in open {
            let _ = session.child.kill();
            let _ = session.child.wait();
        }
        let _ = fs::remove_dir_all(&self.sockets);
    }
}

/// The record of a session's log: the `allowed` records per host of
/// `hosts`, in that order, and each `refused` host once, in the order
/// first refused.
pub fn egress_record(log: Vec<u8>, hosts: &[String]) -> EgressRecord {
    let text = String::from_utf8_lossy(&log).into_owned();
    let endpoint = |record: &str| {
        format!(
            "{}:{}",
            Egress::field(record, "host"),
            Egress::field(record, "port")
        )
    };
    let records = |kind: &str| -> Vec<String> {
        text.lines()
            .filter_map(|l| l.strip_prefix(kind)?.strip_prefix(' ').map(&endpoint))
            .collect()
    };
    let allowed = records("allowed");
    let connections = hosts
        .iter()
        .map(|h| (h.clone(), allowed.iter().filter(|a| *a == h).count() as u64))
        .collect();
    let mut refused: Vec<String> = Vec::new();
    for host in records("refused") {
        if !refused.contains(&host) {
            refused.push(host);
        }
    }
    EgressRecord {
        log,
        connections,
        refused,
    }
}

fn failed(detail: String) -> EgressError {
    EgressError::Failed { detail }
}

impl EgressPort for EgressProcess {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        if hosts.is_empty() {
            return Err(EgressError::NoHosts);
        }
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let socket = self.sockets.join(format!("e{n}.sock"));
        let log = self.logs.join(format!("e{n}.log"));
        let err = self.logs.join(format!("e{n}.err"));
        let mut command = std::process::Command::new(&self.binary);
        command.arg("--socket").arg(&socket);
        for host in hosts {
            command.arg("--allow").arg(host);
        }
        let stdout = fs::File::create(&log).map_err(|e| failed(format!("the log: {e}")))?;
        let stderr = fs::File::create(&err).map_err(|e| failed(format!("the stderr: {e}")))?;
        let mut child = command
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .map_err(|e| failed(format!("start {}: {e}", self.binary.display())))?;
        let started = Instant::now();
        while !socket.exists() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(failed(format!(
                    "the egress exited with {status}: {}",
                    fs::read_to_string(&err).unwrap_or_default()
                )));
            }
            if started.elapsed() >= EGRESS_READY {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(format!(
                    "the egress did not bind within {EGRESS_READY:?}"
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let path = socket
            .to_str()
            .ok_or_else(|| failed("the socket path is not UTF-8".to_owned()))?
            .to_owned();
        let id = EgressSessionId::new(format!("egress-{n}"));
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id.as_str().to_owned(),
                Session {
                    child,
                    socket,
                    log,
                    hosts: hosts.to_vec(),
                },
            );
        Ok(EgressSession {
            id,
            broker: Broker {
                name: BrokerName::parse(EGRESS_BROKER).expect("the egress broker's name"),
                socket: path,
            },
        })
    }

    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let mut running = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session.id.as_str())
            .ok_or(EgressError::UnknownSession)?;
        // Each record is written and flushed whole as it happens
        // (`StdoutSink`), so a kill loses no line the log had.
        let _ = running.child.kill();
        let _ = running.child.wait();
        let _ = fs::remove_file(&running.socket);
        let log = fs::read(&running.log).map_err(|e| failed(format!("the log: {e}")))?;
        let record = egress_record(log, &running.hosts);
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Ok(record)
    }
}
