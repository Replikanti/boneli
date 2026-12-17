//! The real egress proxy (ADR-006) on a socket of its own, its connection
//! log in a file: the replica test's `npm ci` and the live run of the
//! Claude Code adapter go through it. [`RecordedEgress`] is the `Egress`
//! port of the env builder (ADR-072, D8) over the same binary: the
//! runner's own adapter, one proxy process per session.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{Egress as EgressPort, EgressError, EgressRecord, EgressSession};
use boneli_egress_process::{EgressProcess, EgressProcessConfig};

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

/// The `Egress` port of the env builder, the runner's own adapter
/// (`boneli-egress-process`, ADR-093 D8), which also keeps every closed
/// session's record for the rig's report.
pub struct RecordedEgress {
    /// `None` only within the drop, which ends every open session before
    /// the sockets' directory goes.
    inner: Option<EgressProcess>,
    sockets: PathBuf,
    closed: Mutex<Vec<EgressRecord>>,
}

impl RecordedEgress {
    /// Sessions of `binary`, their sockets under `scratch` or in a short
    /// directory of their own (`tag` names it), since a socket path holds
    /// 107 bytes.
    pub fn new(binary: &Path, scratch: &Scratch, tag: &str) -> RecordedEgress {
        let mut sockets = scratch.path(&format!("{tag}-sockets"));
        if sockets.as_os_str().len() > 90 {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            sockets = base.join(format!("bacc-{tag}-{}", std::process::id()));
        }
        let _ = fs::remove_dir_all(&sockets);
        fs::create_dir(&sockets).expect("the egress sessions' socket directory");
        RecordedEgress {
            inner: Some(EgressProcess::new(EgressProcessConfig {
                binary: binary.to_path_buf(),
                sockets: sockets.clone(),
                nat64_prefixes: Vec::new(),
            })),
            sockets,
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

    fn inner(&self) -> &EgressProcess {
        self.inner.as_ref().expect("there until the drop")
    }
}

impl Drop for RecordedEgress {
    fn drop(&mut self) {
        self.inner = None;
        let _ = fs::remove_dir_all(&self.sockets);
    }
}

impl EgressPort for RecordedEgress {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        self.inner().open(hosts)
    }

    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let record = self.inner().close(session)?;
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Ok(record)
    }
}
