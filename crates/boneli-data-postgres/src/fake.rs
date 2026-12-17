//! A fake pod for the unit tests: a `Sandbox` that interprets exactly the
//! adapter's scripts and statements over databases kept as row lists, with
//! switches for the faults the adapter must survive (ADR-048, D7).
//!
//! A seed file restored into a database becomes one row per non-empty
//! line; nothing parses SQL beyond the adapter's own statements. A
//! registered dump's restore checks its size and its SHA-256 first, as the
//! scripts do, and does not parse the format (ADR-056, D4).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use boneli_app::{
    Command, ExecResult, ExitStatus, FaultOrigin, LayerRef, Limits, Refusals, RelativePath,
    Sandbox, SandboxError, SandboxId, SandboxSpec, ServiceRefusals, WorkspaceExport,
};
use boneli_sigstore::base64::decode;

use crate::adapter::TestClock;
use crate::source::{DbName, DbOid};
use crate::sql;
use crate::transport::{
    APPEND, NAME, PREPARE, PSQL, REMOVE, RESTORE_DUMP, RESTORE_REGISTERED,
    RESTORE_REGISTERED_DIRECTORY, RESTORE_SQL,
};

/// The one sandbox of a fake pod.
pub(crate) const POD: &str = "pod-1";

/// One exec as the fake saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Call {
    /// The container.
    pub(crate) container: String,
    /// The program.
    pub(crate) program: String,
    /// The script, `args[1]`.
    pub(crate) script: String,
    /// The positional arguments after `$0`.
    pub(crate) args: Vec<String>,
    /// The command's environment.
    pub(crate) environment: Vec<(String, String)>,
    /// The limits the exec ran under.
    pub(crate) limits: Limits,
    /// The fake clock when the exec started, in milliseconds.
    pub(crate) at_ms: u64,
}

impl Call {
    /// The last statement of a psql call, if any: the one a step is for.
    pub(crate) fn statement(&self) -> Option<&str> {
        self.statements().last().copied()
    }

    /// Every statement of a psql call, in order.
    pub(crate) fn statements(&self) -> Vec<&str> {
        if self.script != PSQL {
            return Vec::new();
        }
        self.args
            .iter()
            .skip(1)
            .collect::<Vec<_>>()
            .chunks(2)
            .filter(|p| p.len() == 2 && p[0] == "-c")
            .map(|p| p[1].as_str())
            .collect()
    }

    /// The session's `application_name`: every `PGAPPNAME` of the
    /// environment.
    pub(crate) fn application(&self) -> Vec<&str> {
        self.environment
            .iter()
            .filter(|(k, _)| k == "PGAPPNAME")
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// What a fault does instead of the call.
pub(crate) enum Outcome {
    /// The exec fails.
    Error(SandboxError),
    /// The command runs nothing and ends so.
    Status(ExitStatus, Vec<u8>),
    /// The command runs nothing and exits 0 (a chunk lost on the way).
    Lost,
    /// The command runs nothing and ends at its wall limit while the pod's
    /// own CPU limit held the pod back ([`ExecResult::throttled`]).
    Throttled,
    /// The command runs to its end in the pod, then the exec reports a
    /// wall-time kill: a psql killed after the server committed.
    Committed,
    /// The exec reports a wall-time kill while the server still runs the
    /// statements: they commit after the next exec ends, unless that exec
    /// ended the session (`pg_terminate_backend`). The latest a backend a
    /// killed psql left can commit.
    Running,
}

type Matcher = Box<dyn Fn(&Call) -> bool + Send>;

struct Fault {
    matches: Matcher,
    outcome: Outcome,
    remaining: usize,
}

#[derive(Debug, Default)]
struct Database {
    rows: Vec<String>,
    template: bool,
    allow_connections: bool,
    oid: u32,
}

/// The first OID a `CREATE DATABASE ... OID` may choose, and the first the
/// fake gives a database the test makes (`FirstNormalObjectId`).
const FIRST_NORMAL_OID: u32 = 16_384;

struct Pod {
    files: BTreeMap<String, Result<Vec<u8>, SandboxError>>,
    version: Vec<u8>,
    gone: bool,
    tmp: BTreeMap<String, Vec<u8>>,
    databases: BTreeMap<String, Database>,
    /// The OID of the next database made without one.
    next_oid: u32,
    /// Service name → the `application_name` its entry in the service
    /// file sets.
    services: BTreeMap<String, String>,
    calls: Vec<Call>,
    faults: Vec<Fault>,
    /// Sessions a kill left running in the server.
    running: Vec<Call>,
}

/// A hook run before an append (tests that change the host file while it
/// is carried) or before a remove.
type Hook = Box<dyn FnMut() + Send>;

/// A fake pod with one sandbox, [`POD`], whose container `db` runs a
/// PostgreSQL 17 with the database `postgres`.
pub(crate) struct FakePod {
    pod: Mutex<Pod>,
    /// The fake clock, in milliseconds: every exec takes `step_ms`.
    now_ms: Arc<AtomicU64>,
    step_ms: AtomicU64,
    /// How many `copy_out` calls ran.
    copy_outs: AtomicUsize,
    /// How many appends ran, and the hook to run before append `k`.
    appends: AtomicUsize,
    hook: Mutex<Option<(usize, Hook)>>,
    /// The hook to run once, before the next remove of a file.
    remove_hook: Mutex<Option<Hook>>,
}

/// The wall-time kill a [`Outcome::Committed`] or [`Outcome::Running`]
/// reports.
fn killed() -> Result<ExecResult, SandboxError> {
    Ok(ExecResult {
        status: ExitStatus::TimedOut,
        stdout: vec![],
        stderr: vec![],
        refusals: Refusals::none(),
        throttled: false,
    })
}

/// The text between `start` and the next `'` in `text`.
fn between<'t>(text: &'t str, start: &str) -> Option<&'t str> {
    let rest = &text[text.find(start)? + start.len()..];
    Some(&rest[..rest.find('\'')?])
}

fn code(code: i32, stdout: &[u8], stderr: &str) -> Result<ExecResult, SandboxError> {
    Ok(ExecResult {
        status: ExitStatus::Code(code),
        stdout: stdout.to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        refusals: Refusals::none(),
        throttled: false,
    })
}

/// The name in `"<name>"` at the start of `text`, and the rest.
fn quoted(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some((&rest[..end], &rest[end + 1..]))
}

impl FakePod {
    pub(crate) fn new() -> FakePod {
        let mut databases = BTreeMap::new();
        databases.insert(
            String::from("postgres"),
            Database {
                allow_connections: true,
                oid: 5,
                ..Database::default()
            },
        );
        FakePod {
            pod: Mutex::new(Pod {
                files: BTreeMap::new(),
                version: b"170004\n".to_vec(),
                gone: false,
                tmp: BTreeMap::new(),
                databases,
                next_oid: FIRST_NORMAL_OID,
                services: BTreeMap::new(),
                calls: Vec::new(),
                faults: Vec::new(),
                running: Vec::new(),
            }),
            now_ms: Arc::new(AtomicU64::new(0)),
            step_ms: AtomicU64::new(0),
            copy_outs: AtomicUsize::new(0),
            appends: AtomicUsize::new(0),
            remove_hook: Mutex::new(None),
            hook: Mutex::new(None),
        }
    }

    /// Every exec takes `ms` on the fake clock.
    pub(crate) fn with_exec_ms(self, ms: u64) -> FakePod {
        self.step_ms.store(ms, Ordering::SeqCst);
        self
    }

    /// The fake clock, for the adapter's transport bound.
    pub(crate) fn clock(&self) -> TestClock {
        let now = Arc::clone(&self.now_ms);
        Arc::new(move || now.load(Ordering::SeqCst))
    }

    /// Runs `hook` before the `k`-th append (from 1) reaches the pod.
    pub(crate) fn before_append(&self, k: usize, hook: impl FnMut() + Send + 'static) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Some((k, Box::new(hook)));
    }

    /// Runs `hook` once, before the next remove of a file reaches the pod
    /// (tests that act while a failed load cleans up).
    pub(crate) fn before_remove(&self, hook: impl FnMut() + Send + 'static) {
        *self
            .remove_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// How many `copy_out` calls ran.
    pub(crate) fn copy_outs(&self) -> usize {
        self.copy_outs.load(Ordering::SeqCst)
    }

    fn pod(&self) -> MutexGuard<'_, Pod> {
        self.pod.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn id() -> SandboxId {
        SandboxId::new(String::from(POD))
    }

    /// A workspace file `copy_out` returns.
    pub(crate) fn with_file(self, path: &str, bytes: &[u8]) -> FakePod {
        self.pod()
            .files
            .insert(String::from(path), Ok(bytes.to_vec()));
        self
    }

    /// A workspace path whose `copy_out` fails so.
    pub(crate) fn with_file_error(self, path: &str, error: SandboxError) -> FakePod {
        self.pod().files.insert(String::from(path), Err(error));
        self
    }

    /// What `SHOW server_version_num` prints.
    pub(crate) fn with_version(self, version: &[u8]) -> FakePod {
        self.pod().version = version.to_vec();
        self
    }

    /// A database that is already there, open for connections, with the
    /// next OID from 16,384.
    pub(crate) fn with_database(self, name: &str, rows: &[&str]) -> FakePod {
        self.pod().made(name, rows, false);
        self
    }

    /// A closed template that is already there, as another adapter's
    /// snapshot, with the next OID from 16,384.
    pub(crate) fn with_template(self, name: &str, rows: &[&str]) -> FakePod {
        self.pod().made(name, rows, true);
        self
    }

    /// A service file entry: a session whose environment names `service`
    /// in `PGSERVICE` is listed as `application`, whatever its
    /// `PGAPPNAME` says (libpq applies a service before the environment).
    pub(crate) fn with_service(self, service: &str, application: &str) -> FakePod {
        self.pod()
            .services
            .insert(String::from(service), String::from(application));
        self
    }

    /// A session a killed psql left running in the server, listed as
    /// `application`, that runs `statements` on the maintenance database
    /// after the next exec, unless that exec ends it.
    pub(crate) fn running(&self, application: &str, statements: &[String]) {
        let mut args = vec![String::from("--dbname=postgres")];
        for statement in statements {
            args.push(String::from("-c"));
            args.push(statement.clone());
        }
        self.pod().running.push(Call {
            container: String::from("db"),
            program: String::from("/bin/sh"),
            script: String::from(PSQL),
            args,
            environment: vec![(String::from("PGAPPNAME"), String::from(application))],
            limits: Limits {
                wall_ms: 0,
                output_bytes: 0,
            },
            at_ms: 0,
        });
    }

    /// The OID of a database, if it exists.
    pub(crate) fn oid_of(&self, database: &str) -> Option<u32> {
        self.pod().databases.get(database).map(|d| d.oid)
    }

    /// The next `times` calls that match end as `outcome` says.
    pub(crate) fn fail(
        &self,
        matches: impl Fn(&Call) -> bool + Send + 'static,
        outcome: Outcome,
        times: usize,
    ) {
        self.pod().faults.push(Fault {
            matches: Box::new(matches),
            outcome,
            remaining: times,
        });
    }

    /// Every exec so far.
    pub(crate) fn calls(&self) -> Vec<Call> {
        self.pod().calls.clone()
    }

    /// The rows of a database, if it exists.
    pub(crate) fn rows(&self, database: &str) -> Option<Vec<String>> {
        self.pod().databases.get(database).map(|d| d.rows.clone())
    }

    /// Whether the database is a template no session may connect to.
    pub(crate) fn is_closed_template(&self, database: &str) -> bool {
        self.pod()
            .databases
            .get(database)
            .is_some_and(|d| d.template && !d.allow_connections)
    }

    /// Adds a row, as the application would.
    pub(crate) fn insert(&self, database: &str, row: &str) -> Result<(), String> {
        match self.pod().databases.get_mut(database) {
            Some(d) => {
                d.rows.push(String::from(row));
                Ok(())
            }
            None => Err(format!("no database {database}")),
        }
    }

    /// The files in the container's `/tmp`.
    pub(crate) fn tmp_files(&self) -> Vec<String> {
        self.pod().tmp.keys().cloned().collect()
    }
}

impl Pod {
    /// A database the test makes, with the next OID.
    fn made(&mut self, name: &str, rows: &[&str], template: bool) {
        let oid = self.next_oid;
        self.next_oid += 1;
        self.databases.insert(
            String::from(name),
            Database {
                rows: rows.iter().map(|r| String::from(*r)).collect(),
                template,
                allow_connections: !template,
                oid,
            },
        );
    }

    /// The `application_name` the server lists for the session of `call`:
    /// a service's, which libpq applies before the environment, or else
    /// `PGAPPNAME`, or else psql's own.
    fn listed(&self, call: &Call) -> String {
        let service = call
            .environment
            .iter()
            .find(|(k, _)| k == "PGSERVICE")
            .and_then(|(_, v)| self.services.get(v));
        match service {
            Some(name) => name.clone(),
            None => call
                .application()
                .first()
                .map_or_else(|| String::from("psql"), |a| String::from(*a)),
        }
    }

    /// The adapter's catalog statements, each recognized only in the exact
    /// form `sql` writes: the session guard, the end of a name's creators,
    /// `identify`, `require_ours` and `untemplate`.
    fn catalog(&mut self, statement: &str, listed: &str) -> Result<ExecResult, SandboxError> {
        if let Some(marker) = between(statement, "IS DISTINCT FROM '")
            && statement == sql::guard(marker)
        {
            return if listed == marker {
                code(0, b"", "")
            } else {
                code(
                    1,
                    b"",
                    &format!(
                        "ERROR:  this session is listed as \"{listed}\", not as \"{marker}\"; \
                         a service file (PGSERVICE) or another setting may set application_name"
                    ),
                )
            };
        }
        if let Some(marker) = between(statement, "application_name = '")
            && statement == sql::end_creators(marker)
        {
            let running = std::mem::take(&mut self.running);
            self.running = running
                .into_iter()
                .filter(|c| self.listed(c) != marker)
                .collect();
            return code(0, b"", "");
        }
        let Some(name) = between(statement, "datname = '").and_then(|n| DbName::parse(n).ok())
        else {
            return code(1, b"", "ERROR: syntax error");
        };
        if statement == sql::untemplate(&name) {
            if let Some(d) = self.databases.get_mut(name.as_str()) {
                d.template = false;
            }
            return code(0, b"", "");
        }
        let oid = statement.find("oid = ").and_then(|at| {
            let digits: String = statement[at + 6..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse::<u32>().ok()
        });
        let Some(oid) = oid.filter(|o| *o >= FIRST_NORMAL_OID) else {
            return code(1, b"", "ERROR: syntax error");
        };
        let ours = DbOid::from_random(u64::from(oid - FIRST_NORMAL_OID));
        let found = self.databases.get(name.as_str()).map(|d| d.oid);
        if statement == sql::identify(&name, ours) {
            let answer: &[u8] = match found {
                None => b"absent\n",
                Some(o) if o == oid => b"ours\n",
                Some(_) => b"other\n",
            };
            return code(0, answer, "");
        }
        if statement == sql::require_ours(&name, ours) {
            return if found == Some(oid) {
                code(0, b"", "")
            } else {
                code(
                    1,
                    b"",
                    &format!(
                        "ERROR:  the database {} is not the one this call created",
                        name.as_str()
                    ),
                )
            };
        }
        code(1, b"", "ERROR: syntax error")
    }

    fn statement(&mut self, statement: &str, listed: &str) -> Result<ExecResult, SandboxError> {
        if statement == "SHOW server_version_num" {
            let version = self.version.clone();
            return code(0, &version, "");
        }
        if let Some(ms) = statement.strip_prefix("SET statement_timeout = ") {
            return match ms.parse::<u32>() {
                Ok(1..=0x7fff_ffff) => code(0, b"", ""),
                _ => code(1, b"", "ERROR: invalid value for statement_timeout"),
            };
        }
        if statement.starts_with("DO $$") || statement.starts_with("SELECT coalesce(") {
            return self.catalog(statement, listed);
        }
        if let Some(rest) = statement.strip_prefix("CREATE DATABASE ") {
            let Some((name, rest)) = quoted(rest) else {
                return code(1, b"", "ERROR: syntax error");
            };
            // `OID <o>` last, as the adapter writes it; without it the
            // server chooses one.
            let (rest, chosen) = match rest.rsplit_once(" OID ") {
                Some((rest, digits)) => {
                    match digits
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                        .then(|| digits.parse::<u32>().ok())
                        .flatten()
                    {
                        Some(oid) => (rest, Some(oid)),
                        None => return code(1, b"", "ERROR: syntax error"),
                    }
                }
                None => (rest, None),
            };
            if chosen.is_some_and(|oid| oid < FIRST_NORMAL_OID) {
                return code(
                    1,
                    b"",
                    "ERROR: OIDs less than 16384 are reserved for system objects",
                );
            }
            let template = match rest {
                " TEMPLATE template0" => None,
                _ => match rest.strip_prefix(" TEMPLATE ").and_then(quoted) {
                    Some((t, "")) => Some(t),
                    _ => return code(1, b"", "ERROR: syntax error"),
                },
            };
            if self.databases.contains_key(name) {
                return code(
                    1,
                    b"",
                    &format!("ERROR: database \"{name}\" already exists"),
                );
            }
            if let Some(oid) = chosen
                && let Some((other, _)) = self.databases.iter().find(|(_, d)| d.oid == oid)
            {
                return code(
                    1,
                    b"",
                    &format!("ERROR: database OID {oid} is already in use by database \"{other}\""),
                );
            }
            let rows = match template {
                None => Vec::new(),
                Some(t) => match self.databases.get(t) {
                    Some(d) => d.rows.clone(),
                    None => {
                        return code(
                            1,
                            b"",
                            &format!("ERROR: template database \"{t}\" does not exist"),
                        );
                    }
                },
            };
            let oid = chosen.unwrap_or_else(|| {
                let oid = self.next_oid;
                self.next_oid += 1;
                oid
            });
            self.databases.insert(
                String::from(name),
                Database {
                    rows,
                    template: false,
                    allow_connections: true,
                    oid,
                },
            );
            return code(0, b"", "");
        }
        if let Some(rest) = statement.strip_prefix("ALTER DATABASE ") {
            return match quoted(rest) {
                Some((name, " WITH ALLOW_CONNECTIONS false IS_TEMPLATE true")) => {
                    match self.databases.get_mut(name) {
                        Some(d) => {
                            d.template = true;
                            d.allow_connections = false;
                            code(0, b"", "")
                        }
                        None => code(1, b"", "ERROR: database does not exist"),
                    }
                }
                _ => code(1, b"", "ERROR: syntax error"),
            };
        }
        if let Some(rest) = statement.strip_prefix("DROP DATABASE IF EXISTS ") {
            return match quoted(rest) {
                Some((name, " WITH (FORCE)")) => {
                    if self.databases.get(name).is_some_and(|d| d.template) {
                        return code(1, b"", "ERROR: cannot drop a template database");
                    }
                    self.databases.remove(name);
                    code(0, b"", "")
                }
                _ => code(1, b"", "ERROR: syntax error"),
            };
        }
        code(1, b"", "ERROR: syntax error")
    }

    fn interpret(&mut self, call: &Call) -> Result<ExecResult, SandboxError> {
        let arg = |k: usize| call.args.get(k).cloned().unwrap_or_default();
        match call.script.as_str() {
            s if s == PSQL => {
                let Some(db) = arg(0).strip_prefix("--dbname=").map(String::from) else {
                    return code(2, b"", "psql: no database");
                };
                match self.databases.get(&db) {
                    Some(d) if d.allow_connections => {}
                    Some(_) => {
                        return code(
                            2,
                            b"",
                            &format!(
                                "FATAL: database \"{db}\" is not currently accepting connections"
                            ),
                        );
                    }
                    None => return code(2, b"", "FATAL: database does not exist"),
                }
                let pairs = &call.args[1..];
                if pairs.is_empty()
                    || !pairs.len().is_multiple_of(2)
                    || pairs.chunks(2).any(|p| p[0] != "-c")
                {
                    return code(2, b"", "psql: unexpected arguments");
                }
                // One session; ON_ERROR_STOP ends it at the first error,
                // after psql printed what the earlier statements returned.
                let listed = self.listed(call);
                let mut stdout = Vec::new();
                for pair in pairs.chunks(2) {
                    let mut result = self.statement(&pair[1], &listed)?;
                    stdout.append(&mut result.stdout);
                    if result.status != ExitStatus::Code(0) {
                        result.stdout = stdout;
                        return Ok(result);
                    }
                }
                code(0, &stdout, "")
            }
            s if s == PREPARE => {
                self.tmp.insert(arg(0), Vec::new());
                code(0, b"", "")
            }
            s if s == APPEND => {
                let Some(bytes) = decode(arg(1).as_bytes()) else {
                    return code(1, b"", "base64: invalid input");
                };
                match self.tmp.get_mut(&arg(0)) {
                    Some(file) => {
                        file.extend_from_slice(&bytes);
                        code(0, b"", "")
                    }
                    None => code(1, b"", "sh: no such file"),
                }
            }
            s if s == RESTORE_SQL
                || s == RESTORE_DUMP
                || s == RESTORE_REGISTERED
                || s == RESTORE_REGISTERED_DIRECTORY =>
            {
                let file = arg(0);
                let size = self.tmp.get(&file).map(Vec::len);
                if size.map(|n| n.to_string()) != Some(arg(1)) {
                    self.tmp.remove(&file);
                    return code(
                        1,
                        b"",
                        &format!(
                            "boneli-data: {file} holds {size:?} bytes, expected {}",
                            arg(1)
                        ),
                    );
                }
                if s == RESTORE_REGISTERED || s == RESTORE_REGISTERED_DIRECTORY {
                    let sum: String = boneli_https::Sha256::digest(
                        self.tmp.get(&file).map_or(&[][..], Vec::as_slice),
                    )
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                    if sum != arg(3) {
                        self.tmp.remove(&file);
                        return code(
                            1,
                            b"",
                            &format!("boneli-data: {file} has SHA-256 {sum}, expected {}", arg(3)),
                        );
                    }
                }
                let content = self.tmp.remove(&file).unwrap_or_default();
                match self.databases.get_mut(&arg(2)) {
                    Some(d) => {
                        d.rows.extend(
                            String::from_utf8_lossy(&content)
                                .lines()
                                .filter(|l| !l.is_empty())
                                .map(String::from),
                        );
                        code(0, b"", "")
                    }
                    None => code(1, b"", "FATAL: database does not exist"),
                }
            }
            s if s == REMOVE => {
                self.tmp.remove(&arg(0));
                code(0, b"", "")
            }
            _ => code(127, b"", "not one of the adapter's scripts"),
        }
    }
}

impl Sandbox for FakePod {
    fn create(&self, _spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        Err(SandboxError::Failed {
            detail: String::from("the fake pod has one sandbox"),
            origin: FaultOrigin::Host,
        })
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let script = command.args.get(1).cloned().unwrap_or_default();
        if script == APPEND {
            let k = self.appends.fetch_add(1, Ordering::SeqCst) + 1;
            let mut hook = self.hook.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((at, run)) = hook.as_mut()
                && *at == k
            {
                run();
            }
        }
        if script == REMOVE {
            let hook = self
                .remove_hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(mut run) = hook {
                run();
            }
        }
        let at_ms = self
            .now_ms
            .fetch_add(self.step_ms.load(Ordering::SeqCst), Ordering::SeqCst);
        let mut pod = self.pod();
        if pod.gone || id.as_str() != POD {
            return Err(SandboxError::UnknownSandbox);
        }
        let call = Call {
            container: String::from(command.container.as_str()),
            program: command.program.clone(),
            script,
            args: command.args.iter().skip(3).cloned().collect(),
            environment: command.environment.clone(),
            limits: *limits,
            at_ms,
        };
        pod.calls.push(call.clone());
        if call.container != "db" {
            return Err(SandboxError::Failed {
                detail: format!("the pod has no container {:?}", call.container),
                origin: FaultOrigin::Host,
            });
        }
        if command.args.first().map(String::as_str) != Some("-c")
            || command.args.get(2).map(String::as_str) != Some(NAME)
        {
            return code(2, b"", "not a script");
        }
        if let Some(fault) = pod
            .faults
            .iter_mut()
            .find(|f| f.remaining > 0 && (f.matches)(&call))
        {
            fault.remaining -= 1;
            return match &fault.outcome {
                Outcome::Error(error) => Err(error.clone()),
                Outcome::Status(status, stderr) => Ok(ExecResult {
                    status: *status,
                    stdout: vec![],
                    stderr: stderr.clone(),
                    refusals: Refusals::none(),
                    throttled: false,
                }),
                Outcome::Lost => code(0, b"", ""),
                Outcome::Throttled => Ok(ExecResult {
                    status: ExitStatus::TimedOut,
                    stdout: vec![],
                    stderr: vec![],
                    refusals: Refusals::none(),
                    throttled: true,
                }),
                Outcome::Committed => {
                    let _ = pod.interpret(&call);
                    killed()
                }
                Outcome::Running => {
                    pod.running.push(call);
                    killed()
                }
            };
        }
        let result = pod.interpret(&call);
        // What this exec did not end commits now.
        for left in std::mem::take(&mut pod.running) {
            let _ = pod.interpret(&left);
        }
        result
    }

    fn start(&self, _id: &SandboxId, _command: &Command) -> Result<(), SandboxError> {
        Ok(())
    }

    fn service_refusals(&self, _id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        Ok(vec![])
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.copy_outs.fetch_add(1, Ordering::SeqCst);
        let pod = self.pod();
        if pod.gone || id.as_str() != POD {
            return Err(SandboxError::UnknownSandbox);
        }
        pod.files
            .get(path.as_str())
            .cloned()
            .unwrap_or(Err(SandboxError::NotFound))
    }

    /// The workspace files, each as its path, a NUL, its length and its
    /// bytes, in path order: whatever `copy_out` can read (a failing path
    /// as its error).
    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        let pod = self.pod();
        if pod.gone || id.as_str() != POD {
            return Err(SandboxError::UnknownSandbox);
        }
        let mut out = Vec::new();
        for (path, file) in &pod.files {
            out.extend_from_slice(path.as_bytes());
            out.push(0);
            let bytes = match file {
                Ok(bytes) => bytes.clone(),
                Err(error) => error.to_string().into_bytes(),
            };
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    fn export_with_skipped(&self, _id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        Err(SandboxError::Failed {
            detail: String::from("not in the fake: only the gates read the listing"),
            origin: FaultOrigin::Host,
        })
    }

    fn seal(&self, _id: &SandboxId, _paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        Err(SandboxError::Failed {
            detail: String::from("not in the fake"),
            origin: FaultOrigin::Host,
        })
    }

    fn release(&self, _layer: &LayerRef) -> Result<(), SandboxError> {
        Err(SandboxError::Failed {
            detail: String::from("not in the fake"),
            origin: FaultOrigin::Host,
        })
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let mut pod = self.pod();
        if pod.gone || id.as_str() != POD {
            return Err(SandboxError::UnknownSandbox);
        }
        pod.gone = true;
        pod.databases.clear();
        pod.tmp.clear();
        Ok(())
    }
}
