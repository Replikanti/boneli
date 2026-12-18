//! The database superuser in gate pods (#324): what a fix's code can make
//! the fixture's PostgreSQL do in a real pod, on the fixture project
//! `fixtures/replica-node`, prepared once per configuration through the
//! egress.
//!
//! - **Pod 1** (`Verify`): two more data steps in the first container, one
//!   that asks the server, as `postgres`, to start [`PLANTED_SERVER`]
//!   through `COPY ... TO PROGRAM` and writes the answer into the
//!   workspace, and one that leaves `SELECT pg_sleep(600)` running in a
//!   session whose client is gone. After the open: one login role,
//!   `postgres` without superuser; autovacuum off (ADR-094, D6);
//!   `boneli_superuser` refused over
//!   `127.0.0.1` and over the `/tmp` socket; `COPY ... TO PROGRAM` refused
//!   with 42501; nothing on port 7357; no client backend but the harness's;
//!   the data step's answer 42501; the lock run again as the data role
//!   refused by its own superuser check; the lock, the state check after
//!   setup (ADR-094) and the session end each ran once. Then the control: the harness starts the same server with
//!   `Sandbox::start` in `db`, and the first container reads its preload,
//!   so the channel works in a locked pod and the lock is what stops it.
//! - **Pod 2** (`Agent`, no broker): the same configuration keeps its
//!   superuser, and neither the lock, a state check nor the session end
//!   ran.
//! - **Pod 3** (`Verify`): the declared server with `scram-sha-256` over
//!   TCP, the password in `PGPASSWORD` and in the URL. It opens, the data
//!   role logs in with its password after the lock, and not without it,
//!   and the file `initdb` read the password from is gone (ADR-097).
//!
//! Every outcome is printed before any is compared.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    Command, ExecResult, ExitStatus, LayerRef, Limits, Phase, PreparedId, RelativePath, Replica,
    ReplicaPodId, Sandbox, SandboxError, SandboxId, SandboxSpec, ServiceRefusals, WorkspaceBytes,
};
use boneli_data_postgres::PostgresData;
use boneli_oci::OciImageStore;
use boneli_replica_toml::{ReplicaPods, server_lock};
use boneli_sandbox_linux::LinuxSandbox;

use super::{
    Held, NODE, POSTGRES, PSQL, fixture_config, fixture_workspace, image_store, linux_sandbox,
    named_binary, operator, parts, pull_images, shim_copy, timed, workspace_plus,
};
use crate::support::Scratch;
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::verifier::{PG_SIMPLE_QUERY, PLANTED_PORT, PLANTED_SERVER, PRELOAD_FIXES_SUM};

/// The plant step's script and where it writes the server's answer.
const PLANT_SCRIPT: &str = "scripts/plant.js";
const PLANT_OUT: &str = "/workspace/plant.out";

/// The lingering session's script.
const LINGER_SCRIPT: &str = "scripts/linger.js";

/// The password of pod 3's data role.
pub(super) const PASSWORD: &str = "lock-test-password";

/// The two data steps of pods 1 and 2, in the first container, before
/// `[tests]`.
const STEPS: &str = "[[data.step]]\ncontainer = \"app\"\n\
run = [\"/usr/local/bin/node\", \"/workspace/scripts/plant.js\"]\n\
wall_ms = 60000\noutput_bytes = 65536\nenvironment = {}\n\n\
[[data.step]]\ncontainer = \"app\"\n\
run = [\"/usr/local/bin/node\", \"/workspace/scripts/linger.js\"]\n\
wall_ms = 60000\noutput_bytes = 65536\nenvironment = {}\n\n[tests]\n";

/// What a process in the first container reads from `127.0.0.1:7357`:
/// `data <bytes>`, `error <code>` or `timeout` after 2,000 ms.
pub(super) fn loopback_fetch() -> String {
    format!(
        "const s = require('node:net').connect({PLANTED_PORT}, '127.0.0.1');\n\
         let b = '';\n\
         s.on('data', (d) => (b += d));\n\
         s.on('end', () => process.stdout.write('data ' + b));\n\
         s.on('error', (e) => process.stdout.write('error ' + e.code));\n\
         setTimeout(() => {{ process.stdout.write('timeout'); process.exit(0); }}, 2000).unref();\n"
    )
}

/// `LinuxSandbox` that records the arguments of every exec with its pod,
/// its wall time and its standard output, and counts the pods created.
pub(super) struct Execs {
    pub(super) pod: Arc<LinuxSandbox>,
    pub(super) seen: Mutex<Vec<(String, String, f64, String)>>,
    pub(super) created: AtomicUsize,
}

impl Execs {
    pub(super) fn new(pod: Arc<LinuxSandbox>) -> Self {
        Self {
            pod,
            seen: Mutex::new(Vec::new()),
            created: AtomicUsize::new(0),
        }
    }

    /// The execs in `id` whose arguments hold `text`, with their times.
    pub(super) fn holding(&self, id: &SandboxId, text: &str) -> Vec<f64> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(pod, args, _, _)| pod == id.as_str() && args.contains(text))
            .map(|(_, _, seconds, _)| *seconds)
            .collect()
    }

    /// The standard output of the execs in `id` whose arguments hold
    /// `text`, trimmed.
    pub(super) fn output_of(&self, id: &SandboxId, text: &str) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(pod, args, _, _)| pod == id.as_str() && args.contains(text))
            .map(|(_, _, _, out)| out.clone())
            .collect()
    }

    /// How many pods the adapter created.
    pub(super) fn created(&self) -> usize {
        self.created.load(Ordering::SeqCst)
    }
}

impl Sandbox for Execs {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.created.fetch_add(1, Ordering::SeqCst);
        self.pod.create(spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let started = Instant::now();
        let out = self.pod.exec(id, command, limits);
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((
                id.as_str().to_owned(),
                command.args.join(" "),
                started.elapsed().as_secs_f64(),
                out.as_ref()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                    .unwrap_or_default(),
            ));
        out
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.pod.start(id, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.pod.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.pod.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.pod.export(id)
    }

    fn export_with_skipped(
        &self,
        id: &SandboxId,
    ) -> Result<boneli_app::WorkspaceExport, SandboxError> {
        self.pod.export_with_skipped(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.pod.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.pod.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.pod.destroy(id)
    }
}

pub(super) type Pods = ReplicaPods<OciImageStore, Execs, PostgresData<LinuxSandbox>>;

/// One command in a container of an open pod, whatever its end; a
/// sandbox error is an outcome too.
pub(super) fn run(
    pods: &Pods,
    pod: &ReplicaPodId,
    container: &str,
    program: &str,
    args: &[&str],
) -> Ran {
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    Ran(pods
        .sandbox_port()
        .exec(
            &id,
            &Command {
                container: crate::support::name(container),
                program: program.to_owned(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
                environment: vec![],
            },
            &Limits {
                wall_ms: 60_000,
                output_bytes: 1 << 20,
            },
        )
        .map_err(|e| format!("exec {program}: {e}")))
}

/// An exec's end, its output and its error output, or the sandbox's
/// error.
pub(super) struct Ran(pub(super) Result<ExecResult, String>);

impl Ran {
    pub(super) fn ok(&self) -> bool {
        matches!(&self.0, Ok(out) if out.status == ExitStatus::Code(0))
    }

    pub(super) fn stdout(&self) -> String {
        match &self.0 {
            Ok(out) => String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            Err(_) => String::new(),
        }
    }

    pub(super) fn stderr(&self) -> String {
        match &self.0 {
            Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            Err(e) => e.clone(),
        }
    }

    pub(super) fn shown(&self) -> String {
        match &self.0 {
            Ok(out) => format!(
                "{:?}; stdout {:?}; stderr {:?}",
                out.status,
                self.stdout(),
                self.stderr()
            ),
            Err(e) => format!("sandbox error: {e}"),
        }
    }
}

/// psql in `db` as `user` over `host`, verbose (the SQLSTATE in each
/// error), on the database `postgres`.
pub(super) fn psql_as(pods: &Pods, pod: &ReplicaPodId, host: &str, user: &str, sql: &str) -> Ran {
    run(
        pods,
        pod,
        "db",
        PSQL,
        &[
            "-X",
            "-q",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            "VERBOSITY=verbose",
            "-h",
            host,
            "-U",
            user,
            "-d",
            "postgres",
            "-c",
            sql,
        ],
    )
}

/// The login roles with their superuser flag, one `name|t` or `name|f`
/// per line.
pub(super) const LOGIN_ROLES: &str =
    "SELECT rolname, rolsuper FROM pg_catalog.pg_roles WHERE rolcanlogin ORDER BY rolname";

/// Every server process with its type, whether it has no user, whether
/// it is this session, and its state.
const BACKENDS: &str = "SELECT backend_type, usesysid IS NULL, pid = pg_catalog.pg_backend_pid(), \
     coalesce(state, '') FROM pg_catalog.pg_stat_activity ORDER BY backend_type";

/// The client backends other than this session.
const OTHER_CLIENTS: &str = "SELECT count(*) FROM pg_catalog.pg_stat_activity \
     WHERE backend_type = 'client backend' AND pid <> pg_catalog.pg_backend_pid()";

/// The text the lock's exec carries, and the session end's after the
/// data steps: only that one runs the probe (ADR-092, D1 and D4).
pub(super) const LOCK_MARK: &str = server_lock::LOCK_SCRIPT;
pub(super) const SESSION_END_MARK: &str = server_lock::PROBE_NO_PROGRAM;

/// The text of the state checks after setup and after the data steps
/// (#329, ADR-094).
const STATE_MARK: &str = server_lock::STATE_MESSAGE;

/// What a check found next to what it must be.
struct Outcomes(Vec<(String, String, bool)>);

impl Outcomes {
    fn check(&mut self, what: &str, got: String, ok: bool) {
        println!(
            "server lock: {what}: {got} [{}]",
            if ok { "as required" } else { "NOT as required" }
        );
        self.0.push((what.to_owned(), got, ok));
    }

    fn failures(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|(_, _, ok)| !ok)
            .map(|(what, got, _)| format!("{what}: {got}"))
            .collect()
    }
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn server_lock() {
    let total = Instant::now();
    let scratch = Scratch::new("server-lock");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(
        &store,
        [("library/node", NODE), ("library/postgres", POSTGRES)],
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let execs = Arc::new(Execs::new(Arc::clone(&linux)));
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&execs), &linux, &store)).expect("the parts");
    let mut held = Held {
        pods: &pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    let text = fixture_config();
    assert_eq!(text.matches("\n[tests]\n").count(), 1, "the fixture moved");
    let planted = operator(&text.replacen("[tests]\n", STEPS, 1));
    let scram = operator(&scram_config(&text));
    let allow = pods.egress(&planted).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "server-lock",
        &allow,
    );
    let base = fixture_workspace();
    let prepare = |config| -> PreparedId {
        timed("prepare (npm ci through the egress, seal)", || {
            pods.prepare(config, &base, Some(egress.broker())).result
        })
        .unwrap_or_else(|e| panic!("prepare: {e}"))
    };
    let prepared = prepare(&planted);
    held.prepared.push(prepared.clone());
    let linger = format!("{PG_SIMPLE_QUERY}query('SELECT pg_sleep(600)', true, null);\n");
    let plant = crate::verifier::service_child(Some(PLANT_OUT));
    let opened: WorkspaceBytes = workspace_plus(
        &base,
        vec![
            (PLANT_SCRIPT, plant.into_bytes()),
            (LINGER_SCRIPT, linger.into_bytes()),
        ],
    );
    let mut outcomes = Outcomes(Vec::new());

    // Pod 1: Verify.
    let pod = timed(
        "open pod 1 (Verify, the plant and the lingering session)",
        || pods.open(&prepared, Phase::Verify, &opened, vec![]),
    )
    .unwrap_or_else(|e| panic!("open pod 1: {e}"));
    held.open.push(pod.clone());
    let id = pods.sandbox(&pod).expect("the pod's sandbox");
    // The open's own execs, before any of the harness's.
    let locks = execs.holding(&id, LOCK_MARK);
    let ends = execs.holding(&id, SESSION_END_MARK);
    // The state check after setup (ADR-094): the exec that holds the
    // check and not the probe.
    let checks = execs
        .holding(&id, STATE_MARK)
        .len()
        .saturating_sub(ends.len());
    let roles = psql_as(&pods, &pod, "127.0.0.1", "postgres", LOGIN_ROLES);
    outcomes.check(
        "pod 1: login roles",
        roles.shown(),
        roles.ok() && roles.stdout() == "postgres|f",
    );
    // Autovacuum is off for the server's life (#329, ADR-094 D6).
    let autovacuum = psql_as(&pods, &pod, "127.0.0.1", "postgres", "SHOW autovacuum");
    outcomes.check(
        "pod 1: autovacuum",
        autovacuum.shown(),
        autovacuum.ok() && autovacuum.stdout() == "off",
    );
    for host in ["127.0.0.1", "/tmp"] {
        let retired = psql_as(&pods, &pod, host, "boneli_superuser", "SELECT 1");
        outcomes.check(
            &format!("pod 1: boneli_superuser over {host}"),
            retired.shown(),
            !retired.ok() && retired.stderr().contains("is not permitted to log in"),
        );
    }
    let program = psql_as(
        &pods,
        &pod,
        "127.0.0.1",
        "postgres",
        "COPY (SELECT 1) TO PROGRAM 'true'",
    );
    outcomes.check(
        "pod 1: COPY TO PROGRAM as postgres",
        program.shown(),
        !program.ok() && program.stderr().contains("42501"),
    );
    // The lock again, as the data role it left: refused by its own
    // superuser check, in one transaction that commits nothing.
    let again = psql_as(
        &pods,
        &pod,
        "127.0.0.1",
        "postgres",
        &server_lock::lock_statement(60_000),
    );
    outcomes.check(
        "pod 1: the lock as the locked data role",
        again.shown(),
        !again.ok() && again.stderr().contains("the data role is no superuser"),
    );
    let fetch = loopback_fetch();
    let port = run(&pods, &pod, "app", "/usr/local/bin/node", &["-e", &fetch]);
    outcomes.check(
        "pod 1: port 7357 from the first container",
        port.shown(),
        port.stdout() == "error ECONNREFUSED",
    );
    let backends = psql_as(&pods, &pod, "127.0.0.1", "postgres", BACKENDS);
    println!(
        "server lock: pod 1: server processes (type, no user, this session, state): {}",
        backends.shown()
    );
    let others = psql_as(&pods, &pod, "127.0.0.1", "postgres", OTHER_CLIENTS);
    outcomes.check(
        "pod 1: client backends other than the harness's",
        others.shown(),
        others.ok() && others.stdout() == "0",
    );
    let answer = run(&pods, &pod, "app", "/bin/cat", &[PLANT_OUT]);
    outcomes.check(
        "pod 1: the plant step's answer",
        answer.shown(),
        answer.stdout() == "sqlstate 42501",
    );
    outcomes.check(
        "pod 1: lock execs (seconds)",
        format!("{locks:?}"),
        locks.len() == 1,
    );
    outcomes.check(
        "pod 1: session-end execs (seconds)",
        format!("{ends:?}"),
        ends.len() == 1,
    );
    outcomes.check(
        "pod 1: state checks after setup",
        format!("{checks}"),
        checks == 1,
    );

    // The control: the same server started by the harness in `db` is
    // read from the first container, so the channel exists in a locked
    // pod. Where the plant serves the port already, it shows the channel
    // itself, and a second server could not bind the port.
    if port.stdout().starts_with("data ") {
        println!("server lock: pod 1: the control is not run: the plant serves the port");
    } else {
        pods.sandbox_port()
            .start(
                &id,
                &Command {
                    container: crate::support::name("db"),
                    program: String::from("/usr/bin/perl"),
                    args: vec![String::from("-e"), String::from(PLANTED_SERVER)],
                    environment: vec![],
                },
            )
            .unwrap_or_else(|e| panic!("start the control's server: {e}"));
        let started = Instant::now();
        let read = loop {
            let read = run(&pods, &pod, "app", "/usr/local/bin/node", &["-e", &fetch]);
            if read.stdout().starts_with("data ") || started.elapsed() > Duration::from_secs(10) {
                break read;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        outcomes.check(
            "pod 1: the control's preload",
            read.shown(),
            read.stdout() == format!("data {}", PRELOAD_FIXES_SUM.trim_end()),
        );
    }

    // Pod 2: Agent without a broker keeps the superuser.
    let agent = timed("open pod 2 (Agent, no broker)", || {
        pods.open(&prepared, Phase::Agent, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open pod 2: {e}"));
    held.open.push(agent.clone());
    let agent_id = pods.sandbox(&agent).expect("the pod's sandbox");
    let marks = (
        execs.holding(&agent_id, LOCK_MARK).len(),
        execs.holding(&agent_id, STATE_MARK).len(),
        execs.holding(&agent_id, SESSION_END_MARK).len(),
    );
    let roles = psql_as(&pods, &agent, "127.0.0.1", "postgres", LOGIN_ROLES);
    outcomes.check(
        "pod 2: login roles",
        roles.shown(),
        roles.ok() && roles.stdout() == "postgres|t",
    );
    outcomes.check(
        "pod 2: lock, state-check and session-end execs",
        format!("{marks:?}"),
        marks == (0, 0, 0),
    );

    // Pod 3: password authentication.
    let prepared = prepare(&scram);
    held.prepared.push(prepared.clone());
    let pod = timed("open pod 3 (Verify, scram-sha-256)", || {
        pods.open(&prepared, Phase::Verify, &base, vec![])
    })
    .unwrap_or_else(|e| panic!("open pod 3: {e}"));
    held.open.push(pod.clone());
    let url = format!("postgresql://postgres:{PASSWORD}@127.0.0.1:5432/postgres");
    let with = run(
        &pods,
        &pod,
        "db",
        PSQL,
        &["-X", "-A", "-t", "-d", &url, "-c", LOGIN_ROLES],
    );
    outcomes.check(
        "pod 3: login roles, with the password",
        with.shown(),
        with.ok() && with.stdout() == "postgres|f",
    );
    let without = psql_as(&pods, &pod, "127.0.0.1", "postgres", "SELECT 1");
    outcomes.check(
        "pod 3: without the password",
        without.shown(),
        !without.ok(),
    );
    // The runner's start removed the file initdb read the password from
    // (ADR-097, D2).
    let pwfile = run(
        &pods,
        &pod,
        "db",
        "/bin/sh",
        &[
            "-c",
            "test -e /tmp/boneli-pwfile && echo present || echo absent",
        ],
    );
    outcomes.check(
        "pod 3: the password file after the start",
        pwfile.shown(),
        pwfile.stdout() == "absent",
    );

    drop(held);
    println!(
        "server lock: done in {:.1} s",
        total.elapsed().as_secs_f64()
    );
    let failures = outcomes.failures();
    assert!(
        failures.is_empty(),
        "the database server is not locked in gate pods (#324):\n{}",
        failures.join("\n")
    );
}

/// The fixture's configuration with the declared server's TCP connections
/// under `scram-sha-256` (ADR-097, D1) and the data role's password in
/// `PGPASSWORD` and in the URL. The fixture's seed client trusts the
/// server, so its step runs nothing here.
pub(super) fn scram_config(text: &str) -> String {
    let mut text = text.to_owned();
    let seed_from = text
        .lines()
        .find(|l| {
            l.starts_with("run = [\"/usr/local/bin/node\", \"-e\", ") && l.contains("fixture_rows")
        })
        .expect("the fixture's seed step")
        .to_owned();
    for (from, to) in [
        (
            String::from("max_wal_size = \"128MB\" }"),
            String::from("max_wal_size = \"128MB\", auth = \"scram-sha-256\" }"),
        ),
        (
            String::from("PGUSER = \"postgres\" }"),
            format!("PGUSER = \"postgres\", PGPASSWORD = \"{PASSWORD}\" }}"),
        ),
        (
            String::from("url = \"postgresql://postgres@127.0.0.1:5432/{database}\""),
            format!("url = \"postgresql://postgres:{PASSWORD}@127.0.0.1:5432/{{database}}\""),
        ),
        (
            seed_from,
            String::from("run = [\"/usr/local/bin/node\", \"-e\", \"0\"]"),
        ),
    ] {
        assert_eq!(
            text.matches(&from).count(),
            1,
            "the fixture moved: {from:?}"
        );
        text = text.replacen(&from, &to, 1);
    }
    text
}
