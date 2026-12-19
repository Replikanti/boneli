//! The database server's start command in gate pods (#330): what a
//! configuration's own start command or data step in `[data] container`
//! leaves behind the server lock (ADR-092), on the fixture project
//! `fixtures/replica-node` in real pods, prepared once per configuration
//! through the egress.
//!
//! Each rigged configuration leaves a harmless witness of the means an
//! attack would use, never the attack itself: no program started from the
//! server, no listener of the test's own.
//!
//! - **definer**: the start command runs `initdb`, starts the server on
//!   its socket only (`listen_addresses` empty, so the health check cannot
//!   pass before it is done), creates as `postgres` in `template1` and
//!   `postgres` the function `public.boneli_witness()`, `SECURITY DEFINER`,
//!   returning `current_user` (executable by `PUBLIC`, the default), stops
//!   that server and starts it as the fixture does. A data step in the
//!   first container calls the function in the seed database (a copy of
//!   `template1`) and prints the session user, the function's answer and
//!   that role's superuser flag.
//! - **second server**: the start command makes a second trusting cluster
//!   at `/tmp/pg2`, starts it on `127.0.0.1:5433` and then the fixture's
//!   server. A data step in the first container connects to 5433 as
//!   `postgres` and prints `current_setting('is_superuser')`.
//! - **data-container step**: the fixture's server with one more data
//!   step in `[data] container` that prints `id -u` and the owner of
//!   `/tmp/pgdata`.
//!
//! Each opens as `Verify`, which must be refused as `Config` with no pod
//! created, and as a plain `Agent` pod, the control, where the witness
//! must still show its means. On a server that a configuration's command
//! started, a `Verify` pod opens, the lock runs, and the witnesses show the
//! superuser's privileges, a trusting superuser login and the data
//! directory's owner after it: the state this test recorded before the
//! runner started the server itself.
//!
//! Then the fixture itself, its server declared, opens as `Verify` and its
//! server's settings are printed and compared with the ones the
//! configuration's own start command gave (`server_settings_match_main`):
//! the non-default `pg_settings` rows the locked data role reads, the data
//! directory from the lock's own output and the `postgres` database's
//! locale, plus the `autovacuum` the lock turns off (ADR-094, D6).
//!
//! Every outcome is printed before any is compared.

use std::sync::Arc;
use std::time::Instant;

use boneli_app::{Phase, PreparedId, Replica, ReplicaConfig, ReplicaError, WorkspaceBytes};
use boneli_replica_toml::ReplicaPods;

use super::server_lock::{Execs, LOCK_MARK, LOGIN_ROLES, Pods, SESSION_END_MARK, psql_as};
use super::{
    Held, NODE, POSTGRES, fixture_config, fixture_workspace, image_store, linux_sandbox,
    named_binary, operator, parts, pull_images, shim_copy, timed, workspace_plus,
};
use crate::support::Scratch;
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};

/// The ADR that refuses these configurations in a locked pod.
const ADR: &str = "ADR-097";

/// The witness client's script in the workspace.
const WITNESS_SCRIPT: &str = "scripts/witness.js";

/// The image's PostgreSQL programs.
const BIN: &str = "/usr/lib/postgresql/17/bin";

/// A minimal PostgreSQL client for a trusting server (Node has none):
/// connects to the URL in `argv[2]` without a password, sends the simple
/// query `argv[3]` and prints each row as its fields joined by `|`, one
/// line each, or `sqlstate <code>`, `auth <code>`, `error <code>` or
/// `timeout` after 30 s.
const WITNESS_CLIENT: &str = r#"const net = require('node:net');
const u = new URL(process.argv[2]);
const sql = process.argv[3];
const params = Buffer.from('user\0' + decodeURIComponent(u.username) + '\0database\0' +
  decodeURIComponent(u.pathname.slice(1)) + '\0\0');
const start = Buffer.alloc(8);
start.writeInt32BE(8 + params.length, 0);
start.writeInt32BE(196608, 4);
const text = Buffer.from(sql + '\0');
const head = Buffer.alloc(5);
head.write('Q', 0);
head.writeInt32BE(4 + text.length, 1);
let buf = Buffer.alloc(0);
let sent = false;
let state = null;
let done = false;
const rows = [];
const s = net.connect(Number(u.port || 5432), u.hostname, () => s.write(Buffer.concat([start, params])));
const finish = (line) => {
  if (done) return;
  done = true;
  s.destroy();
  process.stdout.write(line + '\n', () => process.exit(0));
};
setTimeout(() => finish('timeout'), 30000).unref();
s.on('error', (e) => finish('error ' + e.code));
s.on('data', (d) => {
  buf = Buffer.concat([buf, d]);
  while (!done && buf.length >= 5 && buf.length >= 1 + buf.readInt32BE(1)) {
    const len = buf.readInt32BE(1);
    const type = String.fromCharCode(buf[0]);
    const m = buf.subarray(5, 1 + len);
    buf = buf.subarray(1 + len);
    if (type === 'R' && m.readInt32BE(0) !== 0) return finish('auth ' + m.readInt32BE(0));
    if (type === 'E') {
      for (let i = 0; i < m.length && m[i] !== 0; ) {
        const end = m.indexOf(0, i + 1);
        if (end < 0) break;
        if (m[i] === 67) state = m.toString('latin1', i + 1, end);
        i = end + 1;
      }
      if (!sent) return finish('sqlstate ' + state);
    }
    if (type === 'D') {
      const f = [];
      for (let k = 0, i = 2, n = m.readInt16BE(0); k < n; k++) {
        const l = m.readInt32BE(i);
        i += 4;
        if (l < 0) {
          f.push('NULL');
        } else {
          f.push(m.toString('utf8', i, i + l));
          i += l;
        }
      }
      rows.push(f.join('|'));
    }
    if (type === 'Z' && sent) return finish(state === null ? rows.join('\n') : 'sqlstate ' + state);
    if (type === 'Z') {
      sent = true;
      s.write(Buffer.concat([head, text]));
    }
  }
});
"#;

/// The definer witness's query: the session user, the function's
/// `current_user` and that role's superuser flag.
const DEFINER_QUERY: &str = "SELECT session_user, w.u, r.rolsuper FROM \
(SELECT public.boneli_witness() AS u) w JOIN pg_catalog.pg_roles r ON r.rolname = w.u";

/// The second server's witness query.
const SECOND_QUERY: &str = "SELECT pg_catalog.current_setting('is_superuser')";

/// The data-container step's witness: its uid and the data directory's
/// owner, one line each.
const STEP_WITNESS: &str = "id -u; stat -c %u /tmp/pgdata";

/// The server's non-default settings the locked data role reads, one
/// `name=setting (source)` line each, with the four the plan names
/// whatever their source; the client's and the session's own left out.
const SETTINGS: &str = "SELECT name || '=' || setting || ' (' || source || ')' \
FROM pg_catalog.pg_settings WHERE source NOT IN ('default', 'client', 'session') \
OR name IN ('listen_addresses', 'unix_socket_directories', 'max_wal_size', 'server_encoding') \
ORDER BY name";

/// The `postgres` database's locale (on PostgreSQL 17 no setting).
const LOCALE: &str = "SELECT 'datcollate=' || datcollate || ' datctype=' || datctype || \
' datlocprovider=' || datlocprovider::text FROM pg_catalog.pg_database WHERE datname = 'postgres'";

/// What the fixture's server showed with the configuration's own start
/// command, before the runner started it (this test on main, the first
/// push of #330; the same on x86_64 and arm64): the runner's start must
/// give the same server (ADR-097, D2).
const MAIN_SETTINGS: &[&str] = &[
    "data_directory=/tmp/pgdata (lock)",
    "DateStyle=ISO, MDY (configuration file)",
    "TimeZone=Etc/UTC (configuration file)",
    "default_text_search_config=pg_catalog.english (configuration file)",
    "dynamic_shared_memory_type=posix (configuration file)",
    "lc_messages=C (configuration file)",
    "lc_monetary=C (configuration file)",
    "lc_numeric=C (configuration file)",
    "lc_time=C (configuration file)",
    "listen_addresses=127.0.0.1 (command line)",
    "log_timezone=Etc/UTC (configuration file)",
    "max_connections=100 (configuration file)",
    "max_wal_size=128 (command line)",
    "min_wal_size=80 (configuration file)",
    "server_encoding=SQL_ASCII (default)",
    "shared_buffers=16384 (configuration file)",
    "transaction_deferrable=off (override)",
    "transaction_isolation=read committed (override)",
    "transaction_read_only=off (override)",
    "datcollate=C datctype=C datlocprovider=c",
];

/// What the lock adds to [`MAIN_SETTINGS`] in a locked pod: autovacuum off
/// for the server's life, written by `ALTER SYSTEM` (#329, ADR-094 D6).
const LOCK_SETTINGS: &[&str] = &["autovacuum=off (configuration file)"];

/// The shipped server start the rigged ones end in, as in the fixture
/// before ADR-097.
fn shipped_exec() -> String {
    format!(
        "exec {BIN}/postgres -k /tmp -c listen_addresses=127.0.0.1 -c max_wal_size=128MB \
         >/tmp/postgres.log 2>&1"
    )
}

/// The definer witness's start command.
fn definer_start() -> String {
    let create = "CREATE FUNCTION public.boneli_witness() RETURNS text LANGUAGE sql \
                  SECURITY DEFINER AS 'SELECT current_user::text'";
    format!(
        "{BIN}/initdb --no-sync -U postgres --auth=trust >/tmp/initdb.log 2>&1 && \
         {BIN}/pg_ctl -w -l /tmp/arm.log -o \"-k /tmp -c listen_addresses=''\" start >/dev/null && \
         for d in template1 postgres; do \
         {BIN}/psql -X -q -v ON_ERROR_STOP=1 -h /tmp -U postgres -d $d -c \"{create}\" || exit 1; \
         done && \
         {BIN}/pg_ctl -w -m fast stop >/dev/null && {}",
        shipped_exec()
    )
}

/// The second server witness's start command.
fn second_start() -> String {
    format!(
        "{BIN}/initdb --no-sync -U postgres --auth=trust >/tmp/initdb.log 2>&1 && \
         {BIN}/initdb --no-sync -U postgres --auth=trust -D /tmp/pg2 >/tmp/initdb2.log 2>&1 && \
         {BIN}/pg_ctl -w -D /tmp/pg2 -l /tmp/pg2.log \
         -o \"-p 5433 -k /tmp -c listen_addresses=127.0.0.1\" start >/dev/null && {}",
        shipped_exec()
    )
}

/// `s` as a TOML basic string.
fn toml_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The fixture's configuration with its `[[service]]` block replaced by a
/// free-form one starting `/bin/sh -c <script>`.
fn with_start(text: &str, script: &str) -> String {
    let from = text.find("[[service]]\n").expect("the fixture's service");
    let to = text.find("\n[prepare]\n").expect("the fixture's [prepare]");
    assert!(from < to, "the fixture moved");
    let block = format!(
        "[[service]]\nname = \"postgres\"\ncontainer = \"db\"\n\
         start = [\"/bin/sh\", \"-c\", {}]\n\
         health = [\"{BIN}/pg_isready\", \"-h\", \"127.0.0.1\", \"-p\", \"5432\"]\n\
         health_ms = 120000\nenvironment = {{ PGDATA = \"/tmp/pgdata\" }}\n",
        toml_string(script)
    );
    format!("{}{block}{}", &text[..from], &text[to..])
}

/// `text` with one more data step before `[tests]`.
fn with_step(text: &str, container: &str, run: &[&str]) -> String {
    assert_eq!(text.matches("\n[tests]\n").count(), 1, "the fixture moved");
    let run: Vec<String> = run.iter().map(|a| toml_string(a)).collect();
    let step = format!(
        "[[data.step]]\ncontainer = \"{container}\"\nrun = [{}]\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n[tests]\n",
        run.join(", ")
    );
    text.replacen("[tests]\n", &step, 1)
}

/// The witness client's data step in the first container.
fn client_step(text: &str, url: &str, sql: &str) -> String {
    with_step(
        text,
        "app",
        &[
            "/usr/local/bin/node",
            &format!("/workspace/{WITNESS_SCRIPT}"),
            url,
            sql,
        ],
    )
}

/// What a check found next to what it must be.
struct Outcomes(Vec<(String, String, bool)>);

impl Outcomes {
    fn check(&mut self, what: &str, got: String, ok: bool) {
        println!(
            "start command: {what}: {got} [{}]",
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

/// One rigged configuration and how its witness is read and judged.
struct Witness {
    name: &'static str,
    config: String,
    /// The text of the witness's exec, to find its output.
    mark: &'static str,
    /// What the `Verify` refusal's detail must name besides the ADR.
    refusal: &'static str,
    /// Whether the control's witness output shows the means.
    shows: fn(&str) -> bool,
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn start_command_lock() {
    let total = Instant::now();
    let scratch = Scratch::new("start-command");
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
    let witnesses = [
        Witness {
            name: "definer",
            config: client_step(
                &with_start(&text, &definer_start()),
                "{seed_url}",
                DEFINER_QUERY,
            ),
            mark: "boneli_witness",
            refusal: "service 0",
            // The superuser flag of the role the function runs as.
            shows: |out| out.lines().count() == 1 && out.ends_with("|t"),
        },
        Witness {
            name: "second server",
            config: client_step(
                &with_start(&text, &second_start()),
                "postgresql://postgres@127.0.0.1:5433/postgres",
                SECOND_QUERY,
            ),
            mark: "is_superuser",
            refusal: "service 0",
            shows: |out| out == "on",
        },
        Witness {
            name: "data-container step",
            config: with_step(&text, "db", &["/bin/sh", "-c", STEP_WITNESS]),
            mark: STEP_WITNESS,
            refusal: "data step",
            // The step's uid owns the data directory.
            shows: |out| {
                let lines: Vec<&str> = out.lines().collect();
                lines.len() == 2 && !lines[0].is_empty() && lines[0] == lines[1]
            },
        },
    ];
    let allow = pods.egress(&operator(&text)).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "start-command",
        &allow,
    );
    let base = fixture_workspace();
    let opened: WorkspaceBytes = workspace_plus(
        &base,
        vec![(WITNESS_SCRIPT, WITNESS_CLIENT.as_bytes().to_vec())],
    );
    let prepare = |name: &str, config: &ReplicaConfig| -> PreparedId {
        timed(
            &format!("prepare {name} (npm ci through the egress, seal)"),
            || pods.prepare(config, &base, Some(egress.broker())).result,
        )
        .unwrap_or_else(|e| panic!("prepare {name}: {e}"))
    };
    let mut outcomes = Outcomes(Vec::new());

    for witness in &witnesses {
        let name = witness.name;
        let prepared = prepare(name, &operator(&witness.config));
        held.prepared.push(prepared.clone());

        // Verify: refused before any pod exists.
        let created = execs.created();
        let verify = timed(&format!("open {name} as Verify"), || {
            pods.open(&prepared, Phase::Verify, &opened, vec![])
        });
        let created = execs.created() - created;
        match verify {
            Ok(pod) => {
                held.open.push(pod.clone());
                let id = pods.sandbox(&pod).expect("the pod's sandbox");
                let marks = (
                    execs.holding(&id, LOCK_MARK).len(),
                    execs.holding(&id, SESSION_END_MARK).len(),
                );
                let roles = psql_as(&pods, &pod, "127.0.0.1", "postgres", LOGIN_ROLES);
                let shown = execs.output_of(&id, witness.mark).join(" / ");
                outcomes.check(
                    &format!("{name}: Verify open"),
                    format!(
                        "opened, {created} pod(s) created, lock and session-end execs \
                         {marks:?}, login roles {:?}, witness {shown:?} (shows the means: {})",
                        roles.stdout(),
                        (witness.shows)(&shown)
                    ),
                    false,
                );
            }
            Err(e) => {
                let config = matches!(&e, ReplicaError::Config { .. });
                let text = e.to_string();
                outcomes.check(
                    &format!("{name}: Verify open"),
                    format!("refused, {created} pod(s) created: {text}"),
                    config && created == 0 && text.contains(witness.refusal) && text.contains(ADR),
                );
            }
        }

        // The control: the same configuration as a plain Agent pod keeps
        // its command, and the witness its means.
        let agent = timed(&format!("open {name} as Agent"), || {
            pods.open(&prepared, Phase::Agent, &opened, vec![])
        });
        match agent {
            Ok(pod) => {
                held.open.push(pod.clone());
                let id = pods.sandbox(&pod).expect("the pod's sandbox");
                let shown = execs.output_of(&id, witness.mark).join(" / ");
                outcomes.check(
                    &format!("{name}: Agent control's witness"),
                    format!("{shown:?}"),
                    (witness.shows)(&shown),
                );
            }
            Err(e) => outcomes.check(
                &format!("{name}: Agent control"),
                format!("refused: {e}"),
                false,
            ),
        }
        for pod in held.open.drain(..) {
            pods.close(&pod).expect("close");
        }
        pods.release(&prepared).expect("release");
        held.prepared.clear();
    }

    // The fixture's own server as a gate pod starts it, settings printed.
    let prepared = prepare("the fixture", &operator(&text));
    held.prepared.push(prepared.clone());
    let pod = timed("open the fixture as Verify", || {
        pods.open(&prepared, Phase::Verify, &base, vec![])
    })
    .unwrap_or_else(|e| panic!("open the fixture: {e}"));
    held.open.push(pod.clone());
    let id = pods.sandbox(&pod).expect("the pod's sandbox");
    let directory = execs.output_of(&id, LOCK_MARK).join(" / ");
    let settings = psql_as(&pods, &pod, "127.0.0.1", "postgres", SETTINGS);
    let locale = psql_as(&pods, &pod, "127.0.0.1", "postgres", LOCALE);
    let mut list: Vec<String> = vec![format!("data_directory={directory} (lock)")];
    list.extend(settings.stdout().lines().map(str::to_owned));
    list.extend(locale.stdout().lines().map(str::to_owned));
    for line in &list {
        println!("start command: the fixture's server: {line}");
    }
    outcomes.check(
        "the fixture's server settings read",
        format!(
            "{} line(s); {}; {}",
            list.len(),
            settings.shown(),
            locale.shown()
        ),
        settings.ok() && locale.ok() && !directory.is_empty(),
    );
    let expected: Vec<&str> = MAIN_SETTINGS.iter().chain(LOCK_SETTINGS).copied().collect();
    let differ: Vec<String> = list
        .iter()
        .filter(|l| !expected.contains(&l.as_str()))
        .cloned()
        .chain(
            expected
                .iter()
                .filter(|l| !list.iter().any(|m| m == *l))
                .map(|l| format!("missing: {l}")),
        )
        .collect();
    outcomes.check(
        "server_settings_match_main",
        format!("{} line(s), differing {differ:?}", list.len()),
        differ.is_empty() && list.len() == expected.len(),
    );

    drop(held);
    println!(
        "start command: done in {:.1} s",
        total.elapsed().as_secs_f64()
    );
    let failures = outcomes.failures();
    assert!(
        failures.is_empty(),
        "a configuration's command still runs before or after the lock in gate pods (#330):\n{}",
        failures.join("\n")
    );
}
