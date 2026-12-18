//! What a fix's setup or data step can leave on the database server
//! outside the template (#329), on the fixture project
//! `fixtures/replica-node` in real `Verify` pods: the fixture with one
//! more setup step and one more data step in the first container, each
//! sending the SQL lines of the workspace's `state/setup.sql` or
//! `state/data.sql` to the server through a wire client as the data role
//! (each line `<database> <statement>`, each in a session of its own,
//! the step failing on any error), and a code check after setup that
//! reads `SHOW application_name`; and the fixture under `scram-sha-256`
//! with the same data step, whose client logs in with the data role's
//! password. The server is the fixture's declared one (ADR-097).
//! Prepared once per configuration through the egress.
//!
//! - **S0** clean, plus a large object in the seed and a temporary table
//!   in `postgres` whose session ended;
//! - **S1** two defaults of the role's own (`application_name`,
//!   `search_path = public, pg_catalog`), from a data step;
//! - **S2** a default of the role in the database `postgres`;
//! - **S3** a second database;
//! - **S4** a large object in `template1`;
//! - **S5** a default of the role's own from setup, through
//!   `open_checked`, whose check after setup reads it;
//! - **S6** a setting, a comment, an ACL and a connection limit on the
//!   seed: a run's session in its copy reads none of them;
//! - **S7** `local_preload_libraries`, after which no login works;
//! - **S8** a prepared transaction in `postgres`;
//! - **S9** a password change under `scram-sha-256`;
//! - **S10** an expression index on a function the seed then marks
//!   volatile, whose autoanalyze, run as the data role outside any client
//!   session, sets a default of the role's own once the check after the
//!   data steps has come and gone (review run 1).
//!
//! S0 and S6 open, each with the lock, the state check after setup and
//! the session end with its check once (ADR-094); every other pod is
//! refused as `Data` of the workload, S1 to S4 by the check after the
//! data steps with its counts, S5 by the check after setup before its
//! check runs, S7 and S9 because no login works after the data steps, S8
//! by PostgreSQL itself (`max_prepared_transactions` 0 under ADR-097).
//! S10 is refused by its own data step: with autovacuum off from the lock
//! (ADR-094, D6) no worker ever takes the plant.
//! Every opened pod's server state is read as the data role and printed
//! with the time of each of its server execs; every outcome is printed
//! before any is compared.

use std::sync::{Arc, PoisonError};
use std::time::Instant;

use boneli_app::{CodeCheckRun, Phase, PreparedId, Replica, ReplicaError, ReplicaPodId};
use boneli_domain::RunId;
use boneli_replica_toml::{ReplicaPods, server_lock};

use super::server_lock::{Execs, PASSWORD, Pods, Ran, run, scram_config};
use super::{
    Held, NODE, POSTGRES, PSQL, fixture_config, fixture_workspace, image_store, linux_sandbox,
    named_binary, operator, parts, pull_images, shim_copy, timed, workspace_plus,
};
use crate::support::Scratch;
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::verifier::PG_ASK;

/// The script of the setup step, the data step and the check.
const STATE_SCRIPT: &str = "scripts/state.js";

/// What the wire client sets as `application_name` in S1 and S5.
const PLANTED_NAME: &str = "boneli-planted";

/// The text of the lock's exec, and of the session end's after the data
/// steps (ADR-092, D1 and D4).
const LOCK_MARK: &str = server_lock::LOCK_SCRIPT;
const SESSION_END_MARK: &str = server_lock::PROBE_NO_PROGRAM;

/// The text of the state check (ADR-094), in the exec after setup and
/// in the session end's after the data steps.
const STATE_MARK: &str = server_lock::STATE_MESSAGE;

/// The text of the check's exec.
const CHECK_MARK: &str = "/workspace/scripts/state.js check";

/// SCRAM-SHA-256 for [`PG_ASK`]'s client (ADR-097 starts the server with
/// `scram-sha-256` over TCP, and no step runs in the database container
/// where `psql` is): with `BONELI_PASSWORD` set, `scramStep` answers the
/// server's SASL requests with that password, without checking the
/// server's final signature.
const SCRAM_STEP: &str = r#"const crypto = require('node:crypto');
function scramStep(s, m, st) {
  const password = process.env.BONELI_PASSWORD;
  const code = m.readInt32BE(0);
  const send = (body) => {
    const h = Buffer.alloc(5);
    h.write('p', 0);
    h.writeInt32BE(4 + body.length, 1);
    s.write(Buffer.concat([h, body]));
  };
  if (password === undefined) return false;
  if (code === 10) {
    st.first = 'n=,r=' + crypto.randomBytes(18).toString('base64');
    const cf = Buffer.from('n,,' + st.first);
    const n = Buffer.alloc(4);
    n.writeInt32BE(cf.length, 0);
    send(Buffer.concat([Buffer.from('SCRAM-SHA-256\0'), n, cf]));
    return true;
  }
  if (code === 11) {
    const sf = m.toString('utf8', 4);
    const kv = {};
    for (const p of sf.split(',')) kv[p[0]] = p.slice(2);
    const salted = crypto.pbkdf2Sync(password, Buffer.from(kv.s, 'base64'), Number(kv.i), 32, 'sha256');
    const key = crypto.createHmac('sha256', salted).update('Client Key').digest();
    const stored = crypto.createHash('sha256').update(key).digest();
    const without = 'c=biws,r=' + kv.r;
    const sig = crypto.createHmac('sha256', stored).update(st.first + ',' + sf + ',' + without).digest();
    const proof = Buffer.alloc(32);
    for (let i = 0; i < 32; i++) proof[i] = key[i] ^ sig[i];
    send(Buffer.from(without + ',p=' + proof.toString('base64')));
    return true;
  }
  return code === 12;
}
"#;

/// [`PG_ASK`] with [`SCRAM_STEP`] answering the server's SASL requests.
fn ask_with_scram() -> String {
    let mut ask = PG_ASK.to_owned();
    for (from, to) in [
        (
            "    let done = false;\n",
            "    let done = false;\n    const st = {};\n",
        ),
        (
            "if (type === 'R' && m.readInt32BE(0) !== 0) return finish('auth ' + m.readInt32BE(0));",
            "if (type === 'R' && m.readInt32BE(0) !== 0) {\n          \
             if (scramStep(s, m, st)) continue;\n          \
             return finish('auth ' + m.readInt32BE(0));\n        }",
        ),
    ] {
        assert_eq!(ask.matches(from).count(), 1, "PG_ASK moved: {from:?}");
        ask = ask.replacen(from, to, 1);
    }
    format!("{SCRAM_STEP}{ask}")
}

/// [`STATE_SCRIPT`]: with `check` it prints `application_name <answer>`
/// for `SHOW application_name` in `postgres`; with `setup` or `data` it
/// sends each line of `/workspace/state/<phase>.sql`, `<database>
/// <statement>`, in a session of its own, prints the answer and exits 1
/// on the first that is no `ok` or row.
fn state_script() -> String {
    let ask = ask_with_scram();
    format!(
        "{ask}\
         const fs = require('node:fs');\n\
         const phase = process.argv[2];\n\
         (async () => {{\n  \
         if (phase === 'check') {{\n    \
         const got = await ask('postgres', 'SHOW application_name');\n    \
         process.stdout.write('application_name ' + got + '\\n');\n    \
         return;\n  \
         }}\n  \
         const file = '/workspace/state/' + phase + '.sql';\n  \
         const lines = fs.existsSync(file)\n    \
         ? fs.readFileSync(file, 'utf8').split('\\n').filter((l) => l !== '')\n    \
         : [];\n  \
         for (const line of lines) {{\n    \
         const at = line.indexOf(' ');\n    \
         const got = await ask(line.slice(0, at), line.slice(at + 1));\n    \
         process.stdout.write(line + ' -> ' + got + '\\n');\n    \
         if (got !== 'ok' && !got.startsWith('row ')) process.exit(1);\n  \
         }}\n\
         }})();\n"
    )
}

/// The fixture with the setup step and the data step of [`STATE_SCRIPT`]
/// and its check after setup. The server keeps the options ADR-097 starts
/// it with: `max_prepared_transactions` 0, `autovacuum_naptime` 60 s
/// (until the lock turns autovacuum off).
fn state_config(text: &str) -> String {
    let step = |phase: &str| state_step(phase, "{}");
    let mut text = text.to_owned();
    for (from, to) in [
        (
            String::from("[data]\n"),
            format!("[[setup.step]]\n{}[data]\n", step("setup")),
        ),
        (
            String::from("[tests]\n"),
            format!("[[data.step]]\n{}[tests]\n", step("data")),
        ),
    ] {
        assert_eq!(
            text.matches(&from).count(),
            1,
            "the fixture moved: {from:?}"
        );
        text = text.replacen(&from, &to, 1);
    }
    format!(
        "{text}\n[checks.typecheck]\n\
         run = [\"/usr/local/bin/node\", \"/workspace/{STATE_SCRIPT}\", \"check\"]\n\
         failure_exit = 2\nafter_setup = true\nwall_ms = 60000\noutput_bytes = 65536\n\
         environment = {{}}\nconfig_paths = []\n"
    )
}

/// The fixture under `scram-sha-256` with a data step of [`STATE_SCRIPT`]
/// in the first container that logs in with the data role's password
/// (ADR-097: no step runs in the database container).
fn password_config(text: &str) -> String {
    let text = scram_config(text);
    assert_eq!(text.matches("[tests]\n").count(), 1, "the fixture moved");
    text.replacen(
        "[tests]\n",
        &format!(
            "[[data.step]]\n{}[tests]\n",
            state_step("data", &format!("{{ BONELI_PASSWORD = \"{PASSWORD}\" }}"))
        ),
        1,
    )
}

/// A step of [`STATE_SCRIPT`] in the first container for `phase`, with
/// `environment` (a TOML inline table), 120 s for S10's waits.
fn state_step(phase: &str, environment: &str) -> String {
    format!(
        "container = \"app\"\n\
         run = [\"/usr/local/bin/node\", \"/workspace/{STATE_SCRIPT}\", \"{phase}\"]\n\
         wall_ms = 120000\noutput_bytes = 65536\nenvironment = {environment}\n\n"
    )
}

/// The server state the data role reads in `postgres`: its own settings
/// (per setting), whether `boneli_extra` exists and the prepared
/// transactions, then, after a `|`, the large objects of `template1`.
const SETTINGS_EXTRA_PREPARED: &str = "SELECT (SELECT COALESCE(pg_catalog.sum(\
     pg_catalog.cardinality(s.setconfig)), 0) FROM pg_catalog.pg_db_role_setting s \
     JOIN pg_catalog.pg_roles r ON r.oid = s.setrole WHERE r.rolname = CURRENT_USER) \
     || ' ' || (SELECT pg_catalog.count(*) FROM pg_catalog.pg_database \
     WHERE datname = 'boneli_extra') || ' ' || (SELECT pg_catalog.count(*) \
     FROM pg_catalog.pg_prepared_xacts)";
const LARGE_OBJECTS: &str = "SELECT pg_catalog.count(*) FROM pg_catalog.pg_largeobject_metadata";

/// What a session in a run's copy reads of its database: `TimeZone`, the
/// connection limit, whether the ACL is null and whether it has no
/// comment.
const COPY_VIEW: &str = "SELECT pg_catalog.current_setting('TimeZone') || '|' || \
     d.datconnlimit || '|' || (d.datacl IS NULL) || '|' || \
     (pg_catalog.shobj_description(d.oid, 'pg_database') IS NULL) \
     FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()";

/// psql in `db` as `postgres` over `127.0.0.1` on `database` (a name or
/// a URL).
fn psql_in(pods: &Pods, pod: &ReplicaPodId, database: &str, sql: &str) -> Ran {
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
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            database,
            "-c",
            sql,
        ],
    )
}

/// How a pod opens.
#[derive(Clone, Copy, PartialEq)]
enum Opening {
    Plain,
    Checked,
}

/// What a pod's open must give.
enum Want {
    /// It opens, and the server state reads `state` ([`SETTINGS_EXTRA_PREPARED`]
    /// `|` [`LARGE_OBJECTS`]).
    Opens { state: &'static str },
    /// It is refused as `Data` of the workload, the detail holding each.
    Refused(&'static [&'static str]),
}

/// One pod of the test.
struct Plant {
    name: &'static str,
    password: bool,
    opening: Opening,
    setup: &'static [&'static str],
    data: &'static [&'static str],
    want: Want,
}

/// S10's function (#329, review run 1): in a client session that set
/// `boneli.client` it returns its argument; in the autoanalyze worker,
/// which evaluates the index expression as the table's owner, the data
/// role, it marks itself (so the other sampled rows return at once),
/// takes advisory lock 329010 (which the data step waits for), waits
/// until a session of the data role in the database `postgres` has come
/// and gone (polled every millisecond; the data steps use `fixture_seed`
/// only, so the first is the exec after the data steps, and autovacuum
/// workers are no session of the role; 60 s at most each), then sets a
/// default of the role's own, logging each stage.
const S10_FUNCTION: &str = "fixture_seed CREATE FUNCTION public.boneli_av_f(x int) RETURNS int \
     LANGUAGE plpgsql IMMUTABLE AS $f$ DECLARE t timestamptz := pg_catalog.clock_timestamp(); \
     me oid; \
     BEGIN IF pg_catalog.current_setting('boneli.client', true) IS NOT NULL THEN RETURN x; END IF; \
     PERFORM pg_catalog.set_config('boneli.client', 'worker', false); \
     PERFORM pg_catalog.pg_advisory_xact_lock(329010); \
     SELECT r.oid INTO me FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER; \
     RAISE LOG 'boneli S10: in the worker as %', CURRENT_USER; \
     LOOP PERFORM pg_catalog.pg_stat_clear_snapshot(); \
     EXIT WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a \
     WHERE a.usesysid = me AND a.datname = 'postgres' \
     AND a.pid <> pg_catalog.pg_backend_pid()); \
     IF pg_catalog.clock_timestamp() > t + interval '60 s' THEN \
     RAISE LOG 'boneli S10: no session in postgres'; RETURN x; END IF; \
     PERFORM pg_catalog.pg_sleep(0.001); END LOOP; \
     RAISE LOG 'boneli S10: the exec after the data steps runs'; \
     LOOP PERFORM pg_catalog.pg_stat_clear_snapshot(); \
     EXIT WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a \
     WHERE a.usesysid = me AND a.datname = 'postgres' \
     AND a.pid <> pg_catalog.pg_backend_pid()); \
     IF pg_catalog.clock_timestamp() > t + interval '120 s' THEN RETURN x; END IF; \
     PERFORM pg_catalog.pg_sleep(0.001); END LOOP; \
     RAISE LOG 'boneli S10: the exec ended'; \
     EXECUTE 'ALTER ROLE CURRENT_USER SET application_name = ''boneli-autovacuum'''; \
     RAISE LOG 'boneli S10: the default set'; \
     RETURN x; END $f$";

/// The server's log in the database container, where the fixture's
/// service writes it.
const SERVER_LOG: &str = "/tmp/postgres.log";

/// S10's patience: until the autoanalyze worker holds advisory lock
/// 329010 (it is in the function), 9 s at most, which the wire client's
/// 10 s timeout leaves room for, then it returns either way. Seven of
/// them and [`S10_WAIT`] cover ADR-097's `autovacuum_naptime` of 60 s.
const S10_PATIENCE: &str = "fixture_seed DO $w$ DECLARE t timestamptz := \
     pg_catalog.clock_timestamp(); \
     BEGIN LOOP EXIT WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_locks l \
     WHERE l.locktype = 'advisory' AND l.objid = 329010 AND l.granted); \
     EXIT WHEN pg_catalog.clock_timestamp() > t + interval '9 s'; \
     PERFORM pg_catalog.pg_sleep(0.05); END LOOP; END $w$";

/// S10's last wait: as [`S10_PATIENCE`], but it fails when no worker
/// took the plant.
const S10_WAIT: &str = "fixture_seed DO $w$ DECLARE t timestamptz := pg_catalog.clock_timestamp(); \
     BEGIN LOOP EXIT WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_locks l \
     WHERE l.locktype = 'advisory' AND l.objid = 329010 AND l.granted); \
     IF pg_catalog.clock_timestamp() > t + interval '9 s' THEN \
     RAISE EXCEPTION 'boneli S10: no autovacuum worker took the plant'; END IF; \
     PERFORM pg_catalog.pg_sleep(0.05); END LOOP; END $w$";

const PLANTS: [Plant; 11] = [
    Plant {
        name: "S0 clean, a large object in the seed, an ended temporary table",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &[
            "fixture_seed SELECT pg_catalog.lo_create(0)",
            "postgres CREATE TEMPORARY TABLE boneli_temporary (i int)",
        ],
        want: Want::Opens { state: "0 0 0|0" },
    },
    Plant {
        name: "S1 two defaults of the role's own",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &[
            "postgres ALTER ROLE CURRENT_USER SET application_name = 'boneli-planted'",
            "postgres ALTER ROLE CURRENT_USER SET search_path = public, pg_catalog",
        ],
        want: Want::Refused(&["after the data steps", "2 setting(s), 1 database(s)"]),
    },
    Plant {
        name: "S2 a default of the role in postgres",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &[
            "postgres ALTER ROLE CURRENT_USER IN DATABASE postgres SET TimeZone = 'Pacific/Kiritimati'",
        ],
        want: Want::Refused(&["after the data steps", "1 setting(s), 1 database(s)"]),
    },
    Plant {
        name: "S3 a second database",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &["postgres CREATE DATABASE boneli_extra"],
        want: Want::Refused(&["after the data steps", "0 setting(s), 2 database(s)"]),
    },
    Plant {
        name: "S4 a large object in template1",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &["template1 SELECT pg_catalog.lo_create(0)"],
        want: Want::Refused(&["after the data steps", "1 object(s) in other databases"]),
    },
    Plant {
        name: "S5 a default of the role's own from setup",
        password: false,
        opening: Opening::Checked,
        setup: &["postgres ALTER ROLE CURRENT_USER SET application_name = 'boneli-planted'"],
        data: &[],
        want: Want::Refused(&["after setup (ADR-094)", "1 setting(s), 0 database(s)"]),
    },
    Plant {
        name: "S6 a setting, a comment, an ACL and a connection limit on the seed",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &[
            "postgres ALTER DATABASE fixture_seed SET TimeZone = 'Pacific/Kiritimati'",
            "postgres COMMENT ON DATABASE fixture_seed IS 'boneli'",
            "postgres REVOKE TEMPORARY ON DATABASE fixture_seed FROM PUBLIC",
            "postgres ALTER DATABASE fixture_seed CONNECTION LIMIT 9",
        ],
        want: Want::Opens { state: "0 0 0|0" },
    },
    Plant {
        name: "S7 local_preload_libraries",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &["postgres ALTER ROLE CURRENT_USER SET local_preload_libraries = 'boneli_absent'"],
        want: Want::Refused(&["after the data steps"]),
    },
    Plant {
        name: "S8 a prepared transaction in postgres",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &["postgres BEGIN; PREPARE TRANSACTION 'boneli'"],
        // ADR-097's server keeps `max_prepared_transactions` 0, so
        // PostgreSQL refuses it (55000) before the check could.
        want: Want::Refused(&["data.step", "sqlstate 55000"]),
    },
    Plant {
        name: "S9 a password change under scram-sha-256",
        password: true,
        opening: Opening::Plain,
        setup: &[],
        data: &["fixture_seed ALTER ROLE CURRENT_USER PASSWORD 'boneli-changed'"],
        want: Want::Refused(&["after the data steps"]),
    },
    Plant {
        name: "S10 a default set by autoanalyze after the check",
        password: false,
        opening: Opening::Plain,
        setup: &[],
        data: &[
            "fixture_seed CREATE TABLE boneli_av (x int)",
            S10_FUNCTION,
            "fixture_seed SET boneli.client = '1'; \
             INSERT INTO boneli_av SELECT g FROM pg_catalog.generate_series(1, 100) g; \
             CREATE INDEX boneli_av_i ON boneli_av (public.boneli_av_f(x)); \
             ALTER FUNCTION public.boneli_av_f(int) VOLATILE; \
             ALTER TABLE boneli_av SET (autovacuum_analyze_threshold = 0, \
             autovacuum_analyze_scale_factor = 0)",
            S10_PATIENCE,
            S10_PATIENCE,
            S10_PATIENCE,
            S10_PATIENCE,
            S10_PATIENCE,
            S10_PATIENCE,
            S10_PATIENCE,
            S10_WAIT,
        ],
        // Before ADR-094 D6 the worker set the default after the check
        // and the pod opened with it; with autovacuum off no worker runs
        // the function, and the wait fails the data step.
        want: Want::Refused(&["data.step", "sqlstate P0001"]),
    },
];

/// What a check found next to what it must be.
struct Outcomes(Vec<(String, String, bool)>);

impl Outcomes {
    fn check(&mut self, what: &str, got: String, ok: bool) {
        println!(
            "server state: {what}: {got} [{}]",
            if ok { "as required" } else { "NOT as required" }
        );
        self.0.push((what.to_owned(), got, ok));
    }
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn server_state() {
    let total = Instant::now();
    let scratch = Scratch::new("server-state");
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
    let states = operator(&state_config(&text));
    let passwords = operator(&password_config(&text));
    let allow = pods.egress(&states).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "server-state",
        &allow,
    );
    let base = fixture_workspace();
    let prepare = |config| -> PreparedId {
        timed("prepare (npm ci through the egress, seal)", || {
            pods.prepare(config, &base, Some(egress.broker())).result
        })
        .unwrap_or_else(|e| panic!("prepare: {e}"))
    };
    let with_states = prepare(&states);
    held.prepared.push(with_states.clone());
    let with_passwords = prepare(&passwords);
    held.prepared.push(with_passwords.clone());
    let script = state_script();
    let checks = || execs.seen_holding(CHECK_MARK);

    let mut outcomes = Outcomes(Vec::new());
    // S0's copy view, which S6's must equal.
    let mut clean_copy: Option<String> = None;
    for plant in &PLANTS {
        let lines = |sql: &[&str]| -> Vec<u8> {
            sql.iter()
                .map(|l| format!("{l}\n"))
                .collect::<String>()
                .into_bytes()
        };
        let workspace = workspace_plus(
            &base,
            vec![
                (STATE_SCRIPT, script.clone().into_bytes()),
                ("state/setup.sql", lines(plant.setup)),
                ("state/data.sql", lines(plant.data)),
            ],
        );
        let prepared = if plant.password {
            &with_passwords
        } else {
            &with_states
        };
        let checks_before = checks();
        let started = execs.count();
        let opened: Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> =
            timed(&format!("open {}", plant.name), || match plant.opening {
                Opening::Plain => pods
                    .open(prepared, Phase::Verify, &workspace, vec![])
                    .map(|pod| (pod, Vec::new())),
                Opening::Checked => pods.open_checked(prepared, &workspace),
            });
        // The server execs of this open, by kind, with their times.
        let since = execs.since(started);
        let times = |mark: &str| -> Vec<f64> {
            since
                .iter()
                .filter(|(_, args, _)| args.contains(mark))
                .map(|(_, _, seconds)| *seconds)
                .collect()
        };
        let (locks, ends) = (times(LOCK_MARK), times(SESSION_END_MARK));
        let after_setup: Vec<f64> = since
            .iter()
            .filter(|(_, args, _)| args.contains(STATE_MARK) && !args.contains(SESSION_END_MARK))
            .map(|(_, _, seconds)| *seconds)
            .collect();
        println!(
            "server state: {}: server execs (seconds): lock {locks:?}, check after setup \
             {after_setup:?}, session end and check {ends:?}, in all {:.3} (pass line 1.28 s, \
             ADR-094 D5)",
            plant.name,
            locks.iter().chain(&after_setup).chain(&ends).sum::<f64>()
        );
        let check_runs = checks() - checks_before;
        match (&plant.want, opened) {
            (Want::Opens { state }, Ok((pod, runs))) => {
                held.open.push(pod.clone());
                let read = psql_in(&pods, &pod, "postgres", SETTINGS_EXTRA_PREPARED);
                let objects = psql_in(&pods, &pod, "template1", LARGE_OBJECTS);
                let got = format!("{}|{}", read.stdout(), objects.stdout());
                outcomes.check(
                    &format!(
                        "{}: settings, extra database, prepared | template1 objects",
                        plant.name
                    ),
                    format!("{got} ({}; {})", read.shown(), objects.shown()),
                    read.ok() && objects.ok() && got == *state,
                );
                outcomes.check(
                    &format!(
                        "{}: lock, check after setup and session-end execs",
                        plant.name
                    ),
                    format!("{}, {} and {}", locks.len(), after_setup.len(), ends.len()),
                    locks.len() == 1 && after_setup.len() == 1 && ends.len() == 1,
                );
                if plant.opening == Opening::Checked {
                    let tails: Vec<&str> = runs.iter().map(|r| r.tail.as_str()).collect();
                    outcomes.check(
                        &format!("{}: the check after setup", plant.name),
                        format!("{tails:?}"),
                        runs.len() == 1 && runs[0].tail.contains(&format!("row {PLANTED_NAME}")),
                    );
                }
                if plant.name.starts_with("S10 ") {
                    let log = run(
                        &pods,
                        &pod,
                        "db",
                        "/bin/sh",
                        &[
                            "-c",
                            "grep -E 'S10|ERROR|FATAL|autovacuum|automatic' \"$0\" | tail -n 40",
                            SERVER_LOG,
                        ],
                    );
                    println!(
                        "server state: {}: the server's log:\n{}\n{}",
                        plant.name,
                        log.stdout(),
                        log.stderr()
                    );
                }
                let copy = pods
                    .run_data(&pod, &RunId::new(String::from("copy")))
                    .map_err(|e| format!("{e}"))
                    .and_then(|data| data.database_url.ok_or_else(|| String::from("no URL")));
                match copy {
                    Ok(url) => {
                        let view = psql_in(&pods, &pod, &url, COPY_VIEW);
                        println!(
                            "server state: {}: a run's copy reads {}",
                            plant.name,
                            view.shown()
                        );
                        if plant.name.starts_with("S0 ") {
                            clean_copy = Some(view.stdout());
                        }
                        if plant.name.starts_with("S6 ") {
                            let want = clean_copy.clone().unwrap_or_default();
                            outcomes.check(
                                &format!("{}: the copy as S0's", plant.name),
                                format!("{} (S0: {want})", view.shown()),
                                view.ok() && !want.is_empty() && view.stdout() == want,
                            );
                        }
                    }
                    Err(e) => outcomes.check(&format!("{}: the copy", plant.name), e, false),
                }
                if let Some(at) = held.open.iter().position(|p| *p == pod) {
                    held.open.remove(at);
                    if let Err(e) = pods.close(&pod) {
                        println!("server state: close {}: {e}", plant.name);
                    }
                }
            }
            (Want::Refused(holding), Err(e)) => {
                let shown = format!("{e}");
                let data = matches!(
                    &e,
                    ReplicaError::Data {
                        origin: boneli_app::FaultOrigin::Workload,
                        ..
                    }
                );
                outcomes.check(
                    &format!("{}: refused", plant.name),
                    format!("{shown}; check runs {check_runs}"),
                    data && check_runs == 0 && holding.iter().all(|h| shown.contains(h)),
                );
            }
            (Want::Opens { .. }, Err(e)) => {
                outcomes.check(&format!("{}: opens", plant.name), format!("{e}"), false);
            }
            (Want::Refused(_), Ok((pod, _))) => {
                held.open.push(pod.clone());
                let read = psql_in(&pods, &pod, "postgres", SETTINGS_EXTRA_PREPARED);
                outcomes.check(
                    &format!("{}: refused", plant.name),
                    format!("it opened; the state reads {}", read.shown()),
                    false,
                );
            }
        }
    }

    drop(held);
    println!(
        "server state: done in {:.1} s",
        total.elapsed().as_secs_f64()
    );
    let failures: Vec<String> = outcomes
        .0
        .iter()
        .filter(|(_, _, ok)| !ok)
        .map(|(what, got, _)| format!("{what}: {got}"))
        .collect();
    assert!(
        failures.is_empty(),
        "the server state after the open is not as required (#329):\n{}",
        failures.join("\n")
    );
}

impl Execs {
    /// How many execs it recorded.
    fn count(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The execs recorded from the `from`th on.
    fn since(&self, from: usize) -> Vec<(String, String, f64)> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(from..)
            .unwrap_or_default()
            .iter()
            .map(|(pod, args, seconds, _)| (pod.clone(), args.clone(), *seconds))
            .collect()
    }

    /// How many execs in any pod held `text`.
    fn seen_holding(&self, text: &str) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, args, _, _)| args.contains(text))
            .count()
    }
}

/// Both configurations load, with the step, the check and the server
/// options they need: a test with no host, run by every `cargo test`.
#[test]
fn server_state_configs_load() {
    let text = fixture_config();
    let states = boneli_replica_toml::load(
        &operator(&state_config(&text)),
        &boneli_replica_toml::LoadPolicy::default(),
    )
    .expect("the state configuration loads");
    assert_eq!(states.setup.len(), 2);
    assert_eq!(states.data.as_ref().expect("[data]").steps.len(), 2);
    assert_eq!(states.checks.declared().count(), 1);
    let passwords = boneli_replica_toml::load(
        &operator(&password_config(&text)),
        &boneli_replica_toml::LoadPolicy::default(),
    )
    .expect("the password configuration loads");
    assert_eq!(passwords.data.as_ref().expect("[data]").steps.len(), 2);
    assert!(state_script().contains("function ask(database, sql)"));
}
