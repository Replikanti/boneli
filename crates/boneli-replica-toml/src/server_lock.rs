//! The server lock of a gate pod's database (#324, ADR-092) and the check
//! of what the data role left on it (#329, ADR-094).
//!
//! Before any code of the tree under verification runs in a pod of
//! `empties_scratch` (a `Verify` pod, or an `Agent` pod with the tally's
//! broker), the pod adapter runs [`LOCK_SCRIPT`] in the `[data]`
//! container as the configuration's data role, which must then be the
//! server's superuser (D1):
//!
//! 1. [`lock_statement`] creates [`LOCK_ROLE`] (`SUPERUSER NOLOGIN`), becomes it
//!    through `SET SESSION AUTHORIZATION` (PostgreSQL checks only the
//!    authenticated user's superuser attribute, and `RenameRole` refuses
//!    only the session user and the outer user), renames the data role to
//!    [`RETIRED_SUPERUSER`], makes every role but the lock's own `NOLOGIN`
//!    and creates a role of the data role's name with `LOGIN CREATEDB`
//!    and nothing else, with the old password hash when there was one; a
//!    post-condition then requires exactly that one login role (D1, D2);
//! 2. [`AUTOVACUUM_OFF`] and [`autovacuum_stopped`] turn autovacuum off
//!    for the server's life and wait until neither its launcher nor a
//!    worker is left, so no table the data role makes is ever analyzed by
//!    a process outside its sessions (#329, ADR-094 D6);
//! 3. [`end_sessions`] ends every other client session, still as the
//!    lock's role (D4);
//! 4. [`AUTOVACUUM_READ_BACK`] requires the session to read autovacuum
//!    off, and [`DATA_DIRECTORY`] prints the server's data directory,
//!    readable by a superuser only (D6).
//!
//! After the data steps the adapter runs [`after_data_steps`] as the data
//! role through `PSQL_SCRIPT`: [`PROBE_NO_PROGRAM`] and [`end_sessions`]
//! again (D4), then [`state_check`] with one database (#329, ADR-094).
//! Right after setup it runs [`after_setup`] the same way:
//! [`end_sessions`], then [`state_check`] with none. The check refuses
//! what the data role can leave on the server outside the template: a
//! setting of its own, a database but the seed, an object in another
//! database, a prepared transaction, and a database close enough to
//! wraparound that a forced vacuum could start; it first waits until no
//! other process is attached to a database (ADR-094 D1, D6). Both pin
//! `search_path` first ([`SEARCH_PATH`]).
//!
//! The SQL is fixed text. The only values put into it are a decimal
//! timeout and the expected database count, 0 or 1; no role name crosses
//! from Rust, the data role's name is read in the server as
//! `CURRENT_USER`. Every catalog relation and function is
//! qualified with `pg_catalog.`, as in ADR-052.

/// The superuser that runs the lock: created `SUPERUSER NOLOGIN`, so no
/// client can ever log in as it, and kept as the session user of the
/// lock's own psql, which exits with its exec.
pub const LOCK_ROLE: &str = "boneli_lock";

/// The name the configuration's superuser takes once it is locked out:
/// still the bootstrap superuser (OID 10), now `NOLOGIN`.
pub const RETIRED_SUPERUSER: &str = "boneli_superuser";

/// The largest `statement_timeout` PostgreSQL takes, in milliseconds
/// (`INT_MAX`).
pub const MAX_STATEMENT_TIMEOUT_MS: u64 = 2_147_483_647;

/// The script of the lock in the database container: psql with no
/// start-up file, quiet, unaligned, stopping at the first error, on the
/// database `$1`, with six commands sent one after the other in one
/// session: `$2` the lock, `$3` autovacuum off, `$4` the wait for its
/// processes to end, `$5` the session end, `$6` the read-back of
/// autovacuum, `$7` the data directory. Its whole output is the data
/// directory's line.
pub const LOCK_SCRIPT: &str = "exec psql -X -q -A -t -v ON_ERROR_STOP=1 -d \"$1\" -c \"$2\" \
     -c \"$3\" -c \"$4\" -c \"$5\" -c \"$6\" -c \"$7\"";

/// Turns autovacuum off for the server's life, as the lock's superuser
/// (#329, ADR-094 D6). `ALTER SYSTEM` cannot run in a transaction block,
/// so it is a command of its own after the lock's transaction.
pub const AUTOVACUUM_OFF: &str = "ALTER SYSTEM SET autovacuum = off";

/// Reloads the configuration and waits until neither the autovacuum
/// launcher nor a worker is left (#329, ADR-094 D6). The postmaster reads
/// the file before it signals its children, so a launcher that has
/// exited read autovacuum off, and the postmaster no longer starts one
/// but for a database at wraparound risk, which [`state_check`] refuses.
/// A worker already running ends its database and is not replaced.
pub fn autovacuum_stopped(wall_ms: u64) -> String {
    format!(
        "{timeout} \
DO $boneli$ BEGIN \
PERFORM pg_catalog.pg_reload_conf(); \
LOOP \
PERFORM pg_catalog.pg_stat_clear_snapshot(); \
EXIT WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a \
WHERE a.backend_type IN ('autovacuum launcher', 'autovacuum worker')); \
PERFORM pg_catalog.pg_sleep(0.01); \
END LOOP; \
END $boneli$;",
        timeout = statement_timeout(wall_ms)
    )
}

/// Fails unless this session reads autovacuum off: it runs as a later
/// command than [`autovacuum_stopped`], so the reload the server signalled
/// during that wait is applied before it (#329, ADR-094 D6).
pub const AUTOVACUUM_READ_BACK: &str = "DO $boneli$ BEGIN \
IF pg_catalog.current_setting('autovacuum') <> 'off' THEN \
RAISE EXCEPTION 'boneli: autovacuum is still on after the server lock (ADR-094)'; \
END IF; \
END $boneli$;";

/// Prints the server's data directory, one line (D6).
pub const DATA_DIRECTORY: &str = "SELECT pg_catalog.current_setting('data_directory')";

/// Fails unless running a program from the server is refused with
/// `insufficient_privilege` (42501): the data role after the lock may not
/// start one (D2). The program is `true`, so a server that ran it anyway
/// ran nothing.
pub const PROBE_NO_PROGRAM: &str = "DO $boneli$ BEGIN \
EXECUTE 'COPY (SELECT 1) TO PROGRAM ''true'''; \
RAISE EXCEPTION 'boneli: the data role ran a program on the database server (ADR-092)'; \
EXCEPTION WHEN insufficient_privilege THEN NULL; \
END $boneli$;";

/// Half of `wall_ms`, the wall limit of the exec the statement runs in,
/// within 1 and [`MAX_STATEMENT_TIMEOUT_MS`]: the server ends a wait that
/// does not end, and psql reports it, before the exec's wall limit does.
pub fn statement_timeout_ms(wall_ms: u64) -> u64 {
    (wall_ms / 2).clamp(1, MAX_STATEMENT_TIMEOUT_MS)
}

/// `SET statement_timeout` to [`statement_timeout_ms`] of `wall_ms`.
pub fn statement_timeout(wall_ms: u64) -> String {
    format!("SET statement_timeout = {};", statement_timeout_ms(wall_ms))
}

/// The lock (D1), one transaction: psql sends it as one query, which the
/// server runs as one implicit transaction, so a failure anywhere leaves
/// every role as it was. `boneli.data_role` keeps the data role's name
/// for the statements after `SET SESSION AUTHORIZATION`, which changes
/// `CURRENT_USER`; it is local to the transaction.
pub fn lock_statement(wall_ms: u64) -> String {
    format!(
        "{timeout} \
DO $boneli$ BEGIN \
IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER AND r.rolsuper) THEN \
RAISE EXCEPTION 'boneli: the data role is no superuser, so the database server cannot be locked (ADR-092)'; \
END IF; \
PERFORM pg_catalog.set_config('boneli.data_role', CURRENT_USER, true); \
END $boneli$; \
CREATE ROLE {LOCK_ROLE} SUPERUSER NOLOGIN; \
SET SESSION AUTHORIZATION {LOCK_ROLE}; \
DO $boneli$ DECLARE \
data_role pg_catalog.name := pg_catalog.current_setting('boneli.data_role'); \
hash pg_catalog.text; \
other pg_catalog.name; \
BEGIN \
SELECT a.rolpassword INTO hash FROM pg_catalog.pg_authid a WHERE a.rolname = data_role; \
EXECUTE pg_catalog.format('ALTER ROLE %I RENAME TO {RETIRED_SUPERUSER}', data_role); \
FOR other IN SELECT a.rolname FROM pg_catalog.pg_authid a \
WHERE a.rolcanlogin AND a.rolname <> '{LOCK_ROLE}' LOOP \
EXECUTE pg_catalog.format('ALTER ROLE %I NOLOGIN', other); \
END LOOP; \
EXECUTE pg_catalog.format('CREATE ROLE %I LOGIN CREATEDB NOSUPERUSER NOCREATEROLE \
NOREPLICATION NOBYPASSRLS INHERIT', data_role); \
IF hash IS NOT NULL THEN \
EXECUTE pg_catalog.format('ALTER ROLE %I PASSWORD %L', data_role, hash); \
END IF; \
END $boneli$; \
DO $boneli$ DECLARE \
data_role pg_catalog.name := pg_catalog.current_setting('boneli.data_role'); \
BEGIN \
IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_authid a WHERE a.rolcanlogin) <> 1 \
OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_authid a WHERE a.rolname = data_role \
AND a.rolcanlogin AND a.rolcreatedb AND NOT a.rolsuper AND NOT a.rolcreaterole \
AND NOT a.rolreplication AND NOT a.rolbypassrls) \
OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m \
JOIN pg_catalog.pg_authid a ON a.oid = m.member WHERE a.rolname = data_role) THEN \
RAISE EXCEPTION 'boneli: the server lock did not leave exactly one login role, without superuser and in no role (ADR-092)'; \
END IF; \
END $boneli$;",
        timeout = statement_timeout(wall_ms)
    )
}

/// Ends every client session but this one and waits until none is left
/// (D4): ends them again on every look, so one that connects meanwhile is
/// ended too, and the statement timeout bounds the wait. It goes by
/// `backend_type`, never by user: the logical replication launcher is a
/// background worker without a client that `pg_stat_activity` shows with
/// the bootstrap superuser's id, and ending it as a role without
/// superuser is an error.
pub fn end_sessions(wall_ms: u64) -> String {
    format!(
        "{timeout} \
DO $boneli$ BEGIN \
LOOP \
PERFORM pg_catalog.pg_stat_clear_snapshot(); \
PERFORM pg_catalog.pg_terminate_backend(a.pid) FROM pg_catalog.pg_stat_activity a \
WHERE a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid(); \
PERFORM pg_catalog.pg_stat_clear_snapshot(); \
EXIT WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a \
WHERE a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()); \
PERFORM pg_catalog.pg_sleep(0.01); \
END LOOP; \
END $boneli$;",
        timeout = statement_timeout(wall_ms)
    )
}

/// Pins the session's `search_path` to `pg_catalog` (then `pg_temp`), so
/// a default of the role's own (`search_path = public, pg_catalog`)
/// cannot put a relation of the workload in front of a catalog name the
/// check reads (#329, ADR-094 D1). Every name is qualified already; the
/// pin keeps it so when one is not.
pub const SEARCH_PATH: &str = "SET search_path = pg_catalog, pg_temp;";

/// The start of the error the state check raises: the counts follow, no
/// name (#329, ADR-094 D1).
pub const STATE_MESSAGE: &str = "boneli: the data role left state on the database server";

/// Fails unless the data role has no setting of its own (role and
/// role-in-database defaults, counted per setting), owns exactly
/// `databases` databases, owns nothing in any other database, no
/// prepared transaction exists, and no database has reached half of
/// either freeze age at which the server forces an autovacuum worker
/// even with autovacuum off (#329, ADR-094 D1, D6). It first waits until
/// no other process is attached to a database (`datid`, which every role
/// reads of every process): after the session end only a process that
/// is no client session can be (an autovacuum, parallel or background
/// worker), and what it did commits or ends before the counts. It
/// runs as the data role, which it finds by `CURRENT_USER`; the error
/// carries the five counts and no name. The lock creates the role fresh,
/// so the rule needs no baseline: 0 databases after setup, 1 (the seed)
/// after the data steps.
pub fn state_check(databases: u8) -> String {
    format!(
        "DO $boneli$ DECLARE \
me pg_catalog.oid; \
settings pg_catalog.int8; \
owned pg_catalog.int8; \
outside pg_catalog.int8; \
prepared pg_catalog.int8; \
aging pg_catalog.int8; \
BEGIN \
LOOP \
PERFORM pg_catalog.pg_stat_clear_snapshot(); \
EXIT WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a \
WHERE a.datid IS NOT NULL AND a.pid <> pg_catalog.pg_backend_pid()); \
PERFORM pg_catalog.pg_sleep(0.01); \
END LOOP; \
SELECT r.oid INTO STRICT me FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER; \
SELECT COALESCE(pg_catalog.sum(pg_catalog.cardinality(s.setconfig)), 0) INTO settings \
FROM pg_catalog.pg_db_role_setting s WHERE s.setrole = me; \
SELECT pg_catalog.count(*) INTO owned FROM pg_catalog.pg_shdepend d \
WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid = me \
AND d.dbid = 0 AND d.classid = 'pg_catalog.pg_database'::pg_catalog.regclass; \
SELECT pg_catalog.count(*) INTO outside FROM pg_catalog.pg_shdepend d \
WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid = me \
AND d.dbid <> 0 AND d.dbid NOT IN (SELECT o.objid FROM pg_catalog.pg_shdepend o \
WHERE o.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND o.refobjid = me \
AND o.dbid = 0 AND o.classid = 'pg_catalog.pg_database'::pg_catalog.regclass); \
SELECT pg_catalog.count(*) INTO prepared FROM pg_catalog.pg_prepared_xacts; \
SELECT pg_catalog.count(*) INTO aging FROM pg_catalog.pg_database d \
WHERE pg_catalog.age(d.datfrozenxid) >= \
pg_catalog.current_setting('autovacuum_freeze_max_age')::pg_catalog.int8 / 2 \
OR pg_catalog.mxid_age(d.datminmxid) >= \
pg_catalog.current_setting('autovacuum_multixact_freeze_max_age')::pg_catalog.int8 / 2; \
IF settings <> 0 OR owned <> {databases} OR outside <> 0 OR prepared <> 0 OR aging <> 0 THEN \
RAISE EXCEPTION '{STATE_MESSAGE}: % setting(s), % database(s), % object(s) in other \
databases, % prepared transaction(s), % database(s) near wraparound (ADR-094)', \
settings, owned, outside, prepared, aging; \
END IF; \
END $boneli$;"
    )
}

/// What the adapter runs as the data role right after setup and the
/// reset that follows it, before the checks after setup and the data
/// steps (#329, ADR-094 D2): the statement timeout, the `search_path`
/// pin, the session end, then [`state_check`] with no database.
pub fn after_setup(wall_ms: u64) -> String {
    format!(
        "{} {SEARCH_PATH} {} {}",
        statement_timeout(wall_ms),
        end_sessions(wall_ms),
        state_check(0)
    )
}

/// What the adapter runs as the data role after the last data step and
/// before the snapshot is taken (ADR-092 D4, ADR-094 D2): the statement
/// timeout, the `search_path` pin, the probe that the role still cannot
/// run a program, the session end, then [`state_check`] with one
/// database, the seed.
pub fn after_data_steps(wall_ms: u64) -> String {
    format!(
        "{} {SEARCH_PATH} {PROBE_NO_PROGRAM} {} {}",
        statement_timeout(wall_ms),
        end_sessions(wall_ms),
        state_check(1)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every statement the module builds, at a timeout of `wall_ms`.
    fn statements(wall_ms: u64) -> [String; 12] {
        [
            lock_statement(wall_ms),
            end_sessions(wall_ms),
            after_data_steps(wall_ms),
            after_setup(wall_ms),
            String::from(PROBE_NO_PROGRAM),
            String::from(DATA_DIRECTORY),
            state_check(0),
            state_check(1),
            String::from(SEARCH_PATH),
            String::from(AUTOVACUUM_OFF),
            autovacuum_stopped(wall_ms),
            String::from(AUTOVACUUM_READ_BACK),
        ]
    }

    #[test]
    fn lock_statement_timeout_is_half_the_wall() {
        for (wall, want) in [
            (120_000, 60_000),
            (1_000, 500),
            (3, 1),
            (1, 1),
            (0, 1),
            (4_294_967_294, 2_147_483_647),
            (4_294_967_296, 2_147_483_647),
            (u64::MAX, 2_147_483_647),
        ] {
            assert_eq!(statement_timeout_ms(wall), want, "wall {wall}");
            assert_eq!(
                statement_timeout(wall),
                format!("SET statement_timeout = {want};")
            );
            for statement in &statements(wall)[..4] {
                assert!(
                    statement.starts_with(&format!("SET statement_timeout = {want}; ")),
                    "{statement}"
                );
            }
        }
    }

    /// The statements carry no text but the decimal timeout: the same at
    /// every timeout once the number is taken out, and every catalog
    /// relation and function they name is in `pg_catalog`.
    #[test]
    fn lock_statements_are_qualified_and_take_no_text() {
        let base = statements(1_000);
        let unset = |statement: &str, wall: u64| {
            statement.replace(&statement_timeout(wall), "SET statement_timeout = N;")
        };
        for wall in [0, 2, 120_000, u64::MAX] {
            for (statement, at_base) in statements(wall).iter().zip(&base) {
                assert_eq!(unset(statement, wall), unset(at_base, 1_000), "wall {wall}");
            }
        }
        let catalog = [
            "pg_roles",
            "pg_authid",
            "pg_auth_members",
            "pg_stat_activity",
            "set_config",
            "current_setting",
            "format",
            "count",
            "pg_stat_clear_snapshot",
            "pg_terminate_backend",
            "pg_backend_pid",
            "pg_sleep",
            "pg_db_role_setting",
            "pg_shdepend",
            "pg_prepared_xacts",
            "pg_database",
            "cardinality",
            "sum",
            "regclass",
            "int8",
            "pg_reload_conf",
            "age",
            "mxid_age",
        ];
        for statement in &base {
            for name in catalog {
                for (at, _) in statement.match_indices(name) {
                    let before = &statement[..at];
                    let word_start = !before
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                    let after = statement[at + name.len()..].chars().next();
                    let word_end = !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                    // `boneli.data_role` and the like are no catalog names.
                    if word_start && word_end {
                        assert!(
                            before.ends_with("pg_catalog."),
                            "{name} unqualified in {statement}"
                        );
                    }
                }
            }
        }
        // The one role name either side takes is read in the server.
        for statement in &base {
            assert!(!statement.contains("postgres"), "{statement}");
        }
    }

    /// The lock leaves one role that can log in: it makes every other one
    /// `NOLOGIN`, skips only its own, and checks the end state.
    #[test]
    fn lock_statement_leaves_one_login_role() {
        let lock = lock_statement(1_000);
        let has = |text: &str| assert!(lock.contains(text), "{text} not in {lock}");
        has("CREATE ROLE boneli_lock SUPERUSER NOLOGIN;");
        has("SET SESSION AUTHORIZATION boneli_lock;");
        has("'ALTER ROLE %I RENAME TO boneli_superuser'");
        has("WHERE a.rolcanlogin AND a.rolname <> 'boneli_lock' LOOP");
        has("'ALTER ROLE %I NOLOGIN'");
        has(
            "'CREATE ROLE %I LOGIN CREATEDB NOSUPERUSER NOCREATEROLE NOREPLICATION NOBYPASSRLS \
             INHERIT'",
        );
        has("WHERE a.rolcanlogin) <> 1");
        has("pg_catalog.pg_auth_members m");
        // The membership check is an alternative of the failing condition
        // as written, not one a constant can switch off.
        has("AND NOT a.rolbypassrls) OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m ");
        // In this order: the superuser check before anything changes, the
        // rename before the new role takes the name, the check last.
        let at = |text: &str| lock.find(text).expect(text);
        assert!(at("r.rolsuper") < at("CREATE ROLE boneli_lock"));
        assert!(at("CREATE ROLE boneli_lock") < at("SET SESSION AUTHORIZATION"));
        assert!(at("SET SESSION AUTHORIZATION") < at("RENAME TO"));
        assert!(at("RENAME TO") < at("NOLOGIN', other"));
        assert!(at("NOLOGIN', other") < at("CREATE ROLE %I LOGIN"));
        assert!(at("CREATE ROLE %I LOGIN") < at("PASSWORD %L"));
        assert!(at("PASSWORD %L") < at("<> 1"));
        // No transaction control: the whole lock is one query, one
        // implicit transaction.
        for word in ["BEGIN;", "COMMIT", "ROLLBACK", "SAVEPOINT"] {
            assert!(!lock.contains(word), "{word}");
        }
        assert_eq!(LOCK_SCRIPT.matches("-c \"$").count(), 6);
    }

    /// Autovacuum goes off as its own command (`ALTER SYSTEM` refuses a
    /// transaction block), the wait reloads and then looks until neither
    /// the launcher nor a worker is left, and the read-back comes as a
    /// later command, after the session applied the reload (#329, ADR-094
    /// D6).
    #[test]
    fn lock_turns_autovacuum_off() {
        assert_eq!(AUTOVACUUM_OFF, "ALTER SYSTEM SET autovacuum = off");
        assert!(!AUTOVACUUM_OFF.contains(';'));
        let stopped = autovacuum_stopped(1_000);
        let at = |text: &str| stopped.find(text).expect(text);
        assert!(stopped.starts_with("SET statement_timeout = 500; DO $boneli$"));
        assert!(at("pg_catalog.pg_reload_conf()") < at("LOOP"));
        assert!(stopped.contains(
            "EXIT WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a WHERE \
             a.backend_type IN ('autovacuum launcher', 'autovacuum worker'));"
        ));
        assert_eq!(stopped.matches("EXIT").count(), 1);
        assert!(
            AUTOVACUUM_READ_BACK.contains(
                "IF pg_catalog.current_setting('autovacuum') <> 'off' THEN RAISE EXCEPTION"
            )
        );
        // In the script: the lock, autovacuum off, the wait, the session
        // end, the read-back, the data directory, each its own command.
        assert!(
            LOCK_SCRIPT
                .ends_with("-d \"$1\" -c \"$2\" -c \"$3\" -c \"$4\" -c \"$5\" -c \"$6\" -c \"$7\"")
        );
    }

    /// The session end goes by `backend_type`, never by user, and spares
    /// its own session.
    #[test]
    fn end_sessions_targets_client_backends_only() {
        let end = end_sessions(1_000);
        assert_eq!(end.matches("a.backend_type = 'client backend'").count(), 2);
        assert_eq!(
            end.matches("a.pid <> pg_catalog.pg_backend_pid()").count(),
            2
        );
        for word in ["usesysid", "usename", "datname", "application_name"] {
            assert!(!end.contains(word), "{word}");
        }
        let at = |text: &str| end.find(text).expect(text);
        assert!(at("pg_terminate_backend") < at("EXIT WHEN"));
        assert!(at("EXIT WHEN") < at("pg_sleep"));
        // The loop's one exit is that no other client session is left: it
        // looks again until then, never after one pass.
        assert_eq!(end.matches("EXIT").count(), 1);
        assert!(
            end.contains("EXIT WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a WHERE")
        );
        assert!(end.contains("pg_catalog.pg_sleep(0.01); END LOOP;"));
        // The probe expects exactly the privilege error and raises on a
        // program that ran.
        assert!(PROBE_NO_PROGRAM.contains("EXCEPTION WHEN insufficient_privilege THEN NULL"));
        // A program that ran is an error that ends the exec, not a notice.
        assert!(PROBE_NO_PROGRAM.contains(
            "'; RAISE EXCEPTION 'boneli: the data role ran a program on the database server"
        ));
        assert_eq!(PROBE_NO_PROGRAM.matches("RAISE").count(), 1);
        let after = after_data_steps(1_000);
        let probe = after.find(PROBE_NO_PROGRAM).expect("the probe");
        assert!(probe < after.find("pg_terminate_backend").expect("the end"));
    }

    /// The state check counts each class it refuses and compares each with
    /// its own bound: settings per setting (`cardinality`, so two defaults
    /// in one row count 2), the databases the role owns against the count
    /// it is given, its objects in any other database, every prepared
    /// transaction (ADR-094, D1). The bound is the only number in it.
    #[test]
    fn state_check_counts_each_class() {
        let check = state_check(1);
        let has = |text: &str| assert!(check.contains(text), "{text} not in {check}");
        has(
            "SELECT r.oid INTO STRICT me FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER;",
        );
        has(
            "SELECT COALESCE(pg_catalog.sum(pg_catalog.cardinality(s.setconfig)), 0) INTO settings \
             FROM pg_catalog.pg_db_role_setting s WHERE s.setrole = me;",
        );
        // Owned databases: shared rows (`dbid` 0) of class pg_database.
        has(
            "INTO owned FROM pg_catalog.pg_shdepend d WHERE d.refclassid = \
             'pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid = me AND d.dbid = 0 AND \
             d.classid = 'pg_catalog.pg_database'::pg_catalog.regclass;",
        );
        // Objects outside: rows of any database the role does not own.
        has(
            "INTO outside FROM pg_catalog.pg_shdepend d WHERE d.refclassid = \
             'pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid = me AND d.dbid <> 0 AND \
             d.dbid NOT IN (SELECT o.objid FROM pg_catalog.pg_shdepend o",
        );
        has("SELECT pg_catalog.count(*) INTO prepared FROM pg_catalog.pg_prepared_xacts;");
        // Near wraparound: half of either freeze age, the two at which the
        // server starts a worker with autovacuum off.
        has(
            "INTO aging FROM pg_catalog.pg_database d WHERE pg_catalog.age(d.datfrozenxid) >= \
             pg_catalog.current_setting('autovacuum_freeze_max_age')::pg_catalog.int8 / 2 OR \
             pg_catalog.mxid_age(d.datminmxid) >= \
             pg_catalog.current_setting('autovacuum_multixact_freeze_max_age')::pg_catalog.int8 / \
             2;",
        );
        has(
            "IF settings <> 0 OR owned <> 1 OR outside <> 0 OR prepared <> 0 OR aging <> 0 THEN \
             RAISE EXCEPTION",
        );
        assert!(state_check(0).contains(
            "IF settings <> 0 OR owned <> 0 OR outside <> 0 OR prepared <> 0 OR aging <> 0 THEN"
        ));
        // Before any count: the wait until no other process is attached
        // to a database, by `datid`, whose one exit is that none is left.
        let at = |text: &str| check.find(text).expect(text);
        has(
            "LOOP PERFORM pg_catalog.pg_stat_clear_snapshot(); EXIT WHEN NOT EXISTS (SELECT 1 FROM \
             pg_catalog.pg_stat_activity a WHERE a.datid IS NOT NULL AND a.pid <> \
             pg_catalog.pg_backend_pid()); PERFORM pg_catalog.pg_sleep(0.01); END LOOP;",
        );
        assert_eq!(check.matches("EXIT").count(), 1);
        assert!(at("a.datid IS NOT NULL") < at("INTO STRICT me"));
        for databases in [0, 1, 2, 255] {
            assert_eq!(
                state_check(databases).replace(&format!("owned <> {databases} "), "owned <> N "),
                state_check(1).replace("owned <> 1 ", "owned <> N "),
            );
        }
        // The error carries the five counts and no name: five `%`, each a
        // count variable, and the message names the ADR.
        has(&format!(
            "RAISE EXCEPTION '{STATE_MESSAGE}: % setting(s), % database(s), % object(s) in other \
             databases, % prepared transaction(s), % database(s) near wraparound (ADR-094)', \
             settings, owned, outside, prepared, aging;"
        ));
        assert_eq!(check.matches('%').count(), 5);
        assert_eq!(check.matches("RAISE").count(), 1);
        for word in [
            "datname",
            "rolname,",
            "setconfig,",
            "gid",
            "BEGIN;",
            "COMMIT",
        ] {
            assert!(!check.contains(word), "{word}");
        }
    }

    /// After setup: the timeout, the `search_path` pin, the session end,
    /// then the check with no database, in that order: a session setup
    /// left cannot write between the check and the next step, and a
    /// default of the role's own cannot move a name the check reads
    /// (ADR-094, D1 and D2).
    #[test]
    fn after_setup_ends_sessions_before_the_check() {
        let after = after_setup(1_000);
        assert_eq!(
            after,
            format!(
                "SET statement_timeout = 500; {SEARCH_PATH} {} {}",
                end_sessions(1_000),
                state_check(0)
            )
        );
        assert_eq!(SEARCH_PATH, "SET search_path = pg_catalog, pg_temp;");
        assert!(!after.contains(PROBE_NO_PROGRAM));
    }

    /// After the data steps: the timeout, the pin, the probe, the session
    /// end, then the check with the seed as the one database (ADR-092 D4,
    /// ADR-094 D2). A role default of `statement_timeout` cannot cancel
    /// the check: the explicit `SET` comes first in the same session.
    #[test]
    fn after_data_checks_after_the_session_end() {
        let after = after_data_steps(1_000);
        assert_eq!(
            after,
            format!(
                "SET statement_timeout = 500; {SEARCH_PATH} {PROBE_NO_PROGRAM} {} {}",
                end_sessions(1_000),
                state_check(1)
            )
        );
        let at = |text: &str| after.find(text).expect(text);
        assert!(at("SET statement_timeout") < at(SEARCH_PATH));
        assert!(at(SEARCH_PATH) < at(PROBE_NO_PROGRAM));
        assert!(at(PROBE_NO_PROGRAM) < at("pg_terminate_backend"));
        assert!(at("pg_terminate_backend") < at(STATE_MESSAGE));
    }
}
