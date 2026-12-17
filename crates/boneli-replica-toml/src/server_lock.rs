//! The server lock of a gate pod's database (#324, ADR-092).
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
//! 2. [`end_sessions`] ends every other client session, still as the
//!    lock's role (D4);
//! 3. [`DATA_DIRECTORY`] prints the server's data directory, readable by a
//!    superuser only (D6).
//!
//! After the data steps the adapter runs [`after_data_steps`] as the data
//! role through `PSQL_SCRIPT`: [`PROBE_NO_PROGRAM`] and [`end_sessions`]
//! again (D4).
//!
//! The SQL is fixed text. The only value put into it is a decimal timeout;
//! no role name crosses from Rust, the data role's name is read in the
//! server as `CURRENT_USER`. Every catalog relation and function is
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
/// database `$1`, with three commands sent one after the other in one
/// session: `$2` the lock, `$3` the session end, `$4` the data directory.
/// Its whole output is the data directory's line.
pub const LOCK_SCRIPT: &str =
    "exec psql -X -q -A -t -v ON_ERROR_STOP=1 -d \"$1\" -c \"$2\" -c \"$3\" -c \"$4\"";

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

/// What the adapter runs as the data role after the last data step and
/// before the snapshot is taken (D4): the statement timeout, the probe
/// that the role still cannot run a program, then the session end.
pub fn after_data_steps(wall_ms: u64) -> String {
    format!(
        "{} {PROBE_NO_PROGRAM} {}",
        statement_timeout(wall_ms),
        end_sessions(wall_ms)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every statement the module builds, at a timeout of `wall_ms`.
    fn statements(wall_ms: u64) -> [String; 5] {
        [
            lock_statement(wall_ms),
            end_sessions(wall_ms),
            after_data_steps(wall_ms),
            String::from(PROBE_NO_PROGRAM),
            String::from(DATA_DIRECTORY),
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
            for statement in &statements(wall)[..3] {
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
        assert_eq!(LOCK_SCRIPT.matches("-c \"$").count(), 3);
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
}
