//! The statements (ADR-048, D4; ADR-052). One per `-c`: `CREATE DATABASE`
//! and `DROP DATABASE` cannot run in a transaction block, and psql runs
//! each `-c` on its own (9.6 and later). Every catalog relation and
//! function in a statement that decides what a cleanup ends or drops is
//! qualified with `pg_catalog.`, so an operator's `search_path` cannot put
//! another relation of the same name in front.

use crate::source::{DbName, DbOid};

/// The oldest server: PostgreSQL 15 is the first with `CREATE DATABASE
/// ... OID`, the identity a cleanup checks (ADR-052). `DROP DATABASE ...
/// WITH (FORCE)` needs 13, `IS_TEMPLATE` and `ALLOW_CONNECTIONS` 9.5,
/// several `-c` 9.6.
pub(crate) const MIN_SERVER_VERSION: u32 = 150_000;

/// Reads the server's version number.
pub(crate) const SHOW_VERSION: &str = "SHOW server_version_num";

/// A snapshot loaded from a file starts empty; it gets the OID this call
/// chose.
pub(crate) fn create_empty(snapshot: &DbName, oid: DbOid) -> String {
    format!(
        "CREATE DATABASE {} TEMPLATE template0 OID {}",
        snapshot.quoted(),
        oid.get()
    )
}

/// A snapshot or a copy made from another database as its template, with
/// the OID this call chose.
pub(crate) fn create_from(database: &DbName, template: &DbName, oid: DbOid) -> String {
    format!(
        "CREATE DATABASE {} TEMPLATE {} OID {}",
        database.quoted(),
        template.quoted(),
        oid.get()
    )
}

/// Makes a loaded database a template no session connects to.
pub(crate) fn make_template(snapshot: &DbName) -> String {
    format!(
        "ALTER DATABASE {} WITH ALLOW_CONNECTIONS false IS_TEMPLATE true",
        snapshot.quoted()
    )
}

/// Drops a database, ending its sessions first.
pub(crate) fn drop(database: &DbName) -> String {
    format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", database.quoted())
}

/// The server's own bound on one statement of a `CREATE`, `ALTER` or
/// `DROP DATABASE` run, sent first in the same session: half the exec's
/// wall time, at least 1 ms (0 would turn the bound off) and at most
/// PostgreSQL's `INT_MAX` ms (ADR-048, D4). The sandbox's wall time kills
/// psql, not the backend, and a backend that has the statement runs on
/// and commits; under this bound a slow statement fails in the server and
/// psql reports it while it still runs. The other half is for psql's start,
/// its connection and the error's way back on a starved host. The slowest
/// measured exec is 0.27-0.50 s on CI and 6.0 s on a loaded dev host, so
/// the acceptance's 60 s is 10 times the latter.
pub(crate) fn statement_timeout(wall_ms: u64) -> String {
    let ms = (wall_ms / 2).clamp(1, i32::MAX as u64);
    format!("SET statement_timeout = {ms}")
}

/// The `application_name` of a session that creates, changes or drops
/// `database` with the OID `oid`: `boneli-data <name> <oid>`, so a
/// cleanup can end a backend a killed psql left running, and only the one
/// of its own call (ADR-052). At most 12 + 38 + 1 + 10 = 61 bytes, within
/// PostgreSQL's 63 (`NAMEDATALEN` - 1); the server cuts a longer name, and
/// the whole-name match below would then fail.
pub(crate) fn creator(database: &DbName, oid: DbOid) -> String {
    format!("boneli-data {} {}", database.as_str(), oid.get())
}

/// Fails the session unless the server lists it under exactly `marker`,
/// the view [`end_creators`] reads: a setting that names the session
/// otherwise (a service file, for one) would hide its DDL from the
/// cleanup, so it stops before the DDL (ADR-052). The whole string is
/// compared, `IS DISTINCT FROM` the literal: no prefix, no pattern.
pub(crate) fn guard(marker: &str) -> String {
    format!(
        "DO $$DECLARE listed text; BEGIN \
         SELECT application_name INTO listed FROM pg_catalog.pg_stat_activity \
         WHERE pid = pg_catalog.pg_backend_pid(); \
         IF listed IS DISTINCT FROM '{marker}' THEN \
         RAISE EXCEPTION 'this session is listed as \"%\", not as \"{marker}\"; \
         a service file (PGSERVICE) or another setting may set application_name', listed; \
         END IF; END$$"
    )
}

/// Ends every backend listed under `marker` but its own and waits until
/// they are gone: a `CREATE DATABASE` it ends rolls back and removes its
/// files. Bounded by the session's `statement_timeout`.
pub(crate) fn end_creators(marker: &str) -> String {
    let who = format!("application_name = '{marker}' AND pid <> pg_catalog.pg_backend_pid()");
    format!(
        "DO $$BEGIN PERFORM pg_catalog.pg_terminate_backend(pid) \
         FROM pg_catalog.pg_stat_activity WHERE {who}; \
         WHILE EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE {who}) LOOP \
         PERFORM pg_catalog.pg_sleep(0.01); PERFORM pg_catalog.pg_stat_clear_snapshot(); \
         END LOOP; END$$"
    )
}

/// Prints whether `database` is `absent`, `ours` (it has the OID `oid`)
/// or `other` (it has another one).
pub(crate) fn identify(database: &DbName, oid: DbOid) -> String {
    format!(
        "SELECT coalesce((SELECT CASE WHEN oid = {} THEN 'ours' ELSE 'other' END \
         FROM pg_catalog.pg_database WHERE datname = {}), 'absent')",
        oid.get(),
        database.literal()
    )
}

/// Fails the session unless `database` exists with the OID `oid`, so the
/// statements after it, which make it a plain database and drop it, run
/// only on the database this call created. While it exists with that OID,
/// no other `CREATE` can take the name.
pub(crate) fn require_ours(database: &DbName, oid: DbOid) -> String {
    format!(
        "DO $$BEGIN IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_database \
         WHERE datname = {} AND oid = {}) THEN \
         RAISE EXCEPTION 'the database {} is not the one this call created'; \
         END IF; END$$",
        database.literal(),
        oid.get(),
        database.as_str()
    )
}

/// Turns a half-made snapshot back into a plain database, so `DROP` can
/// remove it ("cannot drop a template database" otherwise); nothing when
/// it does not exist or is no template.
pub(crate) fn untemplate(database: &DbName) -> String {
    format!(
        "DO $$BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_database \
         WHERE datname = {} AND datistemplate) \
         THEN ALTER DATABASE {} WITH IS_TEMPLATE false; END IF; END$$",
        database.literal(),
        database.quoted()
    )
}

/// The server version from psql's output of [`SHOW_VERSION`]: ASCII digits
/// and at most one line end, a `u32` of at least [`MIN_SERVER_VERSION`].
pub(crate) fn server_version(stdout: &[u8]) -> Result<u32, String> {
    let digits = stdout.strip_suffix(b"\n").unwrap_or(stdout);
    let number = if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        std::str::from_utf8(digits)
            .ok()
            .and_then(|text| text.parse::<u32>().ok())
    } else {
        None
    };
    match number {
        Some(n) if n >= MIN_SERVER_VERSION => Ok(n),
        Some(n) => Err(format!(
            "the server is version {n}; PostgreSQL 15 ({MIN_SERVER_VERSION}) or later is needed"
        )),
        None => Err(format!(
            "server_version_num is not a number: \"{}\"",
            stdout.escape_ascii()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_floor() {
        for (out, version) in [
            (&b"150000"[..], 150_000),
            (b"170004\n", 170_004),
            (b"150000\n", 150_000),
        ] {
            assert_eq!(server_version(out), Ok(version));
        }
        for out in [&b"149999"[..], b"140025\n", b"130000"] {
            let problem = server_version(out).expect_err("below the floor");
            assert!(problem.contains("PostgreSQL 15 (150000)"), "{problem}");
        }
        for out in [
            &b""[..],
            b"abc",
            b"-1",
            b"4294967296",
            b"\n",
            b"170004\n\n",
            b" 170004",
            b"+170004",
        ] {
            assert!(server_version(out).is_err(), "{out:?}");
        }
    }

    #[test]
    fn statements_quote_names() {
        let a = DbName::parse("k_s1").expect("valid");
        let b = DbName::parse("cal-dev").expect("valid");
        let o = DbOid::from_random(1_000);
        assert_eq!(
            create_empty(&a, o),
            "CREATE DATABASE \"k_s1\" TEMPLATE template0 OID 17384"
        );
        assert_eq!(
            create_from(&a, &b, o),
            "CREATE DATABASE \"k_s1\" TEMPLATE \"cal-dev\" OID 17384"
        );
        assert_eq!(
            make_template(&a),
            "ALTER DATABASE \"k_s1\" WITH ALLOW_CONNECTIONS false IS_TEMPLATE true"
        );
        assert_eq!(drop(&a), "DROP DATABASE IF EXISTS \"k_s1\" WITH (FORCE)");
        assert_eq!(creator(&a, o), "boneli-data k_s1 17384");
        assert!(
            end_creators("boneli-data k_s1 17384")
                .contains("application_name = 'boneli-data k_s1 17384' AND")
        );
        assert!(identify(&a, o).contains("WHEN oid = 17384 THEN 'ours' ELSE 'other'"));
        assert!(identify(&a, o).contains("WHERE datname = 'k_s1'), 'absent')"));
        assert!(require_ours(&a, o).contains("WHERE datname = 'k_s1' AND oid = 17384)"));
        assert!(untemplate(&a).contains("datname = 'k_s1' AND datistemplate"));
        assert!(untemplate(&a).contains("ALTER DATABASE \"k_s1\" WITH IS_TEMPLATE false"));
    }

    /// The guard compares the whole listed name with the whole marker,
    /// and every catalog name a cleanup decision reads is qualified, so
    /// a same-named relation on an operator's `search_path` cannot answer.
    #[test]
    fn guard_statement_is_exact() {
        let marker = "boneli-data k_s1 17384";
        let guard = guard(marker);
        assert!(
            guard.contains("IF listed IS DISTINCT FROM 'boneli-data k_s1 17384' THEN"),
            "{guard}"
        );
        assert!(
            guard.contains("WHERE pid = pg_catalog.pg_backend_pid();"),
            "{guard}"
        );
        for pattern in [
            "LIKE", "~", "position", "strpos", "SIMILAR", "left(", "substr",
        ] {
            assert!(!guard.contains(pattern), "{pattern} in {guard}");
        }
        let a = DbName::parse("k_s1").expect("valid");
        let o = DbOid::from_random(1_000);
        let catalog = [
            "pg_stat_activity",
            "pg_database",
            "pg_backend_pid",
            "pg_terminate_backend",
            "pg_sleep",
            "pg_stat_clear_snapshot",
        ];
        for statement in [
            guard.clone(),
            end_creators(marker),
            identify(&a, o),
            require_ours(&a, o),
            untemplate(&a),
        ] {
            for name in catalog {
                assert_eq!(
                    statement.matches(name).count(),
                    statement.matches(&format!("pg_catalog.{name}")).count(),
                    "{name} unqualified in {statement}"
                );
            }
        }
    }

    #[test]
    fn statement_timeout_stays_inside_the_wall() {
        assert_eq!(statement_timeout(120_000), "SET statement_timeout = 60000");
        assert_eq!(statement_timeout(1_000), "SET statement_timeout = 500");
        // 0 would turn the bound off.
        assert_eq!(statement_timeout(1), "SET statement_timeout = 1");
        assert_eq!(statement_timeout(0), "SET statement_timeout = 1");
        assert_eq!(
            statement_timeout(u64::MAX),
            format!("SET statement_timeout = {}", i32::MAX)
        );
    }
}
