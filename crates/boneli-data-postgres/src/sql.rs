//! The statements (ADR-048, D4). One per `-c`: `CREATE DATABASE` and
//! `DROP DATABASE` cannot run in a transaction block, and psql runs each
//! `-c` on its own (9.6 and later).

use crate::source::DbName;

/// The oldest server: PostgreSQL 13 is the first with `DROP DATABASE ...
/// WITH (FORCE)`. `IS_TEMPLATE` and `ALLOW_CONNECTIONS` need 9.5, several
/// `-c` 9.6.
pub(crate) const MIN_SERVER_VERSION: u32 = 130_000;

/// Reads the server's version number.
pub(crate) const SHOW_VERSION: &str = "SHOW server_version_num";

/// A snapshot loaded from a file starts empty.
pub(crate) fn create_empty(snapshot: &DbName) -> String {
    format!("CREATE DATABASE {} TEMPLATE template0", snapshot.quoted())
}

/// A snapshot or a copy made from another database as its template.
pub(crate) fn create_from(database: &DbName, template: &DbName) -> String {
    format!(
        "CREATE DATABASE {} TEMPLATE {}",
        database.quoted(),
        template.quoted()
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

/// The `application_name` of the session that creates or changes
/// `database`, so that a cleanup can find a backend a killed psql left
/// running. 12 + 38 bytes at most, under PostgreSQL's 63.
pub(crate) fn creator(database: &DbName) -> String {
    format!("boneli-data {}", database.as_str())
}

/// Ends every backend of [`creator`]'s name but its own and waits until
/// they are gone: a `CREATE DATABASE` it ends rolls back and removes its
/// files. Bounded by the session's `statement_timeout`.
pub(crate) fn end_creators(database: &DbName) -> String {
    let who = format!(
        "application_name = '{}' AND pid <> pg_backend_pid()",
        creator(database)
    );
    format!(
        "DO $$BEGIN PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE {who}; \
         WHILE EXISTS (SELECT 1 FROM pg_stat_activity WHERE {who}) LOOP \
         PERFORM pg_sleep(0.01); PERFORM pg_stat_clear_snapshot(); END LOOP; END$$"
    )
}

/// Turns a half-made snapshot back into a plain database, so `DROP` can
/// remove it ("cannot drop a template database" otherwise); nothing when
/// it does not exist or is no template.
pub(crate) fn untemplate(database: &DbName) -> String {
    format!(
        "DO $$BEGIN IF EXISTS (SELECT 1 FROM pg_database WHERE datname = {} AND datistemplate) \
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
            "the server is version {n}; PostgreSQL 13 ({MIN_SERVER_VERSION}) or later is needed"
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
            (&b"130000"[..], 130_000),
            (b"170004\n", 170_004),
            (b"130000\n", 130_000),
        ] {
            assert_eq!(server_version(out), Ok(version));
        }
        for out in [
            &b"129999"[..],
            b"",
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
        assert_eq!(
            create_empty(&a),
            "CREATE DATABASE \"k_s1\" TEMPLATE template0"
        );
        assert_eq!(
            create_from(&a, &b),
            "CREATE DATABASE \"k_s1\" TEMPLATE \"cal-dev\""
        );
        assert_eq!(
            make_template(&a),
            "ALTER DATABASE \"k_s1\" WITH ALLOW_CONNECTIONS false IS_TEMPLATE true"
        );
        assert_eq!(drop(&a), "DROP DATABASE IF EXISTS \"k_s1\" WITH (FORCE)");
        assert_eq!(creator(&a), "boneli-data k_s1");
        assert!(end_creators(&a).contains("application_name = 'boneli-data k_s1'"));
        assert!(untemplate(&a).contains("datname = 'k_s1' AND datistemplate"));
        assert!(untemplate(&a).contains("ALTER DATABASE \"k_s1\" WITH IS_TEMPLATE false"));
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
