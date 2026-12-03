//! The source forms (ADR-048, D2; ADR-054, D1) and the database-name and
//! dump-name grammars.

use boneli_app::{RelativePath, SnapshotSource};

/// A database name: `[A-Za-z0-9_.-]{1,63}`, ASCII. 63 is PostgreSQL's
/// `NAMEDATALEN` 64 minus its NUL; a longer name is silently truncated, so
/// two names could meet. Without quotes, `=`, `:` and `/` psql has no way to
/// read one as a connection string or an option, and it is always written
/// double-quoted in SQL.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DbName(String);

/// The longest database name.
pub(crate) const MAX_NAME: usize = 63;

impl DbName {
    /// Accepts exactly the grammar above.
    pub(crate) fn parse(name: &str) -> Result<DbName, String> {
        let ok = !name.is_empty()
            && name.len() <= MAX_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if ok {
            Ok(DbName(String::from(name)))
        } else {
            Err(format!(
                "{:?} is not a database name: [A-Za-z0-9_.-]{{1,63}}",
                name.escape_debug().to_string()
            ))
        }
    }

    /// The name as written.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// The name as an SQL identifier, double-quoted.
    pub(crate) fn quoted(&self) -> String {
        format!("\"{}\"", self.0)
    }

    /// The name in an SQL string literal: the grammar has no quote and no
    /// backslash, so nothing needs escaping.
    pub(crate) fn literal(&self) -> String {
        format!("'{}'", self.0)
    }
}

/// The name of a registered dump: `[a-z0-9][a-z0-9._-]{0,62}`, ASCII,
/// checked byte by byte (ADR-054, D1). No `/`, so no name is a path; no
/// upper case, blank or non-ASCII letter, so two names that look alike
/// are equal bytes. At most 63 bytes, the database-name bound.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DumpName(String);

impl DumpName {
    /// Accepts exactly the grammar above.
    pub(crate) fn parse(name: &str) -> Result<DumpName, String> {
        let bytes = name.as_bytes();
        let ok = !bytes.is_empty()
            && bytes.len() <= MAX_NAME
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && bytes.iter().all(|&b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
        if ok {
            Ok(DumpName(String::from(name)))
        } else {
            Err(format!(
                "{:?} is not a dump name: [a-z0-9][a-z0-9._-]{{0,62}}",
                name.escape_debug().to_string()
            ))
        }
    }

    /// The name as written.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The OID a call chooses for the database it creates, the identity its
/// cleanup checks (ADR-052): in [16,384, 2,147,483,647]. Below 16,384
/// only pg_upgrade may choose one (`FirstNormalObjectId`); at most
/// 2^31 - 1, every OID is a plain `int4` literal in SQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DbOid(u32);

/// The lowest OID a `CREATE DATABASE ... OID` may choose.
pub(crate) const FIRST_OID: u32 = 16_384;

/// How many OIDs [`DbOid`] spans: 2,147,483,647 - 16,384 + 1.
pub(crate) const OID_COUNT: u64 = 2_147_467_264;

impl DbOid {
    /// The OID for 64 random bits: `16,384 + r mod 2,147,467,264`.
    pub(crate) fn from_random(r: u64) -> DbOid {
        let oid = u64::from(FIRST_OID) + r % OID_COUNT;
        DbOid(u32::try_from(oid).unwrap_or(FIRST_OID))
    }

    /// The OID as a number.
    pub(crate) fn get(self) -> u32 {
        self.0
    }
}

/// A parsed [`SnapshotSource`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// `sql:<path>`: a plain SQL file in the workspace, run by psql.
    Sql(RelativePath),
    /// `dump:<path>`: a `pg_dump` custom-format archive in the workspace,
    /// restored by pg_restore.
    Dump(RelativePath),
    /// `database:<name>`: a database already in the pod, copied as the
    /// template.
    Database(DbName),
    /// `registered:<name>`: a dump on the runner's host that the operator
    /// registered under this name (ADR-054, D1).
    Registered(DumpName),
}

/// The four forms, for the messages.
const FORMS: &str = "sql:<path>, dump:<path>, database:<name> or registered:<name>";

/// The source's form: the scheme ends at the first `:` and is exactly
/// `sql`, `dump`, `database` or `registered`, lower-case ASCII; the path
/// follows the shared path rule (`RelativePath::parse`), the names the
/// grammars above. Anything else is refused with a detail, before any
/// command runs.
pub(crate) fn parse(source: &SnapshotSource) -> Result<Source, String> {
    let text = source.as_str();
    let shown = || text.escape_debug().to_string();
    let Some((scheme, rest)) = text.split_once(':') else {
        return Err(format!("source {:?} has no scheme: {FORMS}", shown()));
    };
    let path = |rest: &str| {
        RelativePath::parse(rest)
            .map_err(|problem| format!("source {:?}: the path is refused: {problem:?}", shown()))
    };
    match scheme {
        "sql" => Ok(Source::Sql(path(rest)?)),
        "dump" => Ok(Source::Dump(path(rest)?)),
        "database" => DbName::parse(rest)
            .map(Source::Database)
            .map_err(|problem| format!("source {:?}: {problem}", shown())),
        "registered" => DumpName::parse(rest)
            .map(Source::Registered)
            .map_err(|problem| format!("source {:?}: {problem}", shown())),
        _ => Err(format!(
            "source {:?} has an unknown scheme: {FORMS}",
            shown()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(text: &str) -> SnapshotSource {
        SnapshotSource::new(String::from(text))
    }

    #[test]
    fn source_refuses_malformed() {
        for text in [
            "",
            "sql:",
            "dump:",
            "database:",
            "seed.sql",
            "csv:x",
            "SQL:seed.sql",
            " sql:x",
            "sql\u{FF1A}x",
            "sql\u{200B}:x",
            "\u{FF53}ql:x",
        ] {
            assert!(parse(&src(text)).is_err(), "{text:?}");
        }
        assert_eq!(
            parse(&src("sql:seed.sql")),
            Ok(Source::Sql(RelativePath::parse("seed.sql").expect("valid")))
        );
        assert_eq!(
            parse(&src("dump:db/seed.dump")),
            Ok(Source::Dump(
                RelativePath::parse("db/seed.dump").expect("valid")
            ))
        );
        assert_eq!(
            parse(&src("database:cal-dev")),
            Ok(Source::Database(DbName::parse("cal-dev").expect("valid")))
        );
    }

    /// The grammar edge cases of #182's plan: everything that is not a
    /// lower-case ASCII scheme `registered` and a name of the grammar is
    /// refused; 63 bytes load, 64 do not.
    #[test]
    fn registered_source_grammar() {
        for text in [
            "registered:",
            "registered:Seed",
            "REGISTERED:x",
            "Registered:x",
            "registered:x ",
            "registered: x",
            "registered:x\n",
            "registered:\u{200b}x",
            "registered:\u{a0}x",
            "regi\u{455}tered:x",
            "registered\u{FF1A}x",
            "registered:../x",
            "registered:/etc/passwd",
            "registered:a/b",
            "registered:.x",
            "registered:-x",
            "registered:x\u{0}",
            "registered:s\u{0435}ed",
        ] {
            assert!(parse(&src(text)).is_err(), "{text:?}");
        }
        let longest = format!("registered:{}", "a".repeat(63));
        assert_eq!(
            parse(&src(&longest)),
            Ok(Source::Registered(
                DumpName::parse(&"a".repeat(63)).expect("63 bytes")
            ))
        );
        assert!(parse(&src(&format!("registered:{}", "a".repeat(64)))).is_err());
        for name in ["seed", "0", "cal-2026.12_01", "x-"] {
            assert_eq!(
                parse(&src(&format!("registered:{name}"))),
                Ok(Source::Registered(DumpName::parse(name).expect("valid"))),
                "{name}"
            );
        }
        let message = parse(&src("csv:x")).expect_err("unknown scheme");
        assert!(message.contains("registered:<name>"), "{message}");
    }

    #[test]
    fn source_splits_at_first_colon() {
        assert_eq!(
            parse(&src("sql:a:b.sql")),
            Ok(Source::Sql(RelativePath::parse("a:b.sql").expect("valid")))
        );
        // A name has no colon, so `database:` splits the same way and fails.
        assert!(parse(&src("database:a:b")).is_err());
    }

    /// The contract's hostile names (`hostile_names` in `boneli_app`).
    fn hostile() -> Vec<String> {
        let mut names: Vec<String> = ["../x", "a/b", ".", "..", "", "\u{0}", "a\\b", "/abs"]
            .into_iter()
            .map(String::from)
            .collect();
        names.push("a".repeat(300));
        names
    }

    #[test]
    fn source_paths_follow_the_path_rule() {
        for name in hostile() {
            for scheme in ["sql", "dump"] {
                let parsed = parse(&src(&format!("{scheme}:{name}")));
                assert_eq!(
                    parsed.is_ok(),
                    RelativePath::parse(&name).is_ok(),
                    "{scheme}:{name:?} -> {parsed:?}"
                );
            }
        }
    }

    #[test]
    fn oid_range_bounds() {
        assert_eq!(
            u64::from(i32::MAX as u32) - u64::from(FIRST_OID) + 1,
            OID_COUNT
        );
        for (r, oid) in [
            (0, 16_384),
            (2_147_467_263, 2_147_483_647),
            (2_147_467_264, 16_384),
            (2_147_467_265, 16_385),
        ] {
            assert_eq!(DbOid::from_random(r).get(), oid, "{r}");
        }
        let top = DbOid::from_random(u64::MAX).get();
        assert!((16_384..=2_147_483_647).contains(&top), "{top}");
        for _ in 0..10_000 {
            let oid = DbOid::from_random(crate::adapter::random_u64()).get();
            assert!((16_384..=2_147_483_647).contains(&oid), "{oid}");
        }
    }

    #[test]
    fn database_names_follow_the_grammar() {
        assert!(DbName::parse(&"a".repeat(63)).is_ok());
        assert!(DbName::parse(&"a".repeat(64)).is_err());
        for name in [
            "c\u{0430}l",
            "x\u{200B}",
            "a\"b",
            "a b",
            "a\u{0}b",
            "",
            "a=b",
            "a/b",
        ] {
            assert!(DbName::parse(name).is_err(), "{name:?}");
        }
        for name in ["cal-dev", "Cal_Dev.1"] {
            assert!(DbName::parse(name).is_ok(), "{name:?}");
        }
        assert_eq!(
            DbName::parse("cal-dev").expect("valid").quoted(),
            "\"cal-dev\""
        );
    }
}
