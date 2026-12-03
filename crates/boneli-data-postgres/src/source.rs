//! The source forms (ADR-048, D2) and the database-name grammar.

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
}

/// The source's form: the scheme ends at the first `:` and is exactly
/// `sql`, `dump` or `database`, lower-case ASCII; the path follows the shared
/// path rule (`RelativePath::parse`), the name the grammar above. Anything
/// else is refused with a detail, before any command runs.
pub(crate) fn parse(source: &SnapshotSource) -> Result<Source, String> {
    let text = source.as_str();
    let shown = || text.escape_debug().to_string();
    let Some((scheme, rest)) = text.split_once(':') else {
        return Err(format!(
            "source {:?} has no scheme: sql:<path>, dump:<path> or database:<name>",
            shown()
        ));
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
        _ => Err(format!(
            "source {:?} has an unknown scheme: sql:<path>, dump:<path> or database:<name>",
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
