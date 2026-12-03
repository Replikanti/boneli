//! [`PostgresConfig`]: where the adapter's commands run and with what
//! (ADR-048, D1).

use std::fmt;

use boneli_app::{ContainerName, Limits};

use crate::source::DbName;

/// The longest prefix: 16 bytes, so the longest name, the prefix, `_s` and
/// the 20 digits of `u64::MAX - 1`, is 38 bytes, under PostgreSQL's 63
/// (ADR-048, D5).
pub const MAX_PREFIX: usize = 16;

/// How the adapter reaches PostgreSQL in the pod. There are no defaults:
/// the composition root (#13) chooses the limits, as it does for every
/// `Sandbox::exec` (ADR-042, D2).
#[derive(Clone, PartialEq, Eq)]
pub struct PostgresConfig {
    /// The container that `psql`, `pg_restore`, `sh`, `base64` and `wc`
    /// run in, normally the PostgreSQL server's.
    pub container: ContainerName,
    /// The absolute path of a POSIX shell in that container: the sandbox
    /// resolves no program by `PATH`.
    pub shell: String,
    /// Every command's environment: the image's `Env` (for `PATH`) and
    /// libpq's `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD`. Its values
    /// are never printed ([`fmt::Debug`] shows the names only).
    pub environment: Vec<(String, String)>,
    /// The database psql connects to for `CREATE DATABASE`, `ALTER
    /// DATABASE` and `DROP DATABASE`, normally `postgres`.
    pub maintenance_database: String,
    /// The prefix of every database this adapter creates,
    /// `[a-z][a-z0-9_]{0,15}`; adapters on one pod need distinct prefixes.
    pub prefix: String,
    /// The limits of each command.
    pub limits: Limits,
}

impl fmt::Debug for PostgresConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.environment.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("PostgresConfig")
            .field("container", &self.container)
            .field("shell", &self.shell)
            .field("environment", &names)
            .field("maintenance_database", &self.maintenance_database)
            .field("prefix", &self.prefix)
            .field("limits", &self.limits)
            .finish()
    }
}

/// Why a [`PostgresConfig`] is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigProblem {
    /// The shell is not an absolute path, or holds a NUL.
    Shell,
    /// The name of the variable at this index is empty or holds `=` or a
    /// NUL.
    VariableName {
        /// Its index in `environment`.
        index: usize,
    },
    /// The value of the variable at this index holds a NUL.
    VariableValue {
        /// Its index in `environment`.
        index: usize,
    },
    /// The maintenance database is outside the database-name grammar
    /// `[A-Za-z0-9_.-]{1,63}`, so psql could read it as a connection
    /// string.
    MaintenanceDatabase,
    /// The prefix is outside `[a-z][a-z0-9_]{0,15}`.
    Prefix,
}

impl fmt::Display for ConfigProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigProblem::Shell => f.write_str("the shell must be an absolute path without NUL"),
            ConfigProblem::VariableName { index } => write!(
                f,
                "environment variable {index}: the name must be non-empty, without = or NUL"
            ),
            ConfigProblem::VariableValue { index } => {
                write!(f, "environment variable {index}: the value holds a NUL")
            }
            ConfigProblem::MaintenanceDatabase => {
                f.write_str("the maintenance database must match [A-Za-z0-9_.-]{1,63}")
            }
            ConfigProblem::Prefix => f.write_str("the prefix must match [a-z][a-z0-9_]{0,15}"),
        }
    }
}

impl std::error::Error for ConfigProblem {}

/// Whether `prefix` matches `[a-z][a-z0-9_]{0,15}`.
fn prefix_ok(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_PREFIX
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl PostgresConfig {
    /// Checks every rule above.
    pub fn check(&self) -> Result<(), ConfigProblem> {
        if !self.shell.starts_with('/') || self.shell.contains('\0') {
            return Err(ConfigProblem::Shell);
        }
        for (index, (name, value)) in self.environment.iter().enumerate() {
            if name.is_empty() || name.contains('=') || name.contains('\0') {
                return Err(ConfigProblem::VariableName { index });
            }
            if value.contains('\0') {
                return Err(ConfigProblem::VariableValue { index });
            }
        }
        if DbName::parse(&self.maintenance_database).is_err() {
            return Err(ConfigProblem::MaintenanceDatabase);
        }
        if !prefix_ok(&self.prefix) {
            return Err(ConfigProblem::Prefix);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn config() -> PostgresConfig {
        PostgresConfig {
            container: ContainerName::parse("db").expect("valid"),
            shell: String::from("/bin/sh"),
            environment: vec![
                (String::from("PATH"), String::from("/usr/bin:/bin")),
                (String::from("PGPASSWORD"), String::from("secret-value")),
            ],
            maintenance_database: String::from("postgres"),
            prefix: String::from("k1"),
            limits: Limits {
                wall_ms: 1_000,
                output_bytes: 1 << 20,
            },
        }
    }

    #[test]
    fn config_refuses_malformed() {
        assert_eq!(config().check(), Ok(()));
        let with = |f: &dyn Fn(&mut PostgresConfig)| {
            let mut c = config();
            f(&mut c);
            c.check()
        };
        assert_eq!(with(&|c| c.prefix = "a".repeat(16)), Ok(()));
        assert_eq!(with(&|c| c.prefix = String::from("k_9")), Ok(()));
        for prefix in [
            "a".repeat(17),
            String::new(),
            String::from("Boneli"),
            String::from("1x"),
            String::from("x-y"),
            String::from("_x"),
            String::from("x\u{0}"),
        ] {
            assert_eq!(
                with(&|c| c.prefix = prefix.clone()),
                Err(ConfigProblem::Prefix),
                "{prefix:?}"
            );
        }
        for shell in ["sh", "", "bin/sh", "/bin/sh\u{0}"] {
            assert_eq!(
                with(&|c| c.shell = String::from(shell)),
                Err(ConfigProblem::Shell),
                "{shell:?}"
            );
        }
        for db in ["host=x", "a/b", "", "a b", "postgresql:x"] {
            assert_eq!(
                with(&|c| c.maintenance_database = String::from(db)),
                Err(ConfigProblem::MaintenanceDatabase),
                "{db:?}"
            );
        }
        for name in ["A=B", "", "A\u{0}"] {
            assert_eq!(
                with(&|c| c.environment.push((String::from(name), String::from("v")))),
                Err(ConfigProblem::VariableName { index: 2 }),
                "{name:?}"
            );
        }
        assert_eq!(
            with(&|c| c
                .environment
                .push((String::from("X"), String::from("a\u{0}b")))),
            Err(ConfigProblem::VariableValue { index: 2 })
        );
    }

    /// `PGPASSWORD`'s value never reaches a debug print.
    #[test]
    fn debug_hides_values() {
        let shown = format!("{:?}", config());
        assert!(shown.contains("PGPASSWORD"), "{shown}");
        assert!(!shown.contains("secret-value"), "{shown}");
    }
}
