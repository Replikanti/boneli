//! [`PostgresConfig`]: where the adapter's commands run and with what
//! (ADR-048, D1).

use std::collections::BTreeSet;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use boneli_app::{ContainerName, Limits};

use crate::source::{DbName, DumpName};

/// The longest prefix: 16 bytes, so the longest name, the prefix, `_s` and
/// the 20 digits of `u64::MAX - 1`, is 38 bytes, under PostgreSQL's 63
/// (ADR-048, D5).
pub const MAX_PREFIX: usize = 16;

/// The largest dump an operator can register: 1 GiB, 1,073,741,824 bytes,
/// the size the acceptance loads into a pod and measures (ADR-056, D3;
/// decided at #182 STOP 1). A larger dump was never carried, extracted and
/// restored in a pod on the test hosts, so it is refused until the
/// acceptance runs at the new size.
pub const MAX_DUMP_BYTES: u64 = 1 << 30;

/// How a registered dump is packed (ADR-056, D1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DumpFormat {
    /// A `pg_dump` custom-format archive (`pg_dump -Fc`).
    Custom,
    /// A `pg_dump` directory-format dump (`pg_dump -Fd`, Greenmask's
    /// format) packed in one tar file: `tar -cf <file> -C <dump dir> .`.
    DirectoryTar,
}

/// A dump on the runner's host that the operator registered under a name
/// (ADR-056, D1): the source `registered:<name>` loads it, and nothing
/// else can name a host file. Every field is the operator's statement
/// about the file, checked before and during the transport and in the pod
/// before the restore; none of them is a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredDump {
    /// The name the source gives: `[a-z0-9][a-z0-9._-]{0,62}`, ASCII.
    pub name: String,
    /// The file: an absolute path that is its own canonical path (no
    /// symlink at it or above it, no `.` or `..`, no trailing `/`).
    pub path: PathBuf,
    /// Its exact size, 1 to [`MAX_DUMP_BYTES`].
    pub bytes: u64,
    /// Its SHA-256: 64 lower-case hex digits, as `sha256sum` prints it.
    pub sha256: String,
    /// How it is packed.
    pub format: DumpFormat,
    /// The bound on its transport into the pod, in milliseconds: the
    /// prepare and every append start within it, each cut to what is left
    /// (ADR-056, D3). It also bounds the host's side (ADR-059, D1 and D2):
    /// the open, its checks and the wait for earlier readers of the same
    /// path get at most `transfer_ms` from the load's start, and each
    /// chunk read at most what is left of the transport's bound. The
    /// restore runs under [`PostgresConfig::limits`].
    pub transfer_ms: u64,
}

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
    /// The dumps `registered:<name>` can load (ADR-056, D1); empty when
    /// the operator registered none.
    pub dumps: Vec<RegisteredDump>,
    /// Loads a registered dump also where another local user could read
    /// it while it is carried (ADR-056, D8): a dump crosses the host as
    /// exec arguments, and a load is refused unless every procfs mount the
    /// runner sees hides other users' processes (`hidepid`). Off by
    /// default; what it lets through is reported by
    /// [`PostgresData::overridden`](crate::PostgresData::overridden). It
    /// covers `hidepid` only: a mountinfo that cannot be read or parsed,
    /// or that has no mount covering the dump, refuses the load anyway
    /// (ADR-059, D4).
    pub allow_dump_in_argv: bool,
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
            .field("dumps", &self.dumps)
            .field("allow_dump_in_argv", &self.allow_dump_in_argv)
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
    /// The name of the dump at this index is outside
    /// `[a-z0-9][a-z0-9._-]{0,62}`.
    DumpName {
        /// Its index in `dumps`.
        index: usize,
    },
    /// The dump at this index has the name of an earlier one.
    DuplicateDump {
        /// Its index in `dumps`.
        index: usize,
    },
    /// The path of the dump at this index is not absolute, holds a NUL or
    /// ends in `/`.
    DumpPath {
        /// Its index in `dumps`.
        index: usize,
    },
    /// The size of the dump at this index is 0 or more than
    /// [`MAX_DUMP_BYTES`].
    DumpBytes {
        /// Its index in `dumps`.
        index: usize,
    },
    /// The SHA-256 of the dump at this index is not 64 lower-case hex
    /// digits.
    DumpDigest {
        /// Its index in `dumps`.
        index: usize,
    },
    /// The transfer bound of the dump at this index is 0.
    TransferMs {
        /// Its index in `dumps`.
        index: usize,
    },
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
            ConfigProblem::DumpName { index } => write!(
                f,
                "registered dump {index}: the name must match [a-z0-9][a-z0-9._-]{{0,62}}"
            ),
            ConfigProblem::DuplicateDump { index } => {
                write!(f, "registered dump {index}: the name is registered twice")
            }
            ConfigProblem::DumpPath { index } => write!(
                f,
                "registered dump {index}: the path must be absolute, without NUL and without a \
                 trailing /"
            ),
            ConfigProblem::DumpBytes { index } => write!(
                f,
                "registered dump {index}: the size must be 1 to {MAX_DUMP_BYTES} bytes"
            ),
            ConfigProblem::DumpDigest { index } => write!(
                f,
                "registered dump {index}: the SHA-256 must be 64 lower-case hex digits"
            ),
            ConfigProblem::TransferMs { index } => {
                write!(f, "registered dump {index}: transfer_ms must be at least 1")
            }
        }
    }
}

impl std::error::Error for ConfigProblem {}

/// A host requirement that does not hold and that a load let through
/// under an override of the configuration, for the operator's log, beside
/// `LinuxSandbox::overridden` (ADR-056, D8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Overridden {
    /// [`PostgresConfig::allow_dump_in_argv`].
    DumpInArgv {
        /// Why another local user could read the dump while it is carried.
        why: String,
    },
}

impl fmt::Display for Overridden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Overridden::DumpInArgv { why } => write!(f, "allow_dump_in_argv: {why}"),
        }
    }
}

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
        let mut names = BTreeSet::new();
        for (index, dump) in self.dumps.iter().enumerate() {
            if DumpName::parse(&dump.name).is_err() {
                return Err(ConfigProblem::DumpName { index });
            }
            if !names.insert(dump.name.as_str()) {
                return Err(ConfigProblem::DuplicateDump { index });
            }
            let path = dump.path.as_os_str().as_bytes();
            if !dump.path.is_absolute() || path.contains(&0) || path.ends_with(b"/") {
                return Err(ConfigProblem::DumpPath { index });
            }
            if dump.bytes == 0 || dump.bytes > MAX_DUMP_BYTES {
                return Err(ConfigProblem::DumpBytes { index });
            }
            if !digest_ok(&dump.sha256) {
                return Err(ConfigProblem::DumpDigest { index });
            }
            if dump.transfer_ms == 0 {
                return Err(ConfigProblem::TransferMs { index });
            }
        }
        Ok(())
    }
}

/// Whether `digest` is exactly 64 lower-case hex digits, ASCII, as
/// `sha256sum` prints it and as the pod's check compares it.
fn digest_ok(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
            dumps: Vec::new(),
            allow_dump_in_argv: false,
        }
    }

    /// A registration with valid fields.
    pub(crate) fn registered(name: &str) -> RegisteredDump {
        RegisteredDump {
            name: String::from(name),
            path: PathBuf::from(format!("/srv/dumps/{name}.dump")),
            bytes: 10,
            sha256: "0123456789abcdef".repeat(4),
            format: DumpFormat::Custom,
            transfer_ms: 60_000,
        }
    }

    /// The edge cases of the registration (#182 plan): each malformed
    /// field is refused with the index of its dump, and nothing a shell
    /// or a URL would expand is taken as a path.
    #[test]
    fn registered_config_refuses_malformed() {
        let with = |f: &dyn Fn(&mut RegisteredDump)| {
            let mut c = config();
            c.dumps.push(registered("seed"));
            let mut second = registered("second");
            f(&mut second);
            c.dumps.push(second);
            c.check()
        };
        assert_eq!(with(&|_| {}), Ok(()));
        assert_eq!(with(&|d| d.bytes = MAX_DUMP_BYTES), Ok(()));
        assert_eq!(with(&|d| d.bytes = 1), Ok(()));
        assert_eq!(with(&|d| d.transfer_ms = 1), Ok(()));
        assert_eq!(with(&|d| d.name = "a".repeat(63)), Ok(()));
        assert_eq!(
            with(&|d| d.name = String::from("seed")),
            Err(ConfigProblem::DuplicateDump { index: 1 })
        );
        for name in ["", "Seed", "-x", ".x", "a/b", "x ", "a".repeat(64).as_str()] {
            assert_eq!(
                with(&|d| d.name = String::from(name)),
                Err(ConfigProblem::DumpName { index: 1 }),
                "{name:?}"
            );
        }
        for path in [
            "dumps/x.tar",
            "~/x.tar",
            "file:///x.tar",
            "/srv/x\u{0}.tar",
            "/srv/dumps/",
            "/",
            "",
        ] {
            assert_eq!(
                with(&|d| d.path = PathBuf::from(path)),
                Err(ConfigProblem::DumpPath { index: 1 }),
                "{path:?}"
            );
        }
        for bytes in [0, MAX_DUMP_BYTES + 1, u64::MAX] {
            assert_eq!(
                with(&|d| d.bytes = bytes),
                Err(ConfigProblem::DumpBytes { index: 1 }),
                "{bytes}"
            );
        }
        assert_eq!(
            with(&|d| d.transfer_ms = 0),
            Err(ConfigProblem::TransferMs { index: 1 })
        );
        let good = "0123456789abcdef".repeat(4);
        for digest in [
            good.to_uppercase(),
            String::from(&good[..63]),
            format!("{good}0"),
            format!("{}g", &good[..63]),
            format!("{}\u{FF10}", &good[..63]),
            String::new(),
        ] {
            assert_eq!(
                with(&|d| d.sha256 = digest.clone()),
                Err(ConfigProblem::DumpDigest { index: 1 }),
                "{digest:?}"
            );
        }
        // The first dump is checked as well.
        let mut c = config();
        c.dumps.push(registered("x"));
        c.dumps[0].bytes = 0;
        assert_eq!(c.check(), Err(ConfigProblem::DumpBytes { index: 0 }));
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
