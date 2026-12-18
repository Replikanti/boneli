//! The database server the runner starts (#330, ADR-097).
//!
//! A configuration declares its PostgreSQL server as
//! `[[service]] postgresql = { bin, max_wal_size, auth }` instead of a
//! start and a health command of its own (D1). The pod adapter starts it
//! with [`server_start`]: the data adapter's shell runs [`SERVER_SCRIPT`],
//! constant text whose every value is a positional argument, with the
//! environment `PGDATA=/tmp/pgdata` and nothing else; and checks it with
//! [`health_command`], the image's `pg_isready` on `127.0.0.1:5432` (D2).
//! So in a pod that locks the server (ADR-092), no command a configuration
//! wrote runs in the database's container before the lock: the server is
//! the image's `postgres` on a fresh cluster with the runner's arguments.
//!
//! Both are the start and health of the configurations shipped before
//! ADR-097, byte for byte in their effect: `initdb --no-sync -U <role>
//! --auth=trust`, then `postgres -k /tmp -c listen_addresses=127.0.0.1 -c
//! max_wal_size=<v>`, with each one's output in `/tmp/initdb.log` and
//! `/tmp/postgres.log`. With `scram-sha-256` local connections stay
//! trusted and TCP ones need the data role's password, which `initdb`
//! reads from a file only the pod's user can read and which is removed
//! once `initdb` ends.

use boneli_app::{Command, ContainerName};

use crate::config::{PostgresServer, ServerAuth};

/// The data directory: under `/tmp`, the database container's own
/// scratch storage, as every shipped configuration had it.
pub const DATA_DIRECTORY: &str = "/tmp/pgdata";

/// The port the server listens on, on `127.0.0.1` only.
pub const PORT: u16 = 5432;

/// The name the script runs under (`$0`).
pub const SERVER_NAME: &str = "boneli-server";

/// The file `initdb` reads the password from with `scram-sha-256`,
/// removed once `initdb` ends.
pub const PASSWORD_FILE: &str = "/tmp/boneli-pwfile";

/// The server's start: `$1` the directory of the image's PostgreSQL
/// programs, `$2` the data role, `$3` `trust` or `scram-sha-256`, `$4` the
/// password (empty with `trust`), the rest the server's own options. The
/// shell's `PATH` is set for `rm` only, not exported, so `initdb` and
/// `postgres` get the command's environment alone. `postgres` replaces
/// the shell, so the service is the server.
pub const SERVER_SCRIPT: &str = "PATH=/usr/bin:/bin; b=$1; u=$2; a=$3; p=$4; shift 4; \
if [ \"$a\" = trust ]; then \
\"$b/initdb\" --no-sync -U \"$u\" --auth=trust >/tmp/initdb.log 2>&1 || exit 1; \
elif [ \"$a\" = scram-sha-256 ]; then \
(umask 077 && printf '%s\\n' \"$p\" > /tmp/boneli-pwfile) || exit 1; \
\"$b/initdb\" --no-sync -U \"$u\" --auth-local=trust --auth-host=scram-sha-256 \
--pwfile=/tmp/boneli-pwfile >/tmp/initdb.log 2>&1; r=$?; rm -f /tmp/boneli-pwfile; \
[ \"$r\" = 0 ] || exit 1; \
else exit 2; fi; \
exec \"$b/postgres\" -k /tmp -c listen_addresses=127.0.0.1 \"$@\" >/tmp/postgres.log 2>&1";

/// The argument `auth` takes in [`SERVER_SCRIPT`].
fn auth_word(auth: ServerAuth) -> &'static str {
    match auth {
        ServerAuth::Trust => "trust",
        ServerAuth::ScramSha256 => "scram-sha-256",
    }
}

/// The command that starts `server` in `container` through `shell`, as the
/// data role `role` with `password` (used with `scram-sha-256` only).
pub fn server_start(
    server: &PostgresServer,
    container: &ContainerName,
    role: &str,
    password: &str,
    shell: &str,
) -> Command {
    let mut args = vec![
        String::from("-c"),
        String::from(SERVER_SCRIPT),
        String::from(SERVER_NAME),
        server.bin.clone(),
        role.to_owned(),
        String::from(auth_word(server.auth)),
        match server.auth {
            ServerAuth::Trust => String::new(),
            ServerAuth::ScramSha256 => password.to_owned(),
        },
    ];
    if let Some(size) = &server.max_wal_size {
        args.push(String::from("-c"));
        args.push(format!("max_wal_size={size}"));
    }
    Command {
        container: container.clone(),
        program: shell.to_owned(),
        args,
        environment: server_environment(),
    }
}

/// The environment of the start and of the health command: the data
/// directory alone.
pub fn server_environment() -> Vec<(String, String)> {
    vec![(String::from("PGDATA"), String::from(DATA_DIRECTORY))]
}

/// The health command: the image's `pg_isready` on the server's address.
pub fn health_command(server: &PostgresServer, container: &ContainerName) -> Command {
    Command {
        container: container.clone(),
        program: format!("{}/pg_isready", server.bin),
        args: vec![
            String::from("-h"),
            String::from("127.0.0.1"),
            String::from("-p"),
            PORT.to_string(),
        ],
        environment: server_environment(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> ContainerName {
        ContainerName::parse("db").expect("a name")
    }

    fn server(max_wal_size: Option<&str>, auth: ServerAuth) -> PostgresServer {
        PostgresServer {
            bin: String::from("/usr/lib/postgresql/17/bin"),
            max_wal_size: max_wal_size.map(str::to_owned),
            auth,
        }
    }

    /// No byte of the configuration is part of the script: it is the
    /// same constant at every input, and every value travels as an
    /// argument after it.
    #[test]
    fn server_script_takes_no_text() {
        for (bin, role, password, size, auth) in [
            (
                "/usr/lib/postgresql/17/bin",
                "postgres",
                "",
                Some("128MB"),
                ServerAuth::Trust,
            ),
            (
                "/opt/pg/bin",
                "x_1",
                "$(id)`id`;'\"",
                None,
                ServerAuth::ScramSha256,
            ),
            (
                "/usr/local/bin",
                "role",
                "p",
                Some("1GB"),
                ServerAuth::ScramSha256,
            ),
        ] {
            let s = PostgresServer {
                bin: bin.to_owned(),
                max_wal_size: size.map(str::to_owned),
                auth,
            };
            let c = server_start(&s, &db(), role, password, "/bin/sh");
            assert_eq!(c.program, "/bin/sh");
            assert_eq!(c.args[0], "-c");
            assert_eq!(c.args[1], SERVER_SCRIPT);
            assert_eq!(c.args[2], SERVER_NAME);
            assert_eq!(c.args[3], bin);
            assert_eq!(c.args[4], role);
            assert_eq!(
                c.args[6],
                if auth == ServerAuth::Trust {
                    ""
                } else {
                    password
                }
            );
            assert_eq!(c.environment, server_environment());
        }
        // The script names no value a configuration gives.
        for word in ["postgresql/17", "max_wal_size", "128MB", "postgres -c"] {
            assert!(!SERVER_SCRIPT.contains(word), "{word}");
        }
    }

    #[test]
    fn server_start_arguments() {
        let words = |c: &Command| c.args[2..].to_vec();
        let trust = server_start(
            &server(Some("128MB"), ServerAuth::Trust),
            &db(),
            "postgres",
            "ignored",
            "/bin/sh",
        );
        assert_eq!(
            words(&trust),
            [
                "boneli-server",
                "/usr/lib/postgresql/17/bin",
                "postgres",
                "trust",
                "",
                "-c",
                "max_wal_size=128MB"
            ]
        );
        assert_eq!(trust.container, db());
        assert_eq!(
            trust.environment,
            [(String::from("PGDATA"), String::from("/tmp/pgdata"))]
        );
        let scram = server_start(
            &server(Some("1GB"), ServerAuth::ScramSha256),
            &db(),
            "app",
            "secret",
            "/bin/dash",
        );
        assert_eq!(scram.program, "/bin/dash");
        assert_eq!(
            words(&scram),
            [
                "boneli-server",
                "/usr/lib/postgresql/17/bin",
                "app",
                "scram-sha-256",
                "secret",
                "-c",
                "max_wal_size=1GB"
            ]
        );
        let bare = server_start(
            &server(None, ServerAuth::Trust),
            &db(),
            "postgres",
            "",
            "/bin/sh",
        );
        assert_eq!(
            words(&bare),
            [
                "boneli-server",
                "/usr/lib/postgresql/17/bin",
                "postgres",
                "trust",
                ""
            ]
        );
        let health = health_command(&server(None, ServerAuth::Trust), &db());
        assert_eq!(health.program, "/usr/lib/postgresql/17/bin/pg_isready");
        assert_eq!(health.args, ["-h", "127.0.0.1", "-p", "5432"]);
        assert_eq!(health.environment, server_environment());
    }
}
