//! Boneli adapter: the `DataSnapshot` port for PostgreSQL in a pod
//! (ADR-048, `docs/adr/048-postgres-data-snapshots-through-the-sandbox.md`;
//! `docs/ARCHITECTURE.md`, "Environment and data").
//!
//! Every command runs inside the pod through the `Sandbox` port: the
//! configured shell runs `psql`, `pg_restore`, `base64` and `wc` in the
//! database container, one of a fixed set of scripts with the data as
//! positional arguments. The host never connects to the database: the pod
//! has loopback only (invariant 5).
//!
//! - A **snapshot** is a template database, `<prefix>_s<n>`, made from a
//!   source: `sql:<path>` (a SQL file in the workspace, run by psql),
//!   `dump:<path>` (a custom-format archive, restored by pg_restore) or
//!   `database:<name>` (a database already in the pod, copied) or
//!   `registered:<name>` (a dump on the runner's host that the operator
//!   registered under that name with its size, SHA-256 and format, a
//!   custom-format archive or a directory-format dump packed as tar;
//!   ADR-054). A workspace file is read with `Sandbox::copy_out`, a
//!   registered dump from its host file one chunk at a time, and either is
//!   written into the container's `/tmp` as base64 chunks carried in exec
//!   arguments, because an exec has no input and only the first container
//!   has the workspace (ADR-048, D3). A registered dump never enters the
//!   workspace, so it is never in `Sandbox::export`, the diff or the patch
//!   policy's input; the pod checks its exact size and SHA-256 before the
//!   restore (ADR-054, D4 and D5). The template takes no connections.
//! - A **copy** is `CREATE DATABASE <prefix>_c<n> TEMPLATE <snapshot>`,
//!   removed by `DROP DATABASE ... WITH (FORCE)`. Names come from the
//!   adapter's counter, never from the run id.
//!
//! The agent is superuser in its own pod and can change a template; the
//! verify pod loads its own snapshot, so nothing from the agent's pod is
//! trusted (invariant 6; ADR-048, consequences).
#![doc(test(attr(forbid(unsafe_code))))]

mod adapter;
mod config;
mod detail;
#[cfg(test)]
mod fake;
mod host_file;
mod source;
mod sql;
#[cfg(test)]
mod tests;
mod transport;

pub use adapter::PostgresData;
pub use config::{
    ConfigProblem, DumpFormat, MAX_DUMP_BYTES, MAX_PREFIX, PostgresConfig, RegisteredDump,
};
