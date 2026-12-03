//! [`PostgresData`]: the `DataSnapshot` port on PostgreSQL in a pod
//! (ADR-048, D5).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use boneli_app::{
    Command, DataError, DataSnapshot, DatabaseCopy, ExecResult, ExitStatus, Sandbox, SandboxError,
    SandboxId, SnapshotId, SnapshotSource,
};
use boneli_domain::RunId;

use crate::config::{ConfigProblem, PostgresConfig};
use crate::detail::{failed, from_exec, from_sandbox};
use crate::source::{self, DbName, Source};
use crate::sql;
use crate::transport::{
    APPEND, NAME, PREPARE, PSQL, REMOVE, RESTORE_DUMP, RESTORE_SQL, SCRIPTS, chunks, encode,
    file_for,
};

/// The handles the adapter issued and the pod of each.
#[derive(Debug)]
struct State {
    /// The number of the next name, from 1; one counter for snapshots and
    /// copies. `u64::MAX` is never issued, so it never wraps.
    next: u64,
    /// Snapshot database → its pod.
    snapshots: BTreeMap<String, SandboxId>,
    /// Copy database → its pod.
    copies: BTreeMap<String, SandboxId>,
}

impl State {
    fn issue(&mut self) -> Option<u64> {
        if self.next == u64::MAX {
            return None;
        }
        let n = self.next;
        self.next = n + 1;
        Some(n)
    }
}

/// Snapshots as template databases and copies as databases made from them,
/// in the pod's PostgreSQL, every command through the `Sandbox` port
/// (ADR-048). A snapshot's handle is its database, `<prefix>_s<n>`, a
/// copy's `<prefix>_c<n>`; the run id names nothing.
pub struct PostgresData<S: Sandbox + ?Sized> {
    sandbox: Arc<S>,
    config: PostgresConfig,
    maintenance: DbName,
    state: Mutex<State>,
}

/// Which handle a name is for.
#[derive(Clone, Copy)]
enum Kind {
    Snapshot,
    Copy,
}

impl<S: Sandbox + ?Sized> PostgresData<S> {
    /// An adapter over this sandbox, or why the configuration is refused.
    pub fn new(sandbox: Arc<S>, config: PostgresConfig) -> Result<PostgresData<S>, ConfigProblem> {
        config.check()?;
        let maintenance = DbName::parse(&config.maintenance_database)
            .map_err(|_| ConfigProblem::MaintenanceDatabase)?;
        Ok(PostgresData {
            sandbox,
            config,
            maintenance,
            state: Mutex::new(State {
                next: 1,
                snapshots: BTreeMap::new(),
                copies: BTreeMap::new(),
            }),
        })
    }

    /// The pod a copy lives in, where the caller points the application
    /// at; `None` for a handle this adapter does not hold.
    pub fn sandbox_of(&self, copy: &DatabaseCopy) -> Option<SandboxId> {
        self.state().copies.get(copy.as_str()).cloned()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The counter starts at `next` (tests of its end).
    #[cfg(test)]
    pub(crate) fn starting_at(self, next: u64) -> PostgresData<S> {
        self.state().next = next;
        self
    }

    /// A fresh name, or `Failed` once the counter is used up.
    fn issue(&self, kind: Kind) -> Result<DbName, DataError> {
        let n = self.state().issue().ok_or_else(|| {
            failed(String::from(
                "the adapter has issued its last name; make a new adapter with another prefix",
            ))
        })?;
        self.name(kind, n)
    }

    fn name(&self, kind: Kind, n: u64) -> Result<DbName, DataError> {
        let tag = match kind {
            Kind::Snapshot => 's',
            Kind::Copy => 'c',
        };
        DbName::parse(&format!("{}_{tag}{n}", self.config.prefix)).map_err(failed)
    }

    /// Runs one of the fixed scripts with these positional arguments, as
    /// the session `application_name` (libpq's `PGAPPNAME`, which replaces
    /// one the configuration has).
    fn run_as(
        &self,
        id: &SandboxId,
        script: &str,
        args: Vec<String>,
        application: String,
    ) -> Result<ExecResult, SandboxError> {
        debug_assert!(SCRIPTS.contains(&script), "not one of the fixed scripts");
        let mut argv = vec![String::from("-c"), String::from(script), String::from(NAME)];
        argv.extend(args);
        let mut environment: Vec<(String, String)> = self
            .config
            .environment
            .iter()
            .filter(|(k, _)| k != "PGAPPNAME")
            .cloned()
            .collect();
        environment.push((String::from("PGAPPNAME"), application));
        let command = Command {
            container: self.config.container.clone(),
            program: self.config.shell.clone(),
            args: argv,
            environment,
        };
        self.sandbox.exec(id, &command, &self.config.limits)
    }

    /// [`Self::run_as`] as the adapter's plain session name.
    fn run(
        &self,
        id: &SandboxId,
        script: &str,
        args: Vec<String>,
    ) -> Result<ExecResult, SandboxError> {
        self.run_as(id, script, args, String::from(NAME))
    }

    /// psql on `database` with these statements, in one session.
    fn psql_all(
        &self,
        id: &SandboxId,
        database: &DbName,
        statements: Vec<String>,
        application: String,
    ) -> Result<ExecResult, SandboxError> {
        let mut args = vec![format!("--dbname={}", database.as_str())];
        for statement in statements {
            args.push(String::from("-c"));
            args.push(statement);
        }
        self.run_as(id, PSQL, args, application)
    }

    /// psql on `database` with one statement.
    fn psql(
        &self,
        id: &SandboxId,
        database: &DbName,
        statement: String,
    ) -> Result<ExecResult, SandboxError> {
        self.psql_all(id, database, vec![statement], String::from(NAME))
    }

    /// A `CREATE`, `ALTER` or `DROP DATABASE` of `name`: under the
    /// server's statement timeout, in a session named after `name`, so a
    /// cleanup can end a backend a late kill left running (ADR-048, D4).
    fn ddl(
        &self,
        id: &SandboxId,
        name: &DbName,
        statement: String,
    ) -> Result<ExecResult, SandboxError> {
        self.psql_all(
            id,
            &self.maintenance,
            vec![
                sql::statement_timeout(self.config.limits.wall_ms),
                statement,
            ],
            sql::creator(name),
        )
    }

    /// Removes `name` whatever state a failed or killed step left it in:
    /// ends a backend still creating or changing it, turns a template back
    /// into a plain database, and drops it with its sessions. Nothing when
    /// it does not exist.
    fn discard(&self, id: &SandboxId, name: &DbName) -> Result<(), DataError> {
        let result = self.psql_all(
            id,
            &self.maintenance,
            vec![
                sql::statement_timeout(self.config.limits.wall_ms),
                sql::end_creators(name),
                sql::untemplate(name),
                sql::drop(name),
            ],
            String::from(NAME),
        );
        match result {
            // The pod is gone, and the database with it.
            Err(SandboxError::UnknownSandbox) => Ok(()),
            result => self.checked("cleanup", result).map(|_| ()),
        }
    }

    /// A step that must run and exit with 0.
    fn checked(
        &self,
        step: &str,
        result: Result<ExecResult, SandboxError>,
    ) -> Result<ExecResult, DataError> {
        let result = result.map_err(|error| from_sandbox(step, &error))?;
        if result.status == ExitStatus::Code(0) {
            Ok(result)
        } else {
            Err(from_exec(step, &result, &self.config.limits, None))
        }
    }

    /// Fills the new snapshot `name` from the source; `made` says whether
    /// its database may exist, so a failure knows what to drop.
    fn fill(
        &self,
        id: &SandboxId,
        name: &DbName,
        source: &Source,
        made: &mut Made,
    ) -> Result<(), DataError> {
        match source {
            Source::Sql(path) | Source::Dump(path) => {
                let bytes = self.sandbox.copy_out(id, path).map_err(|error| {
                    from_sandbox(
                        &format!("copy_out of \"{}\"", path.as_str().escape_debug()),
                        &error,
                    )
                })?;
                let file = file_for(name.as_str());
                self.checked("prepare", self.run(id, PREPARE, vec![file.clone()]))?;
                let total = chunks(&bytes).len();
                for (k, chunk) in chunks(&bytes).enumerate() {
                    self.checked(
                        &format!("append chunk {} of {total}", k + 1),
                        self.run(id, APPEND, vec![file.clone(), encode(chunk)]),
                    )?;
                }
                self.create(id, name, sql::create_empty(name), made)?;
                let restore = match source {
                    Source::Dump(_) => RESTORE_DUMP,
                    _ => RESTORE_SQL,
                };
                self.checked(
                    "restore",
                    self.run(
                        id,
                        restore,
                        vec![file, bytes.len().to_string(), String::from(name.as_str())],
                    ),
                )?;
            }
            Source::Database(template) => {
                self.create(id, name, sql::create_from(name, template), made)?;
            }
        }
        self.checked(
            "make template",
            self.ddl(id, name, sql::make_template(name)),
        )?;
        Ok(())
    }

    /// The snapshot's `CREATE DATABASE`. An answer from psql settles it:
    /// created on exit 0, not created on any other code (so "already
    /// exists", another adapter's database, is never dropped). A kill or a
    /// sandbox error leaves it open.
    fn create(
        &self,
        id: &SandboxId,
        name: &DbName,
        statement: String,
        made: &mut Made,
    ) -> Result<(), DataError> {
        let result = self.ddl(id, name, statement);
        if !settled(&result) {
            *made = Made::Maybe;
        }
        self.checked("create", result)?;
        *made = Made::Yes;
        Ok(())
    }
}

/// Whether a snapshot's database was made.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Made {
    No,
    /// Its `CREATE` was killed or lost: the server may have committed it.
    Maybe,
    Yes,
}

/// Whether psql's answer settles the step: exit 0, or an error the server
/// reported (exit 1 for a `-c` statement; 3 would be a `--file` script
/// under `ON_ERROR_STOP`), after which it rolled the statement back. A step killed at its wall time or by a signal, one the
/// sandbox lost, and psql's exit 2 (the connection broke, maybe after the
/// statement reached the server) may have committed there.
fn settled(result: &Result<ExecResult, SandboxError>) -> bool {
    matches!(result, Ok(r) if matches!(r.status, ExitStatus::Code(c) if c != 2))
}

/// `error`, with the note that its cleanup failed too.
fn with_cleanup(error: DataError, cleanup: Result<(), DataError>, name: &DbName) -> DataError {
    match (error, cleanup) {
        (DataError::Failed { detail }, Err(DataError::Failed { detail: more })) => failed(format!(
            "{detail}; the database {} may remain: {more}",
            name.as_str()
        )),
        (error, _) => error,
    }
}

impl<S: Sandbox + ?Sized> DataSnapshot for PostgresData<S> {
    fn load(&self, sandbox: &SandboxId, source: &SnapshotSource) -> Result<SnapshotId, DataError> {
        let source = source::parse(source).map_err(failed)?;
        let version = self.checked(
            "version",
            self.psql(sandbox, &self.maintenance, String::from(sql::SHOW_VERSION)),
        )?;
        sql::server_version(&version.stdout).map_err(|problem| {
            from_exec("version", &version, &self.config.limits, Some(&problem))
        })?;
        let name = self.issue(Kind::Snapshot)?;
        let mut made = Made::No;
        if let Err(mut error) = self.fill(sandbox, &name, &source, &mut made) {
            // Best effort: the first failure is the one reported. Only a
            // database this call may have created is removed, never one
            // that was there before (another adapter's with the same
            // prefix); one whose CREATE or ALTER a late kill may have
            // committed is (ADR-048, D5).
            if made != Made::No {
                let cleanup = self.discard(sandbox, &name);
                error = with_cleanup(error, cleanup, &name);
            }
            if matches!(source, Source::Sql(_) | Source::Dump(_)) {
                let _ = self.run(sandbox, REMOVE, vec![file_for(name.as_str())]);
            }
            return Err(error);
        }
        self.state()
            .snapshots
            .insert(String::from(name.as_str()), sandbox.clone());
        Ok(SnapshotId::new(String::from(name.as_str())))
    }

    fn copy(&self, snapshot: &SnapshotId, _run: &RunId) -> Result<DatabaseCopy, DataError> {
        let pod = self
            .state()
            .snapshots
            .get(snapshot.as_str())
            .cloned()
            .ok_or(DataError::UnknownSnapshot)?;
        let template = DbName::parse(snapshot.as_str()).map_err(failed)?;
        let name = self.issue(Kind::Copy)?;
        match self.ddl(&pod, &name, sql::create_from(&name, &template)) {
            // The pod is gone, and its databases with its memory (ADR-042,
            // D4).
            Err(SandboxError::UnknownSandbox) => {
                self.state().snapshots.remove(snapshot.as_str());
                Err(DataError::UnknownSnapshot)
            }
            result => {
                let open = !settled(&result);
                match self.checked("copy", result) {
                    Ok(_) => {
                        self.state().copies.insert(String::from(name.as_str()), pod);
                        Ok(DatabaseCopy::new(String::from(name.as_str())))
                    }
                    // Killed or lost: the server may have committed the
                    // copy, which no handle would reach (ADR-048, D5).
                    Err(error) if open => {
                        let cleanup = self.discard(&pod, &name);
                        Err(with_cleanup(error, cleanup, &name))
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn remove_copy(&self, copy: &DatabaseCopy) -> Result<(), DataError> {
        // Taken out first, so a second call at the same time is
        // `UnknownCopy`.
        let pod = self
            .state()
            .copies
            .remove(copy.as_str())
            .ok_or(DataError::UnknownCopy)?;
        let outcome = match DbName::parse(copy.as_str()) {
            Ok(name) => match self.ddl(&pod, &name, sql::drop(&name)) {
                // The copy died with its pod.
                Err(SandboxError::UnknownSandbox) => Ok(()),
                result => self.checked("remove", result).map(|_| ()),
            },
            Err(problem) => Err(failed(problem)),
        };
        if outcome.is_err() {
            self.state().copies.insert(String::from(copy.as_str()), pod);
        }
        outcome
    }
}
