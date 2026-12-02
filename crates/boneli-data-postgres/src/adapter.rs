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

    /// Runs one of the fixed scripts with these positional arguments.
    fn run(
        &self,
        id: &SandboxId,
        script: &str,
        args: Vec<String>,
    ) -> Result<ExecResult, SandboxError> {
        debug_assert!(SCRIPTS.contains(&script), "not one of the fixed scripts");
        let mut argv = vec![String::from("-c"), String::from(script), String::from(NAME)];
        argv.extend(args);
        let command = Command {
            container: self.config.container.clone(),
            program: self.config.shell.clone(),
            args: argv,
            environment: self.config.environment.clone(),
        };
        self.sandbox.exec(id, &command, &self.config.limits)
    }

    /// psql on `database` with one statement.
    fn psql(
        &self,
        id: &SandboxId,
        database: &DbName,
        statement: String,
    ) -> Result<ExecResult, SandboxError> {
        self.run(
            id,
            PSQL,
            vec![
                format!("--dbname={}", database.as_str()),
                String::from("-c"),
                statement,
            ],
        )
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

    /// Fills the new snapshot `name` from the source; `created` says
    /// whether its database exists, so a failure knows what to drop.
    fn fill(
        &self,
        id: &SandboxId,
        name: &DbName,
        source: &Source,
        created: &mut bool,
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
                self.checked(
                    "create",
                    self.psql(id, &self.maintenance, sql::create_empty(name)),
                )?;
                *created = true;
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
                self.checked(
                    "create",
                    self.psql(id, &self.maintenance, sql::create_from(name, template)),
                )?;
                *created = true;
            }
        }
        self.checked(
            "make template",
            self.psql(id, &self.maintenance, sql::make_template(name)),
        )?;
        Ok(())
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
        let mut created = false;
        if let Err(error) = self.fill(sandbox, &name, &source, &mut created) {
            // Best effort: the first failure is the one reported. Only a
            // database this call created is dropped, never one that was
            // there before (another adapter's with the same prefix).
            if created {
                let _ = self.psql(sandbox, &self.maintenance, sql::drop(&name));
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
        match self.psql(&pod, &self.maintenance, sql::create_from(&name, &template)) {
            // The pod is gone, and its databases with its memory (ADR-042,
            // D4).
            Err(SandboxError::UnknownSandbox) => {
                self.state().snapshots.remove(snapshot.as_str());
                Err(DataError::UnknownSnapshot)
            }
            result => {
                self.checked("copy", result)?;
                self.state().copies.insert(String::from(name.as_str()), pod);
                Ok(DatabaseCopy::new(String::from(name.as_str())))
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
            Ok(name) => match self.psql(&pod, &self.maintenance, sql::drop(&name)) {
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
