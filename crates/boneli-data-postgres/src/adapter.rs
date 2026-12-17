//! [`PostgresData`]: the `DataSnapshot` port on PostgreSQL in a pod
//! (ADR-048, D5; ADR-052; ADR-056).

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    Command, DataError, DataSnapshot, DatabaseCopy, ExecResult, ExitStatus, FaultOrigin, Limits,
    Sandbox, SandboxError, SandboxId, SnapshotId, SnapshotSource, cap_detail,
};
use boneli_domain::RunId;

use crate::config::{ConfigProblem, DumpFormat, Overridden, PostgresConfig, RegisteredDump};
use crate::detail::{self, failed, from_exec, from_sandbox, host};
use crate::host::{self, Mount};
use crate::host_file::{self, Ended, Failure, Reader};
use crate::source::{self, DbName, DbOid, DumpName, Source};
use crate::sql;
use crate::transport::{
    APPEND, NAME, PREPARE, PSQL, REMOVE, RESTORE_DUMP, RESTORE_REGISTERED,
    RESTORE_REGISTERED_DIRECTORY, RESTORE_SQL, SCRIPTS, chunks, encode, file_for,
};

/// A registered dump opened on the host for one load (ADR-056, D2), with
/// the reader thread that does every host step of it (ADR-059, D1). It
/// leaves its reader in the adapter's list, so a later load of the same
/// path knows whether this one has ended (D2): an abandoned reader the
/// moment a wait for it gets no answer, before this load's cleanup runs,
/// and any other reader that has not ended on drop, on every path.
struct Opened {
    dump: RegisteredDump,
    reader: Reader,
    listing: Listing,
}

impl Drop for Opened {
    fn drop(&mut self) {
        let abandoned = self.reader.abandoned();
        self.listing.list(&self.dump, &self.reader, abandoned);
    }
}

/// The adapter's list of earlier readers, as one load holds it: it lists
/// that load's reader at most once.
struct Listing {
    readers: Arc<Mutex<Vec<Earlier>>>,
    listed: bool,
}

impl Listing {
    /// Lists `reader` of `dump` unless it is listed already or has ended.
    /// The lock is held for the push only, never across a wait.
    fn list(&mut self, dump: &RegisteredDump, reader: &Reader, abandoned: bool) {
        if self.listed {
            return;
        }
        self.listed = true;
        let ended = reader.ended();
        if ended.is_done() {
            return;
        }
        let earlier = Earlier {
            path: dump.path.clone(),
            ended,
            abandoned,
        };
        self.readers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(earlier);
    }
}

/// The reader of an earlier registered load whose thread may still run
/// (ADR-059, D2): one that is closing its file after a load that ended,
/// or one abandoned in a lookup or read that gave no answer in time.
struct Earlier {
    /// The registered path, the key: compared as bytes, never looked up.
    path: PathBuf,
    ended: Arc<Ended>,
    abandoned: bool,
}

/// The mountinfo of a host whose one procfs mount hides other users'
/// processes and whose `/` is a local file system, where test builds
/// start (ADR-056, D8; ADR-059, D3).
#[cfg(test)]
pub(crate) const HIDDEN_PROC: &[u8] = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
56 48 0:27 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw,hidepid=invisible\n";

/// What opens a registered dump in place of `host_file::open` (tests of
/// the reader, ADR-059 D1): run on the reader thread.
#[cfg(test)]
pub(crate) type Opener = Arc<
    dyn Fn(&RegisteredDump) -> Result<host_file::Chunks<Box<dyn std::io::Read + Send>>, String>
        + Send
        + Sync,
>;

/// A clock in milliseconds from an arbitrary start (tests).
#[cfg(test)]
pub(crate) type TestClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The handles the adapter issued and the pod of each.
struct State {
    /// The number of the next name, from 1; one counter for snapshots and
    /// copies. `u64::MAX` is never issued, so it never wraps.
    next: u64,
    /// Snapshot database → its pod.
    snapshots: BTreeMap<String, SandboxId>,
    /// Copy database → its pod and the OID its `CREATE` chose.
    copies: BTreeMap<String, (SandboxId, DbOid)>,
    /// The random values the next OIDs are drawn from, in place of the
    /// real source (tests that need to know an OID).
    #[cfg(test)]
    draws: std::collections::VecDeque<u64>,
    /// The clock of the transport bound, in place of the real one
    /// (tests of `transfer_ms`).
    #[cfg(test)]
    clock: Option<TestClock>,
    /// The mountinfo the host checks read in place of the runner's
    /// (tests); `None` reads `mountinfo_file`, else the real one. Test
    /// builds start with [`HIDDEN_PROC`](crate::adapter::HIDDEN_PROC), a
    /// host whose procfs hides other users' processes (ADR-056, D8).
    #[cfg(test)]
    mountinfo: Option<Vec<u8>>,
    /// A file read in place of the runner's mountinfo, through
    /// `host::read_mountinfo` (tests of ADR-059 D3).
    #[cfg(test)]
    mountinfo_file: Option<PathBuf>,
    /// What opens a registered dump on the reader thread in place of
    /// `host_file::open` (tests of ADR-059 D1).
    #[cfg(test)]
    opener: Option<Opener>,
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
    /// Where the transport's clock starts (ADR-056, D3).
    epoch: Instant,
    /// What the last registered load let through under an override
    /// (ADR-056, D8).
    overridden: Mutex<Vec<Overridden>>,
    /// The readers of earlier registered loads that may still run
    /// (ADR-059, D2).
    readers: Arc<Mutex<Vec<Earlier>>>,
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
                #[cfg(test)]
                draws: std::collections::VecDeque::new(),
                #[cfg(test)]
                clock: None,
                #[cfg(test)]
                mountinfo: Some(HIDDEN_PROC.to_vec()),
                #[cfg(test)]
                mountinfo_file: None,
                #[cfg(test)]
                opener: None,
            }),
            epoch: Instant::now(),
            overridden: Mutex::new(Vec::new()),
            readers: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// The pod a copy lives in, where the caller points the application
    /// at; `None` for a handle this adapter does not hold.
    pub fn sandbox_of(&self, copy: &DatabaseCopy) -> Option<SandboxId> {
        self.state()
            .copies
            .get(copy.as_str())
            .map(|(pod, _)| pod.clone())
    }

    /// The host requirements that do not hold and that the last
    /// registered load let through under an override of the
    /// configuration, for the operator's log next to
    /// `LinuxSandbox::overridden` (ADR-056, D8); empty before the first
    /// registered load and after one that needed no override.
    pub fn overridden(&self) -> Vec<Overridden> {
        self.overridden
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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

    /// The next OIDs are drawn from these values, in order, then from the
    /// real source (tests that need to know an OID).
    #[cfg(test)]
    pub(crate) fn drawing(self, draws: &[u64]) -> PostgresData<S> {
        self.state().draws.extend(draws);
        self
    }

    /// The host checks read this mountinfo, or the runner's real one for
    /// `None` (tests of ADR-056 D8).
    #[cfg(test)]
    pub(crate) fn with_mountinfo(self, text: Option<&[u8]>) -> PostgresData<S> {
        self.state().mountinfo = text.map(<[u8]>::to_vec);
        self
    }

    /// The host checks read this file as the mountinfo (tests of ADR-059
    /// D3).
    #[cfg(test)]
    pub(crate) fn with_mountinfo_file(self, file: PathBuf) -> PostgresData<S> {
        let mut state = self.state();
        state.mountinfo = None;
        state.mountinfo_file = Some(file);
        drop(state);
        self
    }

    /// Registered dumps are opened by `opener` on the reader thread
    /// (tests of ADR-059 D1).
    #[cfg(test)]
    pub(crate) fn with_opener(self, opener: Opener) -> PostgresData<S> {
        self.state().opener = Some(opener);
        self
    }

    /// The transport's clock reads this instead of the real one.
    #[cfg(test)]
    pub(crate) fn with_clock(self, clock: TestClock) -> PostgresData<S> {
        self.state().clock = Some(clock);
        self
    }

    /// Milliseconds since the adapter was made: `Instant`, monotonic.
    fn now_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = self.state().clock.clone() {
            return clock();
        }
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// A fresh name and the OID its `CREATE` chooses, or `Failed` once the
    /// counter is used up.
    fn issue(&self, kind: Kind) -> Result<(DbName, DbOid), DataError> {
        let n = self.state().issue().ok_or_else(|| {
            host(String::from(
                "the adapter has issued its last name; make a new adapter with another prefix",
            ))
        })?;
        Ok((self.name(kind, n)?, self.draw()))
    }

    /// An OID for one `CREATE` (ADR-052).
    fn draw(&self) -> DbOid {
        #[cfg(test)]
        if let Some(r) = self.state().draws.pop_front() {
            return DbOid::from_random(r);
        }
        DbOid::from_random(random_u64())
    }

    fn name(&self, kind: Kind, n: u64) -> Result<DbName, DataError> {
        let tag = match kind {
            Kind::Snapshot => 's',
            Kind::Copy => 'c',
        };
        DbName::parse(&format!("{}_{tag}{n}", self.config.prefix)).map_err(host)
    }

    /// Runs one of the fixed scripts with these positional arguments, as
    /// the session `application_name` (libpq's `PGAPPNAME`, which replaces
    /// one the configuration has), under the configured limits.
    fn run_as(
        &self,
        id: &SandboxId,
        script: &str,
        args: Vec<String>,
        application: String,
    ) -> Result<ExecResult, SandboxError> {
        self.run_limited(id, script, args, application, &self.config.limits)
    }

    /// [`Self::run_as`] under these limits: a step of a registered dump's
    /// transport, cut to what is left of its bound (ADR-056, D3).
    fn run_limited(
        &self,
        id: &SandboxId,
        script: &str,
        args: Vec<String>,
        application: String,
        limits: &Limits,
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
        self.sandbox.exec(id, &command, limits)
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
    /// server's statement timeout, in a session named after `name` and
    /// the OID its `CREATE` chose, so a cleanup can end a backend a late
    /// kill left running (ADR-048, D4). The session first checks that the
    /// server lists it under that name and stops otherwise, so no setting
    /// can hide its DDL from the cleanup (ADR-052).
    fn ddl(
        &self,
        id: &SandboxId,
        name: &DbName,
        oid: DbOid,
        statement: String,
    ) -> Result<ExecResult, SandboxError> {
        let marker = sql::creator(name, oid);
        self.psql_all(
            id,
            &self.maintenance,
            vec![
                sql::statement_timeout(self.config.limits.wall_ms),
                sql::guard(&marker),
                statement,
            ],
            marker,
        )
    }

    /// Removes `name` whatever state a failed or killed step left it in,
    /// if it is the database this call created, the one with `oid`: ends
    /// a backend still creating or changing it, then, only while the name
    /// has that OID, turns a template back into a plain database and
    /// drops it with its sessions. A database of that name with another
    /// OID is not this call's and stays as it was (ADR-052).
    fn discard(&self, id: &SandboxId, name: &DbName, oid: DbOid) -> Result<Cleanup, DataError> {
        let result = self.psql_all(
            id,
            &self.maintenance,
            vec![
                sql::statement_timeout(self.config.limits.wall_ms),
                sql::end_creators(&sql::creator(name, oid)),
                sql::identify(name, oid),
                sql::require_ours(name, oid),
                sql::untemplate(name),
                sql::drop(name),
            ],
            String::from(NAME),
        );
        match result {
            // The pod is gone, and the database with it.
            Err(SandboxError::UnknownSandbox) => Ok(Cleanup::Removed),
            Err(error) => Err(from_sandbox("cleanup", &error)),
            Ok(result) => cleanup_answer(&result).ok_or_else(|| {
                // A status without an answer speaks for itself; an answer
                // that is not one of the three is named.
                let unknown = (result.status == ExitStatus::Code(0) || !result.stdout.is_empty())
                    .then(|| {
                        format!(
                            "the answer \"{}\" is not one of ours, absent, other",
                            result.stdout.escape_ascii()
                        )
                    });
                from_exec(
                    "cleanup",
                    &result,
                    &self.config.limits,
                    unknown.as_deref(),
                    FaultOrigin::Workload,
                )
            }),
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
            Err(from_exec(
                step,
                &result,
                &self.config.limits,
                None,
                FaultOrigin::Workload,
            ))
        }
    }

    /// The registration of `name` and its file, opened under the host-file
    /// rules (ADR-056, D1 and D2) once the host hides the dump from other
    /// users (D8). Nothing else is tried: an unknown name never falls back
    /// to a workspace file. The open runs on a reader thread and is waited
    /// for until `transfer_ms` from now (ADR-059, D1), after the earlier
    /// readers of the same path (D2).
    fn open_registered(&self, name: &DumpName) -> Result<Opened, DataError> {
        let dump = self
            .config
            .dumps
            .iter()
            .find(|d| d.name == name.as_str())
            .cloned()
            // A name the configuration gave that the operator did not
            // register: the workload's (ADR-087).
            .ok_or_else(|| failed(detail::not_registered(name.as_str()), FaultOrigin::Workload))?;
        let mounts = self.host_mounts(&dump.name)?;
        // `None` on overflow: no bound, which is what the operator set.
        let deadline = Instant::now().checked_add(Duration::from_millis(dump.transfer_ms));
        self.after_earlier(&dump, deadline)?;
        let step = detail::open_step(&dump.name);
        let reader = self
            .spawn_reader(&dump, mounts)
            .map_err(|problem| host(format!("{step}: {problem}")))?;
        let mut opened = Opened {
            dump,
            reader,
            listing: Listing {
                readers: Arc::clone(&self.readers),
                listed: false,
            },
        };
        let Opened {
            dump,
            reader,
            listing,
        } = &mut opened;
        let answer = reader.wait_open(deadline);
        answer.map_err(|failure| match failure {
            Failure::Problem(problem) => host(format!("{step}: {problem}")),
            Failure::NoAnswer => {
                listing.list(dump, reader, true);
                host(detail::open_no_answer(&dump.name, dump.transfer_ms))
            }
            Failure::Vanished => host(detail::reader_vanished(&step)),
        })?;
        Ok(opened)
    }

    /// Waits for the earlier readers of this dump's path, the same bytes
    /// (ADR-059, D2): one abandoned in a lookup or read that has not ended
    /// refuses the load at once; one still closing its file after a load
    /// that ended is waited for until `deadline`, and refuses the load,
    /// now abandoned, if it has not ended by then. Readers of other paths
    /// are not looked at, and nothing waits while the list is locked.
    fn after_earlier(
        &self,
        dump: &RegisteredDump,
        deadline: Option<Instant>,
    ) -> Result<(), DataError> {
        let key = dump.path.as_os_str().as_bytes();
        let same: Vec<(Arc<Ended>, bool)> = {
            let mut readers = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
            readers.retain(|e| !e.ended.is_done());
            readers
                .iter()
                .filter(|e| e.path.as_os_str().as_bytes() == key)
                .map(|e| (Arc::clone(&e.ended), e.abandoned))
                .collect()
        };
        if same.iter().any(|(_, abandoned)| *abandoned) {
            return Err(host(detail::earlier_abandoned(&dump.name, &dump.path)));
        }
        for (ended, _) in &same {
            if !ended.wait(deadline) {
                let mut readers = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
                for earlier in readers.iter_mut() {
                    if Arc::ptr_eq(&earlier.ended, ended) {
                        earlier.abandoned = true;
                    }
                }
                return Err(host(detail::earlier_running(
                    &dump.name,
                    &dump.path,
                    dump.transfer_ms,
                )));
            }
        }
        Ok(())
    }

    /// The reader thread of one load, which opens `dump` under the
    /// host-file rules with these mounts.
    fn spawn_reader(&self, dump: &RegisteredDump, mounts: Vec<Mount>) -> Result<Reader, String> {
        let dump = dump.clone();
        #[cfg(test)]
        if let Some(opener) = self.state().opener.clone() {
            return Reader::spawn(move || opener(&dump));
        }
        Reader::spawn(move || host_file::open(&dump, &mounts))
    }

    /// The runner's mountinfo, once it shows that another local user cannot
    /// read a registered dump's chunks in `/proc/<pid>/cmdline` while they
    /// are carried, or under [`PostgresConfig::allow_dump_in_argv`], which
    /// [`Self::overridden`] then reports (ADR-056, D8). A mountinfo that
    /// cannot be read or parsed refuses the load, under the override too:
    /// the mount check needs it (ADR-059, D4).
    fn host_mounts(&self, name: &str) -> Result<Vec<Mount>, DataError> {
        let parsed = self.mountinfo().and_then(|t| host::parse_mountinfo(&t));
        let mut overridden = self
            .overridden
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        overridden.clear();
        let mounts = parsed.map_err(|problem| host(detail::mountinfo_unjudged(name, &problem)))?;
        match host::argv_exposure(&mounts) {
            None => Ok(mounts),
            Some(why) if self.config.allow_dump_in_argv => {
                overridden.push(Overridden::DumpInArgv { why });
                Ok(mounts)
            }
            Some(why) => Err(host(detail::argv_visible(name, &why))),
        }
    }

    /// The runner's `/proc/self/mountinfo` as bytes, or the test's.
    fn mountinfo(&self) -> Result<Vec<u8>, String> {
        #[cfg(test)]
        {
            let (text, file) = {
                let state = self.state();
                (state.mountinfo.clone(), state.mountinfo_file.clone())
            };
            if let Some(text) = text {
                return Ok(text);
            }
            if let Some(file) = file {
                return host::read_mountinfo(&file);
            }
        }
        host::read_mountinfo(Path::new("/proc/self/mountinfo"))
    }

    /// Carries a registered dump into the container's `file`: the prepare
    /// and one append per chunk, read from the host file one at a time by
    /// the reader thread (ADR-056, D2; ADR-059, D1). Each exec starts, and
    /// each wait for a chunk begins, only while less than `transfer_ms`
    /// has passed since the prepare; an exec runs with the configured wall
    /// time cut to what is left (D3), and a wait lasts at most what is
    /// left. The last chunk comes with the end check, so the file must
    /// end there, reported after its append.
    fn transfer(&self, id: &SandboxId, file: &str, opened: &mut Opened) -> Result<(), DataError> {
        let Opened {
            dump,
            reader,
            listing,
        } = opened;
        let total = host_file::chunk_count(dump.bytes);
        let start = self.now_ms();
        let left = |done: u64| -> Result<u64, DataError> {
            let elapsed = self.now_ms().saturating_sub(start);
            if elapsed >= dump.transfer_ms {
                return Err(host(detail::transfer_passed(
                    &dump.name,
                    dump.transfer_ms,
                    done,
                    total,
                )));
            }
            Ok(dump.transfer_ms - elapsed)
        };
        let cut = |left: u64| Limits {
            wall_ms: self.config.limits.wall_ms.min(left),
            output_bytes: self.config.limits.output_bytes,
        };
        let limits = cut(left(0)?);
        let result = self.run_limited(
            id,
            PREPARE,
            vec![String::from(file)],
            String::from(NAME),
            &limits,
        );
        self.transfer_checked(file, "prepare", result, &limits, dump)?;
        let mut end = None;
        for k in 1..=total {
            let step = format!("append chunk {k} of {total}");
            let wait = left(k - 1)?;
            let piece = reader
                .next_chunk(Duration::from_millis(wait))
                .map_err(|failure| match failure {
                    Failure::Problem(problem) => host(format!("{step}: {problem}")),
                    Failure::NoAnswer => {
                        // Listed now, not when the load returns: a load of
                        // the same path that starts while this one cleans
                        // up is refused (D2).
                        listing.list(dump, reader, true);
                        host(detail::chunk_no_answer(&step, wait, dump.transfer_ms))
                    }
                    Failure::Vanished => host(detail::reader_vanished(&step)),
                })?;
            let limits = cut(left(k - 1)?);
            let result = self.run_limited(
                id,
                APPEND,
                vec![String::from(file), encode(&piece.bytes)],
                String::from(NAME),
                &limits,
            );
            self.transfer_checked(file, &step, result, &limits, dump)?;
            end = piece.end;
        }
        let step = detail::open_step(&dump.name);
        match end {
            Some(Ok(())) => Ok(()),
            Some(Err(problem)) => Err(host(format!("{step}: {problem}"))),
            None => Err(host(format!(
                "{step}: the reader gave no end check after the last chunk"
            ))),
        }
    }

    /// [`Self::checked`] for a transport step: a step killed at a wall time
    /// cut by `transfer_ms` names the bound, and is judged by the pod's own
    /// CPU limit as [`Self::tool_failed`] judges the full wall limit.
    fn transfer_checked(
        &self,
        file: &str,
        step: &str,
        result: Result<ExecResult, SandboxError>,
        limits: &Limits,
        dump: &RegisteredDump,
    ) -> Result<(), DataError> {
        let result = result.map_err(|error| from_sandbox(step, &error))?;
        if result.status == ExitStatus::Code(0) {
            return Ok(());
        }
        let cut = (result.status == ExitStatus::TimedOut
            && limits.wall_ms < self.config.limits.wall_ms)
            .then(|| detail::transfer_cut(&dump.name, dump.transfer_ms));
        // A wall time cut by `transfer_ms` is judged as the full wall
        // limit is (ADR-087, D6; QA of #317 at c2149514): the append runs in
        // the pod under its `cpu_millis`, so the pod's own CPU limit can
        // hold it past what is left as much as past `wall_ms`. The host's
        // when it did not, the workload's when it did, each with the clock
        // mark and the cut named; any other end the container's.
        if let Some(cut) = cut {
            let origin = if result.throttled {
                FaultOrigin::Workload
            } else {
                FaultOrigin::Host
            };
            return Err(from_exec(step, &result, limits, Some(&cut), origin));
        }
        Err(self.tool_failed(step, file, &result, limits))
    }

    /// [`Self::checked`] for [`PREPARE`] and [`APPEND`], the adapter's own
    /// writes of the seed file `file`.
    fn tool_checked(
        &self,
        step: &str,
        file: &str,
        result: Result<ExecResult, SandboxError>,
    ) -> Result<(), DataError> {
        let result = result.map_err(|error| from_sandbox(step, &error))?;
        if result.status == ExitStatus::Code(0) {
            return Ok(());
        }
        Err(self.tool_failed(step, file, &result, &self.config.limits))
    }

    /// Whose a failed [`PREPARE`] or [`APPEND`] of `file` is (ADR-087, D6).
    /// Any end but the wall limit is the container's (its `/tmp` full, a
    /// directory in the way, a FIFO at the file, which the script refuses
    /// at once on its own descriptor; review run 3 of #317, finding 4): the
    /// workload's. At the wall limit, with the clock mark: the workload's
    /// when the pod's own CPU limit, which its configuration chose and its
    /// services share, held the pod back while the step ran
    /// ([`ExecResult::throttled`]; review run 3 of #317, finding 1), else
    /// the host's: the configuration's limit did not slow it, so the fault
    /// is not shown to be the workload's (fail closed).
    fn tool_failed(
        &self,
        step: &str,
        file: &str,
        result: &ExecResult,
        limits: &Limits,
    ) -> DataError {
        if result.status != ExitStatus::TimedOut {
            return from_exec(step, result, limits, None, FaultOrigin::Workload);
        }
        let (origin, why) = if result.throttled {
            (FaultOrigin::Workload, "the pod's CPU limit held it back")
        } else {
            (
                FaultOrigin::Host,
                "the pod's CPU limit did not hold it back",
            )
        };
        from_exec(
            step,
            result,
            limits,
            Some(&format!("{file}: {why}")),
            origin,
        )
    }

    /// Fills the new snapshot `name`, created with `oid`, from the source;
    /// `made` says whether its database may exist, so a failure knows what
    /// to drop. A registered source comes with its opened file.
    fn fill(
        &self,
        id: &SandboxId,
        name: &DbName,
        oid: DbOid,
        source: &Source,
        opened: Option<&mut Opened>,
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
                self.tool_checked("prepare", &file, self.run(id, PREPARE, vec![file.clone()]))?;
                let total = chunks(&bytes).len();
                for (k, chunk) in chunks(&bytes).enumerate() {
                    self.tool_checked(
                        &format!("append chunk {} of {total}", k + 1),
                        &file,
                        self.run(id, APPEND, vec![file.clone(), encode(chunk)]),
                    )?;
                }
                self.create(id, name, oid, sql::create_empty(name, oid), made)?;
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
            Source::Registered(_) => {
                let Some(opened) = opened else {
                    return Err(host(String::from(
                        "the registered dump was not opened before the load",
                    )));
                };
                let file = file_for(name.as_str());
                self.transfer(id, &file, opened)?;
                self.create(id, name, oid, sql::create_empty(name, oid), made)?;
                let dump = &opened.dump;
                let restore = match dump.format {
                    DumpFormat::Custom => RESTORE_REGISTERED,
                    DumpFormat::DirectoryTar => RESTORE_REGISTERED_DIRECTORY,
                };
                self.checked(
                    "restore",
                    self.run(
                        id,
                        restore,
                        vec![
                            file,
                            dump.bytes.to_string(),
                            String::from(name.as_str()),
                            dump.sha256.clone(),
                        ],
                    ),
                )?;
            }
            Source::Database(template) => {
                self.create(id, name, oid, sql::create_from(name, template, oid), made)?;
            }
        }
        self.checked(
            "make template",
            self.ddl(id, name, oid, sql::make_template(name)),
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
        oid: DbOid,
        statement: String,
        made: &mut Made,
    ) -> Result<(), DataError> {
        let result = self.ddl(id, name, oid, statement);
        if !settled(&result) {
            *made = Made::Maybe;
        }
        self.checked("create", result)?;
        *made = Made::Yes;
        Ok(())
    }
}

/// 64 random bits from std's `RandomState`, whose keys std draws from the
/// operating system's random source once per thread and then changes for
/// every `RandomState`. Not a secret: it keeps the OIDs of calls apart
/// (ADR-052).
pub(crate) fn random_u64() -> u64 {
    use std::hash::BuildHasher;
    std::collections::hash_map::RandomState::new().hash_one(0u8)
}

/// Whether a snapshot's database was made.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Made {
    No,
    /// Its `CREATE` was killed or lost: the server may have committed it.
    Maybe,
    Yes,
}

/// What a cleanup found under the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cleanup {
    /// Nothing of this call's is left: the database was absent, or it had
    /// this call's OID and is dropped.
    Removed,
    /// A database of that name with another OID, not this call's: left as
    /// it was.
    Other,
}

/// The cleanup's answer, from psql's status and the line `identify`
/// printed, exactly: `ours` with exit 0 (the database was dropped),
/// `absent` with exit 1 (`require_ours` stopped the session before the
/// drop, with nothing to drop), `other` with exit 1 (it stopped the
/// session before a database that is not this call's). Anything else is
/// no answer: the cleanup failed and the database may remain.
pub(crate) fn cleanup_answer(result: &ExecResult) -> Option<Cleanup> {
    match (result.status, result.stdout.as_slice()) {
        (ExitStatus::Code(0), b"ours\n") | (ExitStatus::Code(1), b"absent\n") => {
            Some(Cleanup::Removed)
        }
        (ExitStatus::Code(1), b"other\n") => Some(Cleanup::Other),
        _ => None,
    }
}

/// Whether psql's answer settles the step: exit 0, or an error the server
/// reported (exit 1 for a `-c` statement; 3 would be a `--file` script
/// under `ON_ERROR_STOP`), after which it rolled the statement back. A step killed at its wall time or by a signal, one the
/// sandbox lost, and psql's exit 2 (the connection broke, maybe after the
/// statement reached the server) may have committed there.
fn settled(result: &Result<ExecResult, SandboxError>) -> bool {
    matches!(result, Ok(r) if matches!(r.status, ExitStatus::Code(c) if c != 2))
}

/// `error`, with what its cleanup found when that was not a removal: a
/// database of the name that is not this call's, or a cleanup that
/// failed too.
pub(crate) fn with_cleanup(
    error: DataError,
    cleanup: Result<Cleanup, DataError>,
    name: &DbName,
    prefix: &str,
) -> DataError {
    match (error, cleanup) {
        // The first failure stays what and whose it was (ADR-087, D3).
        (
            DataError::Failed {
                detail,
                origin,
                timed_out,
            },
            Err(DataError::Failed { detail: more, .. }),
        ) => DataError::Failed {
            detail: cap_detail(format!(
                "{detail}; the database {} may remain: {more}",
                name.as_str()
            )),
            origin,
            timed_out,
        },
        (
            DataError::Failed {
                detail,
                origin,
                timed_out,
            },
            Ok(Cleanup::Other),
        ) => DataError::Failed {
            detail: cap_detail(format!(
                "{detail}; the database {} exists and is not the one this call created \
                 (another OID); left as it was; another adapter on this pod may use the \
                 prefix {prefix}",
                name.as_str()
            )),
            origin,
            timed_out,
        },
        (error, _) => error,
    }
}

impl<S: Sandbox + ?Sized> DataSnapshot for PostgresData<S> {
    fn load(&self, sandbox: &SandboxId, source: &SnapshotSource) -> Result<SnapshotId, DataError> {
        // A source the caller wrote that does not parse: the workload's.
        let source =
            source::parse(source).map_err(|problem| failed(problem, FaultOrigin::Workload))?;
        // A registered dump is opened before any exec: an unknown name or
        // a refused file fails with nothing run in the pod (ADR-056, D2).
        let mut opened = match &source {
            Source::Registered(dump) => Some(self.open_registered(dump)?),
            _ => None,
        };
        let version = self.checked(
            "version",
            self.psql(sandbox, &self.maintenance, String::from(sql::SHOW_VERSION)),
        )?;
        sql::server_version(&version.stdout).map_err(|problem| {
            from_exec(
                "version",
                &version,
                &self.config.limits,
                Some(&problem),
                FaultOrigin::Workload,
            )
        })?;
        let (name, oid) = self.issue(Kind::Snapshot)?;
        let mut made = Made::No;
        if let Err(mut error) = self.fill(sandbox, &name, oid, &source, opened.as_mut(), &mut made)
        {
            // Best effort: the first failure is the one reported. Only a
            // database this call may have created is removed, never one
            // that was there before (another adapter's with the same
            // prefix); one whose CREATE or ALTER a late kill may have
            // committed is, if it has this call's OID (ADR-048, D5;
            // ADR-052).
            if made != Made::No {
                let cleanup = self.discard(sandbox, &name, oid);
                error = with_cleanup(error, cleanup, &name, &self.config.prefix);
            }
            if matches!(
                source,
                Source::Sql(_) | Source::Dump(_) | Source::Registered(_)
            ) {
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
        let template = DbName::parse(snapshot.as_str()).map_err(host)?;
        let (name, oid) = self.issue(Kind::Copy)?;
        match self.ddl(&pod, &name, oid, sql::create_from(&name, &template, oid)) {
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
                        self.state()
                            .copies
                            .insert(String::from(name.as_str()), (pod, oid));
                        Ok(DatabaseCopy::new(String::from(name.as_str())))
                    }
                    // Killed or lost: the server may have committed the
                    // copy, which no handle would reach (ADR-048, D5).
                    Err(error) if open => {
                        let cleanup = self.discard(&pod, &name, oid);
                        Err(with_cleanup(error, cleanup, &name, &self.config.prefix))
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn remove_copy(&self, copy: &DatabaseCopy) -> Result<(), DataError> {
        // Taken out first, so a second call at the same time is
        // `UnknownCopy`.
        let (pod, oid) = self
            .state()
            .copies
            .remove(copy.as_str())
            .ok_or(DataError::UnknownCopy)?;
        let outcome = match DbName::parse(copy.as_str()) {
            Ok(name) => match self.ddl(&pod, &name, oid, sql::drop(&name)) {
                // The copy died with its pod.
                Err(SandboxError::UnknownSandbox) => Ok(()),
                result => self.checked("remove", result).map(|_| ()),
            },
            Err(problem) => Err(host(problem)),
        };
        if outcome.is_err() {
            self.state()
                .copies
                .insert(String::from(copy.as_str()), (pod, oid));
        }
        outcome
    }
}
