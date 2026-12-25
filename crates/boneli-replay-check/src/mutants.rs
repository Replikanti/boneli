//! Mutant adapters: every contract clause can fail (ADR-004, D2).
//!
//! One mutant adapter per clause case wraps an in-memory adapter and breaks
//! exactly that case; `tests/mutants.rs` checks that its suite returns a
//! violation naming it, and that mutants and clause cases are a bijection.
//! A clause that no mutant breaks would be a vacuous check.
//!
//! The table lives in this test-only library, not in `boneli-memory`'s
//! tests, so that the replay binary can render the violation of every
//! mutant in two processes and compare them (ADR-004, D10): a violation
//! detail that held an address or other nondeterministic text would fail
//! the replay like run data does.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::sync::Mutex;

use boneli_app::contract::agent::{JobEnd, Produces, Transcribed};
use boneli_app::contract::cases::{
    Author as CasesAuthor, Broken as CaseBroken, EntryField, ListName, ListOp, SourcePart,
    SourcesMut,
};
use boneli_app::contract::{self, SilentFailure, Violation};
use boneli_app::{
    AddedLink, Adoption, Agent, AgentPolicy, BranchName, Broker, BrokerName, BuildLog, BuildStart,
    BuildStore, Built, CODE_CHECK_TAIL_BYTES, Case, CaseFailure, CaseOutcome, Cases, CasesError,
    CatalogueImage, CheckCommand, CheckoutId, Clock, CodeCheck, CodeCheckOutcome, CodeCheckRun,
    Command as SandboxCommand, CommitInfo, ContainerName, ContainerSpec, ContaminationAgent,
    DataError, DataSnapshot, DatabaseCopy, Egress, EgressError, EgressRecord, EgressSession,
    EgressSessionId, EnvironmentAgent, EnvironmentRequest, EventStore, Evidence, EvidenceError,
    ExcludedFiles, ExecResult, ExitStatus, FailureKind, FixRequest, Forge, ForgeRef, GateInputs,
    Git, GitError, GuessReport, GuessRequest, Ids, ImageError, ImageExemption, ImageOrigin,
    ImageRef, ImageStore, JobFailure, LayerRef, Limits, MAX_TALLY_CONNECTIONS, Phase, PodLimits,
    PrepareReport, PreparedId, ProbeFile, ProbedChecks, ProposalReport, PullRequest, Pulled,
    PulledExemption, Refusal, Refusals, RelativePath, Replica, ReplicaConfig, ReplicaError,
    ReplicaPodId, RepoUrl, ReproductionRequest, RootCauseReport, RootCauseRequest, RootfsRef,
    RunData, RunLog, RunStart, Sandbox, SandboxError, SandboxId, SandboxSpec, Selection,
    ServiceRefusals, SkippedKind, SkippedNode, SnapshotId, SnapshotSource, SourceStamp, StoreError,
    SuiteInfo, SuiteRun, Tally, TallyError, TallyRecord, TallySession, TallySessionId, TestCase,
    TestReport, TreePath, TriageReport, TriageRequest, Verifier, WorkspaceBytes, WorkspaceChanges,
    WorkspaceExport, Written, check_probe_record, output_names,
};
use boneli_domain::{
    Budget, BuildBudget, BuildEvent, BuildId, CaseId, Change, Citation, CitationStatus,
    CodeCheckStatus, CommitSha, Entry, EntryKind, EvidenceRef, FixChecks, Hidden,
    NotConfiguredReason, Patch, Probe, Proposal, RunEvent, RunId, Sample, TestStatus, Ticket,
    Transcript, TriageVerdict, UnreadablePath,
};
use boneli_memory::{
    AgentScript, ForgeScript, GitCommit, MEMORY_FAILURE_EXIT, MemoryAgent, MemoryBuildStore,
    MemoryCase, MemoryCases, MemoryContaminationAgent, MemoryDataSnapshot, MemoryEgress,
    MemoryEnvironmentAgent, MemoryEventStore, MemoryEvidence, MemoryForge, MemoryGit,
    MemoryImageStore, MemoryReplica, MemorySandbox, MemoryTally, MemoryVerifier, Pipeline, Program,
    ReplicaScript, Response, ScratchReset, ScratchRun, ScriptCheck, ScriptScratch, ScriptedFailure,
    SequentialIds, StepClock, Tree, VerifierScript, WORKSPACE, Write, pack_tree, script_command,
    tree_patch, unpack_tree,
};

use crate::isolation;

const STATUS: &str = "exit status 3";
const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

fn fails<T>() -> Vec<Response<T>> {
    vec![Response::Fail(silent())]
}

fn silent() -> ScriptedFailure {
    ScriptedFailure {
        error_output: String::new(),
        status: String::from(STATUS),
        cost_micro_usd: 10,
        transcript: Transcript::NotRun,
    }
}

/// The failure a mutant reports instead: the status is dropped, the
/// transcript kept, so the mutant breaks one clause only.
fn without_status(failure: JobFailure) -> JobFailure {
    JobFailure::new("", "", failure.cost_micro_usd()).with_transcript(failure.transcript().clone())
}

// ---------------------------------------------------------------- EventStore

/// Which `EventStore` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum StoreBug {
    /// `create` stores nothing; the first append creates the run.
    LazyCreate,
    /// `load` returns the events in reverse.
    Reversed,
    /// `append` drops an event equal to the last one.
    DropsDuplicates,
    /// Every run shares the log of the first run created.
    SharedLog,
    /// `load` of an unknown run is an empty log, and `append` creates it.
    UnknownIsEmpty,
    /// A second `create` of the same id claims success.
    CreateTwiceOk,
    /// Text stops at NUL, like a store built on C strings.
    StripsNul,
    /// The id is cut to its last `/` component, like a careless file store.
    LastComponent,
}

struct StoreMutant {
    bug: StoreBug,
    inner: MemoryEventStore,
    first: Mutex<Option<RunId>>,
}

fn store_mutant(bug: StoreBug) -> impl Fn() -> StoreMutant {
    move || StoreMutant {
        bug,
        inner: MemoryEventStore::new(),
        first: Mutex::new(None),
    }
}

fn some_start() -> RunStart {
    RunStart {
        budget: Budget {
            cost_micro_usd: 1,
            duration_ms: 1,
        },
        previous: None,
    }
}

impl StoreMutant {
    fn key(&self, id: &RunId) -> RunId {
        match self.bug {
            StoreBug::LastComponent => {
                let last = id.as_str().rsplit('/').next().unwrap_or_default();
                RunId::new(last.to_owned())
            }
            StoreBug::SharedLog => {
                let mut first = Mutex::lock(&self.first).expect("not poisoned");
                first.get_or_insert_with(|| id.clone()).clone()
            }
            _ => id.clone(),
        }
    }

    fn ensure_created(&self, key: &RunId) -> Result<(), StoreError> {
        if self.inner.load(key).is_err() {
            self.inner.create(key, &some_start())?;
        }
        Ok(())
    }
}

impl EventStore for StoreMutant {
    fn create(&self, id: &RunId, start: &RunStart) -> Result<(), StoreError> {
        let key = self.key(id);
        match self.bug {
            StoreBug::LazyCreate => Ok(()),
            StoreBug::CreateTwiceOk | StoreBug::SharedLog => match self.inner.create(&key, start) {
                Err(StoreError::AlreadyExists) => Ok(()),
                other => other,
            },
            _ => self.inner.create(&key, start),
        }
    }

    fn append(&self, id: &RunId, event: &RunEvent) -> Result<(), StoreError> {
        let key = self.key(id);
        match self.bug {
            StoreBug::LazyCreate | StoreBug::UnknownIsEmpty => {
                self.ensure_created(&key)?;
                self.inner.append(&key, event)
            }
            StoreBug::DropsDuplicates => {
                let last = self.inner.load(&key)?.events.last().cloned();
                if last.as_ref() == Some(event) {
                    Ok(())
                } else {
                    self.inner.append(&key, event)
                }
            }
            StoreBug::StripsNul => match event {
                RunEvent::TicketReceived { ticket, base } => {
                    let mut ticket = ticket.clone();
                    ticket.body = ticket.body.replace('\0', "");
                    let base = base.clone();
                    self.inner
                        .append(&key, &RunEvent::TicketReceived { ticket, base })
                }
                _ => self.inner.append(&key, event),
            },
            _ => self.inner.append(&key, event),
        }
    }

    fn load(&self, id: &RunId) -> Result<RunLog, StoreError> {
        let key = self.key(id);
        match self.bug {
            StoreBug::Reversed => self.inner.load(&key).map(|mut log| {
                log.events.reverse();
                log
            }),
            StoreBug::UnknownIsEmpty => Ok(self.inner.load(&key).unwrap_or(RunLog {
                start: some_start(),
                events: vec![],
            })),
            _ => self.inner.load(&key),
        }
    }
}

// ---------------------------------------------------------------- BuildStore

/// A `BuildStore` broken as [`StoreMutant`] breaks an `EventStore`, one
/// [`StoreBug`] each (ADR-072, D8).
struct BuildStoreMutant {
    bug: StoreBug,
    inner: MemoryBuildStore,
    first: Mutex<Option<BuildId>>,
}

fn build_store_mutant(bug: StoreBug) -> impl Fn() -> BuildStoreMutant {
    move || BuildStoreMutant {
        bug,
        inner: MemoryBuildStore::new(),
        first: Mutex::new(None),
    }
}

fn some_build_start() -> BuildStart {
    BuildStart {
        limits: BuildBudget {
            attempts: 1,
            budget: Budget {
                cost_micro_usd: 1,
                duration_ms: 1,
            },
        },
    }
}

impl BuildStoreMutant {
    fn key(&self, id: &BuildId) -> BuildId {
        match self.bug {
            StoreBug::LastComponent => {
                let last = id.as_str().rsplit('/').next().unwrap_or_default();
                BuildId::new(last.to_owned()).unwrap_or_else(|_| id.clone())
            }
            StoreBug::SharedLog => {
                let mut first = Mutex::lock(&self.first).expect("not poisoned");
                first.get_or_insert_with(|| id.clone()).clone()
            }
            _ => id.clone(),
        }
    }

    fn ensure_created(&self, key: &BuildId) -> Result<(), StoreError> {
        if self.inner.load(key).is_err() {
            self.inner.create(key, &some_build_start())?;
        }
        Ok(())
    }
}

impl BuildStore for BuildStoreMutant {
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError> {
        let key = self.key(id);
        match self.bug {
            StoreBug::LazyCreate => Ok(()),
            StoreBug::CreateTwiceOk | StoreBug::SharedLog => match self.inner.create(&key, start) {
                Err(StoreError::AlreadyExists) => Ok(()),
                other => other,
            },
            _ => self.inner.create(&key, start),
        }
    }

    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError> {
        let key = self.key(id);
        match self.bug {
            StoreBug::LazyCreate | StoreBug::UnknownIsEmpty => {
                self.ensure_created(&key)?;
                self.inner.append(&key, event)
            }
            StoreBug::DropsDuplicates => {
                let last = self.inner.load(&key)?.events.last().cloned();
                if last.as_ref() == Some(event) {
                    Ok(())
                } else {
                    self.inner.append(&key, event)
                }
            }
            StoreBug::StripsNul => match event {
                BuildEvent::ProposalWritten {
                    proposal: Proposal::Question { text },
                    transcript,
                    usage,
                } => self.inner.append(
                    &key,
                    &BuildEvent::ProposalWritten {
                        proposal: Proposal::Question {
                            text: text.replace('\0', ""),
                        },
                        transcript: transcript.clone(),
                        usage: *usage,
                    },
                ),
                _ => self.inner.append(&key, event),
            },
            _ => self.inner.append(&key, event),
        }
    }

    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError> {
        let key = self.key(id);
        match self.bug {
            StoreBug::Reversed => self.inner.load(&key).map(|mut log| {
                log.events.reverse();
                log
            }),
            StoreBug::UnknownIsEmpty => Ok(self.inner.load(&key).unwrap_or(BuildLog {
                start: some_build_start(),
                events: vec![],
            })),
            _ => self.inner.load(&key),
        }
    }
}

// --------------------------------------------------------------------- Cases

/// How a [`CasesMutant`] breaks the `Cases` port (ADR-100, D5): one bug
/// per clause, and the regression of review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CasesBug {
    /// `ids` in descending order.
    Reversed,
    /// `read` drops the probe records.
    DropsProbes,
    /// `read` of an unknown id answers the first case.
    UnknownIsFirst,
    /// A case whose stored id differs from its name reads as unknown.
    MismatchIsUnknown,
    /// A case without a build record reads with another case's.
    SharedBuilt,
    /// `write_built` keeps the first fix gate twice.
    SecondGateDropped,
    /// A second `write_built` replaces the first record.
    Overwrites,
    /// The stamp leaves out the oracle.
    StampSkipsOracle,
    /// A refusal of `oracle.path` names the value in its detail.
    EchoesValue,
    /// A refusal of a list's second entry names index 0.
    IndexZeroKeys,
    /// `write_built` of an unknown id succeeds.
    UnknownWriteOk,
    /// `write_built` of a case stored under another name succeeds.
    MismatchWritable,
    /// `read` of an id stored only under another name is not unknown.
    FindsByStoredId,
    /// `write_built` succeeds and stores nothing.
    ForgetsBuilt,
    /// A built case reads with another stamp than its build's.
    StampMarksBuilt,
    /// A built case reads without its probe records.
    DropsProbesWhenBuilt,
    /// A second `write_built` is refused but replaces the record.
    OverwritesQuietly,
    /// `write_built` takes any stamp.
    AcceptsOldStamp,
    /// A built case reads with its record after an edit.
    NeverStale,
    /// A refusal names another case (every key but `id`).
    WrongCase,
    /// The stamp leaves out the one part named (ADR-100 D5: it covers
    /// every source).
    StampSkips(SourcePart),
    /// The stamp leaves out value `EntryField` of every entry of the list
    /// named.
    StampSkipsField(ListName, EntryField),
    /// The stamp takes each file's length, not its bytes.
    StampFilesByLength,
    /// The stamp covers only the first N entries of each list (review
    /// run 2 of #16 part 3: N = 2).
    StampFirstEntries(usize),
    /// The stamp covers only how many entries each list holds.
    StampListCounts,
    /// The oracle's bytes read back as lossy UTF-8.
    LossyOracle,
    /// The change's bytes read back as lossy UTF-8.
    LossyChange,
    /// Every probe record reads back as no hit.
    DropsHit,
    /// Every truth span reads back ending on its first line.
    ClipsLines,
    /// A truth span's end reads back clipped below 4,294,967,295.
    ClipsTruthEnd,
    /// A passing code check's place count is stored clipped below
    /// 4,294,967,295.
    ClipsCounts,
    /// A code check's `too-many-places` counts are stored clipped: places
    /// below 4,294,967,295 and the probed count below that.
    ClipsSampleCounts,
    /// `write_built` of an unknown id refuses it but leaves a directory, so
    /// a later read of that id is `Invalid`, not unknown.
    PhantomAfterWrite,
    /// `ids` lists the cases in the order they were written.
    InsertionOrder,
    /// A refusal's text holds the last truth span's path.
    EchoesTruthPath,
    /// A refusal's text holds the last probe record's last path.
    EchoesProbePath,
    /// A refusal's text holds the fix's first line.
    EchoesFixLine,
    /// `read` shows the stamp of the case's first read, while staleness
    /// is judged by the current one: an edit never shows in the stamp.
    StampCached,
    /// The stamp takes the visible part of the description only (the id,
    /// the ticket's title and body, the base commit's text): review run 1
    /// of #16 part 3.
    StampVisibleOnly,
    /// `write_probe` answers `Ok` and keeps nothing (ADR-115, D3).
    ProbeDropped,
    /// `write_probe` replaces a record of the same model, a miss included.
    ProbeOverwrites,
    /// `write_probe` refuses a hit over a miss of the same model as
    /// `AlreadyProbed`: a miss a racing writer made first keeps a hit out
    /// (review run 1 of #360 part 1).
    ProbeHitKeptOut,
    /// `write_probe` changes the stamp the case reads with, its build
    /// record kept current.
    ProbeRestamps,
    /// `write_probe` writes a record on a case with no build record.
    ProbeWritesUnbuilt,
    /// `write_probe` takes any stamp.
    ProbeTakesOldStamp,
    /// Records are kept and read without judging `hit` again.
    ProbeTrustsHit,
}

/// `stored` with the one value of `part` made the same for every case,
/// so a stamp over it no longer sees that part.
fn erase(stored: &mut MemoryCase, part: SourcePart) {
    let t = &mut stored.text;
    match part {
        SourcePart::Set => t.set.clear(),
        SourcePart::Category => t.category.clear(),
        SourcePart::TicketSource => t.ticket_source.clear(),
        SourcePart::Title => t.title.clear(),
        SourcePart::Repository => t.repository.clear(),
        SourcePart::Upstream => t.upstream.iter_mut().for_each(String::clear),
        SourcePart::Commit => t.commit.clear(),
        SourcePart::AuthorName => t.name.clear(),
        SourcePart::AuthorEmail => t.email.clear(),
        SourcePart::Message => t.message.clear(),
        SourcePart::FixedOn => t.fixed_on.iter_mut().for_each(String::clear),
        SourcePart::OraclePath => t.oracle_path.clear(),
        SourcePart::Body | SourcePart::BodySameLength => t.body.clear(),
        SourcePart::Oracle | SourcePart::OracleSameLength => stored.oracle.clear(),
        SourcePart::Change | SourcePart::ChangeSameLength => {
            stored.fix.iter_mut().for_each(Vec::clear);
            stored.injection.iter_mut().for_each(Vec::clear);
        }
        SourcePart::Replica | SourcePart::ReplicaSameLength => stored.replica.clear(),
        // A list edit's mutant is the stamp of the case with that edit
        // made: for a removal, a stamp that ignores that entry.
        SourcePart::List(..) => {
            let sources = SourcesMut {
                text: &mut stored.text,
                fix: &mut stored.fix,
                injection: &mut stored.injection,
                oracle: &mut stored.oracle,
                replica: &mut stored.replica,
            };
            contract::cases::edit_sources(sources, part);
        }
    }
}

/// `stored` with value `field` of every entry of `list` made the same,
/// so a stamp over it no longer sees that value.
fn erase_field(stored: &mut MemoryCase, list: ListName, field: EntryField) {
    let t = &mut stored.text;
    match (list, field) {
        (ListName::FixCommits, _) => t.fix_commits.iter_mut().flatten().for_each(String::clear),
        (ListName::Canaries, _) => t.canaries.iter_mut().for_each(String::clear),
        (ListName::ProbePaths(record), _) => {
            if let Some(probe) = t.probes.get_mut(record) {
                probe.paths.iter_mut().for_each(String::clear);
            }
        }
        (ListName::Truth, EntryField::TruthPath) => t.truth.iter_mut().for_each(|s| s.path.clear()),
        (ListName::Truth, EntryField::TruthLines) => t.truth.iter_mut().for_each(|s| {
            s.start = 0;
            s.end = 0;
        }),
        (ListName::Truth, _) => t.truth.iter_mut().for_each(|s| s.label.clear()),
        (ListName::Allowances, EntryField::AllowanceClass) => {
            t.allow.iter_mut().for_each(|a| a.class.clear());
        }
        (ListName::Allowances, _) => t.allow.iter_mut().for_each(|a| a.text.clear()),
        (ListName::Probes, EntryField::ProbeModel) => {
            t.probes.iter_mut().for_each(|p| p.model.clear());
        }
        // `ProbedOn`; `fields` gives a record no other.
        (ListName::Probes, _) => t.probes.iter_mut().for_each(|p| p.probed_on.clear()),
    }
}

/// `stored`'s lists cut to their first `n` entries (the last probe
/// record's paths too), as a stamp that reads only so far sees them.
fn first_entries(stored: &mut MemoryCase, n: usize) {
    let t = &mut stored.text;
    t.truth.truncate(n);
    t.canaries.truncate(n);
    t.allow.truncate(n);
    t.probes.truncate(n);
    t.probes.iter_mut().for_each(|p| p.paths.truncate(n));
    if let Some(list) = t.fix_commits.as_mut() {
        list.truncate(n);
    }
}

/// `stored`'s lists with every entry blanked, so a stamp over them sees
/// only how many entries each holds.
fn counts_only(stored: &mut MemoryCase) {
    let t = &mut stored.text;
    t.truth.iter_mut().for_each(|s| {
        s.path.clear();
        s.label.clear();
        s.start = 0;
        s.end = 0;
    });
    t.canaries.iter_mut().for_each(String::clear);
    t.allow.iter_mut().for_each(|a| {
        a.class.clear();
        a.text.clear();
    });
    t.probes.iter_mut().for_each(|p| {
        p.model.clear();
        p.probed_on.clear();
        p.paths.iter_mut().for_each(String::clear);
        p.hit = false;
    });
    t.fix_commits.iter_mut().flatten().for_each(String::clear);
}

/// The in-memory adapter for the cases, with the build records kept by the
/// mutant itself so that every bug can reach them.
struct CasesMutant {
    bug: CasesBug,
    inner: MemoryCases,
    built: Mutex<BTreeMap<String, (SourceStamp, Built)>>,
    /// The stamp of each case's first read, for `StampCached`.
    first: Mutex<BTreeMap<String, SourceStamp>>,
    /// The names in the order they were written, for `InsertionOrder`.
    order: Mutex<Vec<String>>,
    /// The probe records, by case name, then by model.
    probes: Mutex<BTreeMap<String, BTreeMap<String, Probe>>>,
    /// The cases `ProbeRestamps` changed the stamp of.
    restamped: Mutex<BTreeSet<String>>,
}

/// A copy of what `stored` would read as, with `change` made first.
fn read_changed(
    name: &str,
    stored: MemoryCase,
    id: &CaseId,
    change: impl FnOnce(&mut MemoryCase),
) -> Result<Case, CasesError> {
    let mut changed = stored;
    change(&mut changed);
    let copy = MemoryCases::new();
    copy.put(name, changed);
    copy.read(id)
}

/// The first line of `bytes`, as text.
fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.split(|b| *b == b'\n').next().unwrap_or_default()).into_owned()
}

impl CasesMutant {
    fn put_probe(&self, name: &str, probe: Probe) {
        Mutex::lock(&self.probes)
            .expect("not poisoned")
            .entry(String::from(name))
            .or_default()
            .insert(String::from(probe.model()), probe);
    }

    fn stamp(&self, name: &str) -> SourceStamp {
        let Some(mut stored) = self.inner.stored(name) else {
            return SourceStamp::new(Vec::new());
        };
        match self.bug {
            CasesBug::StampSkipsOracle => stored.oracle.clear(),
            CasesBug::StampSkips(part) => erase(&mut stored, part),
            CasesBug::StampSkipsField(list, field) => erase_field(&mut stored, list, field),
            CasesBug::StampFirstEntries(n) => first_entries(&mut stored, n),
            CasesBug::StampListCounts => counts_only(&mut stored),
            CasesBug::StampFilesByLength => {
                let blank = |bytes: &mut Vec<u8>| bytes.iter_mut().for_each(|b| *b = 0);
                stored.text.body = " ".repeat(stored.text.body.len());
                blank(&mut stored.oracle);
                blank(&mut stored.replica);
                stored.fix.iter_mut().for_each(blank);
                stored.injection.iter_mut().for_each(blank);
            }
            CasesBug::StampVisibleOnly => {
                let t = &stored.text;
                let visible = [&t.id, &t.title, &t.body, &t.name, &t.email, &t.message];
                return SourceStamp::new(format!("{visible:?}").into_bytes());
            }
            _ => {}
        }
        stored.stamp()
    }

    fn refusal(&self, id: &CaseId, error: CasesError) -> Result<Case, CasesError> {
        match (self.bug, error) {
            (CasesBug::UnknownIsFirst, CasesError::UnknownId(_)) => {
                match self.inner.ids().ok().and_then(|ids| ids.into_iter().next()) {
                    Some(first) => self.read(&first),
                    None => Err(CasesError::UnknownId(id.clone())),
                }
            }
            (CasesBug::MismatchIsUnknown, CasesError::Invalid { case, key, detail }) => {
                let other = self
                    .inner
                    .stored(id.as_str())
                    .is_some_and(|stored| stored.text.id != id.as_str());
                if other {
                    Err(CasesError::UnknownId(id.clone()))
                } else {
                    Err(CasesError::Invalid { case, key, detail })
                }
            }
            (CasesBug::EchoesValue, CasesError::Invalid { case, key, detail })
                if key == "oracle.path" =>
            {
                let value = self
                    .inner
                    .stored(id.as_str())
                    .map(|stored| stored.text.oracle_path)
                    .unwrap_or_default();
                Err(CasesError::Invalid {
                    case,
                    key,
                    detail: format!("{detail}: {value}"),
                })
            }
            (
                CasesBug::EchoesTruthPath | CasesBug::EchoesProbePath | CasesBug::EchoesFixLine,
                CasesError::Invalid { case, key, detail },
            ) => {
                let stored = self.inner.stored(id.as_str());
                let value = stored
                    .map(|c| match self.bug {
                        CasesBug::EchoesTruthPath => c
                            .text
                            .truth
                            .last()
                            .map(|t| t.path.clone())
                            .unwrap_or_default(),
                        CasesBug::EchoesProbePath => c
                            .text
                            .probes
                            .last()
                            .and_then(|p| p.paths.last().cloned())
                            .unwrap_or_default(),
                        _ => first_line(c.fix.as_deref().unwrap_or_default()),
                    })
                    .unwrap_or_default();
                Err(CasesError::Invalid {
                    case,
                    key,
                    detail: format!("{detail}: {value}"),
                })
            }
            (CasesBug::FindsByStoredId, CasesError::UnknownId(_)) => {
                let elsewhere = self.inner.ids().unwrap_or_default().iter().any(|name| {
                    self.inner
                        .stored(name.as_str())
                        .is_some_and(|stored| stored.text.id == id.as_str())
                });
                if elsewhere {
                    Err(CasesError::Invalid {
                        case: String::from(id.as_str()),
                        key: String::from("id"),
                        detail: String::from("stored under another name"),
                    })
                } else {
                    Err(CasesError::UnknownId(id.clone()))
                }
            }
            (CasesBug::WrongCase, CasesError::Invalid { key, detail, .. }) if key != "id" => {
                Err(CasesError::Invalid {
                    case: String::from("another-case"),
                    key,
                    detail,
                })
            }
            (CasesBug::IndexZeroKeys, CasesError::Invalid { case, key, detail }) => {
                Err(CasesError::Invalid {
                    case,
                    key: key.replace("[1]", "[0]"),
                    detail,
                })
            }
            (_, error) => Err(error),
        }
    }
}

impl Cases for CasesMutant {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        let mut ids = self.inner.ids()?;
        if self.bug == CasesBug::Reversed {
            ids.reverse();
        }
        if self.bug == CasesBug::InsertionOrder {
            let order = Mutex::lock(&self.order).expect("not poisoned");
            let mut seen = BTreeSet::new();
            ids = order
                .iter()
                .filter(|name| seen.insert(name.as_str()))
                .filter_map(|name| CaseId::parse(name).ok())
                .collect();
        }
        Ok(ids)
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        let name = id.as_str();
        let changed = |change: fn(&mut MemoryCase)| match self.inner.stored(name) {
            Some(stored) => read_changed(name, stored, id, change),
            None => self.inner.read(id),
        };
        let read = match self.bug {
            CasesBug::LossyOracle => changed(|c| {
                c.oracle = String::from_utf8_lossy(&c.oracle).into_owned().into_bytes();
            }),
            CasesBug::LossyChange => changed(|c| {
                for bytes in c.fix.iter_mut().chain(c.injection.iter_mut()) {
                    *bytes = String::from_utf8_lossy(bytes).into_owned().into_bytes();
                }
            }),
            CasesBug::DropsHit => changed(|c| c.text.probes.iter_mut().for_each(|p| p.hit = false)),
            CasesBug::ClipsLines => {
                changed(|c| c.text.truth.iter_mut().for_each(|t| t.end = t.start))
            }
            CasesBug::ClipsTruthEnd => changed(|c| {
                c.text
                    .truth
                    .iter_mut()
                    .for_each(|t| t.end = t.end.min(u32::MAX - 1).max(t.start));
            }),
            _ => self.inner.read(id),
        };
        let mut case = match read {
            Ok(case) => case,
            Err(CasesError::UnknownId(_))
                if self.bug == CasesBug::PhantomAfterWrite
                    && Mutex::lock(&self.built)
                        .expect("not poisoned")
                        .contains_key(name) =>
            {
                return Err(CasesError::Invalid {
                    case: String::from(name),
                    key: String::from("case.toml"),
                    detail: String::from("missing"),
                });
            }
            Err(error) => return self.refusal(id, error),
        };
        let built = Mutex::lock(&self.built).expect("not poisoned");
        let has_record = built.contains_key(id.as_str());
        drop(built);
        if self.bug == CasesBug::DropsProbes
            || (self.bug == CasesBug::DropsProbesWhenBuilt && has_record)
        {
            let h = &case.hidden;
            case.hidden = Hidden::new(
                h.set(),
                h.category(),
                h.kind().clone(),
                h.oracle_path(),
                h.truth().to_vec(),
                h.canaries().to_vec(),
                h.allow().to_vec(),
                Vec::new(),
            )
            .map_err(|_| CasesError::UnknownId(id.clone()))?;
        }
        case.stamp = self.stamp(id.as_str());
        let built = Mutex::lock(&self.built).expect("not poisoned");
        match built.get(id.as_str()) {
            Some((stamp, _)) if *stamp != case.stamp && self.bug != CasesBug::NeverStale => {
                return Err(CasesError::Stale(id.clone()));
            }
            Some((_, record)) => {
                case.built = Some(record.clone());
                if self.bug == CasesBug::StampMarksBuilt {
                    let mut marked = case.stamp.as_bytes().to_vec();
                    marked.push(1);
                    case.stamp = SourceStamp::new(marked);
                }
            }
            None if self.bug == CasesBug::SharedBuilt => {
                case.built = built.values().next().map(|(_, record)| record.clone());
            }
            None => {}
        }
        drop(built);
        if Mutex::lock(&self.restamped)
            .expect("not poisoned")
            .contains(name)
        {
            let mut marked = case.stamp.as_bytes().to_vec();
            marked.push(2);
            case.stamp = SourceStamp::new(marked);
        }
        let probes: Vec<Probe> = Mutex::lock(&self.probes)
            .expect("not poisoned")
            .get(name)
            .map(|p| p.values().cloned().collect())
            .unwrap_or_default();
        if self.bug != CasesBug::ProbeTrustsHit {
            for probe in &probes {
                let upstream = case.source.upstream.as_deref();
                check_probe_record(&case.hidden, upstream, probe).map_err(|p| {
                    CasesError::Invalid {
                        case: String::from(name),
                        key: p.key,
                        detail: String::from(p.detail),
                    }
                })?;
            }
        }
        case.probes = probes;
        if self.bug == CasesBug::StampCached {
            let mut first = Mutex::lock(&self.first).expect("not poisoned");
            case.stamp = first
                .entry(String::from(id.as_str()))
                .or_insert(case.stamp)
                .clone();
        }
        Ok(case)
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        let case = match (self.bug, self.read(id)) {
            (CasesBug::UnknownWriteOk, Err(CasesError::UnknownId(_))) => return Ok(()),
            (CasesBug::PhantomAfterWrite, Err(CasesError::UnknownId(_))) => {
                Mutex::lock(&self.built)
                    .expect("not poisoned")
                    .insert(String::from(id.as_str()), (stamp.clone(), built.clone()));
                return Err(CasesError::UnknownId(id.clone()));
            }
            (CasesBug::MismatchWritable, Err(CasesError::Invalid { key, .. })) if key == "id" => {
                return Ok(());
            }
            (_, result) => result?,
        };
        let stamp_now = self.stamp(id.as_str());
        let mut record = built.clone();
        if self.bug == CasesBug::ClipsCounts {
            let clip = |check: &mut CodeCheckStatus| {
                if let CodeCheckStatus::Passed { places } = check {
                    *places =
                        (*places).min(NonZeroU32::new(u32::MAX - 1).unwrap_or(NonZeroU32::MIN));
                }
            };
            for gate in &mut record.validation.fix_gates {
                clip(&mut gate.lint);
                clip(&mut gate.typecheck);
            }
        }
        if self.bug == CasesBug::ClipsSampleCounts {
            let clip = |check: &mut CodeCheckStatus| {
                if let CodeCheckStatus::NotConfigured(NotConfiguredReason::TooManyPlaces(sample)) =
                    check
                {
                    let below = |n: u32| NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN);
                    let places = sample.places().min(below(u32::MAX - 1));
                    let probed = sample.probed().min(below(u32::MAX - 2));
                    if let Some(clipped) = Sample::new(places, probed) {
                        *sample = clipped;
                    }
                }
            };
            for gate in &mut record.validation.fix_gates {
                clip(&mut gate.lint);
                clip(&mut gate.typecheck);
            }
        }
        if self.bug == CasesBug::SecondGateDropped {
            record.validation.fix_gates[1] = record.validation.fix_gates[0];
        }
        if case.built.is_some() && self.bug == CasesBug::OverwritesQuietly {
            Mutex::lock(&self.built)
                .expect("not poisoned")
                .insert(String::from(id.as_str()), (stamp_now, record));
            return Err(CasesError::AlreadyBuilt(id.clone()));
        }
        if case.built.is_some() && self.bug != CasesBug::Overwrites {
            return Err(CasesError::AlreadyBuilt(id.clone()));
        }
        // `StampCached` judges by the current stamp, not the one it shows.
        let current = if self.bug == CasesBug::StampCached {
            &stamp_now
        } else {
            &case.stamp
        };
        if current != stamp && self.bug != CasesBug::AcceptsOldStamp {
            return Err(CasesError::Stale(id.clone()));
        }
        if self.bug != CasesBug::ForgetsBuilt {
            Mutex::lock(&self.built)
                .expect("not poisoned")
                .insert(String::from(id.as_str()), (stamp_now, record));
        }
        Ok(())
    }

    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &Probe,
    ) -> Result<(), CasesError> {
        let name = id.as_str();
        let case = self.read(id)?;
        if case.built.is_none() && self.bug != CasesBug::ProbeWritesUnbuilt {
            return Err(CasesError::NotBuilt(id.clone()));
        }
        if case.stamp != *stamp && self.bug != CasesBug::ProbeTakesOldStamp {
            return Err(CasesError::Stale(id.clone()));
        }
        // A hit replaces a miss of its model; `ProbeHitKeptOut` refuses
        // it as create-only, `ProbeOverwrites` lets anything replace.
        let kept = |p: &Probe| p.hit() || !probe.hit() || self.bug == CasesBug::ProbeHitKeptOut;
        if case
            .probes
            .iter()
            .any(|p| p.model() == probe.model() && kept(p))
            && self.bug != CasesBug::ProbeOverwrites
        {
            return Err(CasesError::AlreadyProbed(id.clone()));
        }
        if self.bug != CasesBug::ProbeTrustsHit {
            let upstream = case.source.upstream.as_deref();
            check_probe_record(&case.hidden, upstream, probe).map_err(|p| CasesError::Invalid {
                case: String::from(name),
                key: p.key,
                detail: String::from(p.detail),
            })?;
        }
        if self.bug == CasesBug::ProbeRestamps {
            Mutex::lock(&self.restamped)
                .expect("not poisoned")
                .insert(String::from(name));
        }
        if self.bug != CasesBug::ProbeDropped {
            self.put_probe(name, probe.clone());
        }
        Ok(())
    }
}

/// The honest author of [`MemoryCases`], as `boneli-memory`'s contract test
/// has it: writes through `put` and `update`, breaks and edits through the
/// suite's own helpers.
struct MemoryCasesAuthor;

impl CasesAuthor<MemoryCases> for MemoryCasesAuthor {
    fn fresh(&self) -> MemoryCases {
        MemoryCases::new()
    }

    fn write(&self, adapter: &MemoryCases, name: &str, case: &Case) -> Result<(), String> {
        adapter.put(name, MemoryCase::of(case));
        Ok(())
    }

    fn write_broken(
        &self,
        adapter: &MemoryCases,
        case: &Case,
        broken: CaseBroken,
    ) -> Result<String, String> {
        let mut stored = MemoryCase::of(case);
        let key = contract::cases::break_text(&mut stored.text, broken);
        adapter.put(case.visible.id().as_str(), stored);
        Ok(key)
    }

    fn edit(&self, adapter: &MemoryCases, name: &str, part: SourcePart) -> Result<(), String> {
        let edited = adapter.update(name, |stored| {
            let sources = contract::cases::SourcesMut {
                text: &mut stored.text,
                fix: &mut stored.fix,
                injection: &mut stored.injection,
                oracle: &mut stored.oracle,
                replica: &mut stored.replica,
            };
            contract::cases::edit_sources(sources, part);
        });
        if edited {
            Ok(())
        } else {
            Err(format!("no case stored under {name:?}"))
        }
    }

    fn write_probe_raw(
        &self,
        adapter: &MemoryCases,
        name: &str,
        probe: &Probe,
    ) -> Result<(), String> {
        adapter.put_probe(name, probe.clone());
        Ok(())
    }
}

/// Writes into a [`CasesMutant`]'s in-memory set as the honest author does.
struct CasesMutantAuthor(CasesBug);

impl CasesAuthor<CasesMutant> for CasesMutantAuthor {
    fn fresh(&self) -> CasesMutant {
        CasesMutant {
            bug: self.0,
            inner: MemoryCases::new(),
            built: Mutex::new(BTreeMap::new()),
            first: Mutex::new(BTreeMap::new()),
            order: Mutex::new(Vec::new()),
            probes: Mutex::new(BTreeMap::new()),
            restamped: Mutex::new(BTreeSet::new()),
        }
    }

    fn write(&self, adapter: &CasesMutant, name: &str, case: &Case) -> Result<(), String> {
        Mutex::lock(&adapter.order)
            .expect("not poisoned")
            .push(String::from(name));
        MemoryCasesAuthor.write(&adapter.inner, name, case)
    }

    fn write_broken(
        &self,
        adapter: &CasesMutant,
        case: &Case,
        broken: CaseBroken,
    ) -> Result<String, String> {
        MemoryCasesAuthor.write_broken(&adapter.inner, case, broken)
    }

    fn edit(&self, adapter: &CasesMutant, name: &str, part: SourcePart) -> Result<(), String> {
        MemoryCasesAuthor.edit(&adapter.inner, name, part)
    }

    fn write_probe_raw(
        &self,
        adapter: &CasesMutant,
        name: &str,
        probe: &Probe,
    ) -> Result<(), String> {
        adapter.put_probe(name, probe.clone());
        Ok(())
    }
}

fn cases_suite(bug: CasesBug) -> Result<(), Violation> {
    contract::cases::run(&CasesMutantAuthor(bug))
}

/// An adapter that answers with defaults: no ids, every read unknown,
/// every write accepted. Each clause must fail on it.
struct EmptyCases;

impl Cases for EmptyCases {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        Ok(Vec::new())
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        Err(CasesError::UnknownId(id.clone()))
    }

    fn write_built(&self, _: &CaseId, _: &SourceStamp, _: &Built) -> Result<(), CasesError> {
        Ok(())
    }

    fn write_probe(&self, _: &CaseId, _: &SourceStamp, _: &Probe) -> Result<(), CasesError> {
        Ok(())
    }
}

/// Writes nothing anywhere and names the keys the honest author names.
struct EmptyCasesAuthor;

impl CasesAuthor<EmptyCases> for EmptyCasesAuthor {
    fn fresh(&self) -> EmptyCases {
        EmptyCases
    }

    fn write(&self, _: &EmptyCases, _: &str, _: &Case) -> Result<(), String> {
        Ok(())
    }

    fn write_broken(
        &self,
        _: &EmptyCases,
        case: &Case,
        broken: CaseBroken,
    ) -> Result<String, String> {
        Ok(contract::cases::break_text(
            &mut MemoryCase::of(case).text,
            broken,
        ))
    }

    fn edit(&self, _: &EmptyCases, _: &str, _: SourcePart) -> Result<(), String> {
        Ok(())
    }

    fn write_probe_raw(&self, _: &EmptyCases, _: &str, _: &Probe) -> Result<(), String> {
        Ok(())
    }
}

/// The violation of every `Cases` clause on [`EmptyCases`], run alone:
/// none passes vacuously on an adapter that answers with defaults.
pub fn cases_default_violations() -> Vec<(&'static str, Result<(), Violation>)> {
    contract::cases::CLAUSES
        .iter()
        .map(|&clause| (clause, contract::cases::check(clause, &EmptyCasesAuthor)))
        .collect()
}

/// A hook of the `Cases` suite's author that makes a clause vacuous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CasesHook {
    /// `write` fails.
    WriteFails,
    /// `edit` fails.
    EditFails,
    /// `edit` changes nothing.
    EditDoesNothing,
    /// `edit` changes only the stamp's input, never what a read shows of
    /// the part: the oracle edit lands in the replica.
    EditElsewhere,
    /// A same-length edit adds bytes: the oracle's lands as the edit
    /// that adds them.
    EditGrows,
    /// `write_broken` names the same key for every break.
    SameKeys,
    /// `write_broken` names a blank key for the first break.
    BlankKey,
    /// `write_broken` fails.
    BrokenFails,
    /// `write_probe_raw` stores nothing.
    RawProbeDropped,
}

struct HookAuthor(CasesHook);

impl CasesAuthor<MemoryCases> for HookAuthor {
    fn fresh(&self) -> MemoryCases {
        MemoryCases::new()
    }

    fn write(&self, adapter: &MemoryCases, name: &str, case: &Case) -> Result<(), String> {
        if self.0 == CasesHook::WriteFails {
            return Err(String::from("disk full"));
        }
        MemoryCasesAuthor.write(adapter, name, case)
    }

    fn write_broken(
        &self,
        adapter: &MemoryCases,
        case: &Case,
        broken: CaseBroken,
    ) -> Result<String, String> {
        let key = MemoryCasesAuthor.write_broken(adapter, case, broken)?;
        match self.0 {
            CasesHook::SameKeys => Ok(String::from("id")),
            // Only the first key: blank keys would also be one key twice,
            // which another guard refuses first.
            CasesHook::BlankKey if broken == contract::cases::BROKEN[0] => Ok(String::from(" ")),
            CasesHook::BrokenFails => Err(String::from("disk full")),
            _ => Ok(key),
        }
    }

    fn edit(&self, adapter: &MemoryCases, name: &str, part: SourcePart) -> Result<(), String> {
        match self.0 {
            CasesHook::EditFails => Err(String::from("disk full")),
            CasesHook::EditDoesNothing => Ok(()),
            CasesHook::EditElsewhere if part == SourcePart::Oracle => {
                MemoryCasesAuthor.edit(adapter, name, SourcePart::Replica)
            }
            CasesHook::EditGrows if part == SourcePart::OracleSameLength => {
                MemoryCasesAuthor.edit(adapter, name, SourcePart::Oracle)
            }
            _ => MemoryCasesAuthor.edit(adapter, name, part),
        }
    }

    fn write_probe_raw(
        &self,
        adapter: &MemoryCases,
        name: &str,
        probe: &Probe,
    ) -> Result<(), String> {
        if self.0 == CasesHook::RawProbeDropped {
            return Ok(());
        }
        MemoryCasesAuthor.write_probe_raw(adapter, name, probe)
    }
}

/// Author hooks that would make a `Cases` clause vacuous, each with the
/// clause whose fixture guard must refuse it: every one is a `fixture:`
/// violation of that clause.
pub fn cases_fixture_violations() -> Vec<(&'static str, &'static str, Result<(), Violation>)> {
    let run = |hook| contract::cases::run(&HookAuthor(hook));
    vec![
        ("write fails", "ids-ascending", run(CasesHook::WriteFails)),
        (
            "edit fails",
            "edited-source-is-stale",
            run(CasesHook::EditFails),
        ),
        (
            "edit changes nothing",
            "edited-source-is-stale",
            run(CasesHook::EditDoesNothing),
        ),
        (
            "oracle edit lands in another part",
            "edited-source-is-stale",
            run(CasesHook::EditElsewhere),
        ),
        (
            "same-length edit changes the length",
            "edited-source-is-stale",
            run(CasesHook::EditGrows),
        ),
        (
            "one key for every break",
            "refusal-names-the-key",
            run(CasesHook::SameKeys),
        ),
        (
            "blank key",
            "refusal-names-the-key",
            run(CasesHook::BlankKey),
        ),
        (
            "write_broken fails",
            "refusal-names-the-key",
            run(CasesHook::BrokenFails),
        ),
        (
            "write_probe_raw stores nothing",
            "probe-hit-is-judged-again",
            run(CasesHook::RawProbeDropped),
        ),
    ]
}

// -------------------------------------------------------------------- Egress

/// Which `Egress` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum EgressBug {
    /// `close` reports the connections of every session still open as its
    /// own, as a proxy that keeps one log for all of them.
    MergedRecords,
    /// A second `close` gives an empty record.
    CloseTwiceOk,
    /// `open` of no host opens a session that allows nothing.
    OpensNothing,
    /// `close` lists a refused host once per refused connection, read
    /// from the log (QA of #267).
    RefusedPerConnection,
}

struct EgressMutant {
    bug: EgressBug,
    inner: MemoryEgress,
    /// Every session opened, for `MergedRecords`, and every one closed.
    sessions: Mutex<Vec<EgressSession>>,
    closed: Mutex<Vec<EgressSessionId>>,
}

fn egress_mutant(bug: EgressBug) -> impl Fn() -> EgressMutant {
    move || EgressMutant {
        bug,
        inner: MemoryEgress::new(),
        sessions: Mutex::new(Vec::new()),
        closed: Mutex::new(Vec::new()),
    }
}

impl Egress for EgressMutant {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        let session = match (self.bug, hosts.is_empty()) {
            (EgressBug::OpensNothing, true) => {
                let session = self.inner.open(&[String::from("nothing.invalid:443")])?;
                EgressSession {
                    id: session.id,
                    broker: session.broker,
                }
            }
            _ => self.inner.open(hosts)?,
        };
        Mutex::lock(&self.sessions)
            .expect("not poisoned")
            .push(session.clone());
        Ok(session)
    }

    fn close(&self, session: &EgressSession) -> Result<EgressRecord, EgressError> {
        let closed_before = Mutex::lock(&self.closed)
            .expect("not poisoned")
            .contains(&session.id);
        if closed_before && matches!(self.bug, EgressBug::CloseTwiceOk) {
            return Ok(EgressRecord {
                log: Vec::new(),
                connections: Vec::new(),
                refused: Vec::new(),
            });
        }
        let mut record = self.inner.close(session)?;
        Mutex::lock(&self.closed)
            .expect("not poisoned")
            .push(session.id.clone());
        if matches!(self.bug, EgressBug::RefusedPerConnection) {
            record.refused = String::from_utf8_lossy(&record.log)
                .lines()
                .filter_map(|line| line.strip_prefix("refuse "))
                .map(String::from)
                .collect();
        }
        if matches!(self.bug, EgressBug::MergedRecords) {
            let others: Vec<EgressSession> = Mutex::lock(&self.sessions)
                .expect("not poisoned")
                .iter()
                .filter(|s| s.id != session.id)
                .cloned()
                .collect();
            for other in others {
                if self.inner.open_sessions().contains(&other.id) {
                    let theirs = self.inner.close(&other)?;
                    record
                        .connections
                        .extend(theirs.connections.iter().cloned());
                    record.refused.extend(theirs.refused.iter().cloned());
                }
            }
        }
        Ok(record)
    }
}

fn egress_suite(bug: EgressBug) -> Result<(), Violation> {
    contract::egress::run(egress_mutant(bug), |egress, session, host| {
        egress.inner.connect(session, host)
    })
}

// --------------------------------------------------------------------- Tally

/// Which `Tally` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum TallyBug {
    /// One socket for every session: each session's lines land in the
    /// session opened first, as a tally that listens once.
    SharedSocket,
    /// A second `close` gives an empty record.
    CloseTwiceOk,
    /// The record is always complete, as a tally that drops what does not
    /// fit and says nothing.
    AlwaysComplete,
    /// No cap on the connections held open, as a tally that accepts
    /// every connection.
    UnboundedConnections,
    /// `close` ends the connections still open and reports the record
    /// complete, as a tally that stops waiting and says nothing.
    IgnoresOpenAtClose,
    /// One cap over every session's held connections, as a broker that
    /// keeps a single counter (review run 3 of #268).
    SharedCounter,
    /// A connection over the cap is accepted and its bytes are thrown
    /// away with no mark: the record stays complete.
    SilentDiscard,
}

struct TallyMutant {
    bug: TallyBug,
    inner: MemoryTally,
    /// The first session opened, for `SharedSocket`, and every one closed.
    first: Mutex<Option<TallySession>>,
    closed: Mutex<Vec<TallySessionId>>,
}

fn tally_mutant(bug: TallyBug) -> impl Fn() -> TallyMutant {
    move || TallyMutant {
        bug,
        inner: MemoryTally::new(),
        first: Mutex::new(None),
        closed: Mutex::new(Vec::new()),
    }
}

impl Tally for TallyMutant {
    fn open(&self) -> Result<TallySession, TallyError> {
        let session = self.inner.open()?;
        let mut first = Mutex::lock(&self.first).expect("not poisoned");
        if first.is_none() {
            *first = Some(session.clone());
        }
        Ok(session)
    }

    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let closed_before = Mutex::lock(&self.closed)
            .expect("not poisoned")
            .contains(&session.id);
        if closed_before && matches!(self.bug, TallyBug::CloseTwiceOk) {
            return Ok(TallyRecord {
                lines: Vec::new(),
                complete: true,
            });
        }
        if matches!(self.bug, TallyBug::IgnoresOpenAtClose) {
            self.inner.end_connections(session);
        }
        let mut record = self.inner.close(session)?;
        Mutex::lock(&self.closed)
            .expect("not poisoned")
            .push(session.id.clone());
        if matches!(self.bug, TallyBug::AlwaysComplete) {
            record.complete = true;
        }
        Ok(record)
    }
}

fn tally_suite(bug: TallyBug) -> Result<(), Violation> {
    contract::tally::run(
        tally_mutant(bug),
        |tally, session, bytes| {
            let target = match tally.bug {
                TallyBug::SharedSocket => Mutex::lock(&tally.first)
                    .expect("not poisoned")
                    .clone()
                    .unwrap_or_else(|| session.clone()),
                _ => session.clone(),
            };
            match tally.bug {
                TallyBug::SharedCounter
                    if tally.inner.held_connections() >= MAX_TALLY_CONNECTIONS =>
                {
                    // Refused by the shared count: a line that cannot be
                    // kept marks the record incomplete.
                    tally.inner.send(&target, b"\xff\n");
                }
                TallyBug::SilentDiscard if tally.inner.held(&target) >= MAX_TALLY_CONNECTIONS => {}
                _ => tally.inner.send(&target, bytes),
            }
        },
        |tally, session| {
            let held = tally.inner.hold(session);
            if matches!(tally.bug, TallyBug::UnboundedConnections) {
                // The hold is never counted.
                tally.inner.end_connections(session);
            }
            held
        },
    )
}

// --------------------------------------------------------- EnvironmentAgent

/// An environment agent whose failures drop their status.
struct StatusDroppingEnvironmentAgent(MemoryEnvironmentAgent);

impl EnvironmentAgent for StatusDroppingEnvironmentAgent {
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure> {
        self.0.propose_environment(request).map_err(without_status)
    }
}

struct StatusDroppingContaminationAgent(MemoryContaminationAgent);

impl ContaminationAgent for StatusDroppingContaminationAgent {
    fn model(&self) -> &str {
        self.0.model()
    }
    fn guess_paths(&self, request: &GuessRequest) -> Result<GuessReport, JobFailure> {
        self.0.guess_paths(request).map_err(without_status)
    }
}

// ------------------------------------------------------------------ Evidence

/// Which `Evidence` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum EvidenceBug {
    /// Blobs are cut at the 64 KiB pipe buffer.
    Truncates,
    /// Every put issues a new reference.
    NoDedup,
    /// The reference is derived from the length only.
    KeyedByLength,
    /// An unknown reference reads as empty.
    UnknownIsEmpty,
    /// A reference is cut to its last `/` component.
    LastComponent,
    /// `get` returns what is on disk without checking it against the
    /// reference.
    SkipsIntegrity,
    /// References come from a counter, as in a store that keeps a checksum
    /// beside each blob instead of naming blobs by their digest.
    CounterReferences,
}

struct EvidenceMutant {
    bug: EvidenceBug,
    inner: MemoryEvidence,
    by_length: Mutex<Vec<(usize, EvidenceRef)>>,
    puts: Mutex<u64>,
    /// What `tamper` wrote.
    on_disk: Mutex<Vec<(EvidenceRef, Vec<u8>)>>,
    /// Counter references and the content-derived ones behind them.
    aliases: Mutex<Vec<(EvidenceRef, EvidenceRef)>>,
}

impl EvidenceMutant {
    fn overwritten(&self, reference: &EvidenceRef) -> Option<Vec<u8>> {
        let on_disk = Mutex::lock(&self.on_disk).expect("not poisoned");
        on_disk
            .iter()
            .rev()
            .find(|(r, _)| r == reference)
            .map(|(_, content)| content.clone())
    }
}

fn evidence_mutant(bug: EvidenceBug) -> impl Fn() -> EvidenceMutant {
    move || EvidenceMutant {
        bug,
        inner: MemoryEvidence::new(),
        by_length: Mutex::new(Vec::new()),
        puts: Mutex::new(0),
        on_disk: Mutex::new(Vec::new()),
        aliases: Mutex::new(Vec::new()),
    }
}

/// The tamper hook of every evidence mutant.
/// The tamper hook of every evidence mutant: it records the overwrite, and
/// every mutant but `SkipsIntegrity` then rejects that reference as
/// `Corrupted`, as `MemoryEvidence` does after re-deriving the reference.
fn tamper_mutant(store: &EvidenceMutant, reference: &EvidenceRef, content: &[u8]) {
    Mutex::lock(&store.on_disk)
        .expect("not poisoned")
        .push((reference.clone(), content.to_vec()));
}

fn evidence_suite(bug: EvidenceBug) -> Result<(), Violation> {
    contract::evidence::run(evidence_mutant(bug), tamper_mutant)
}

impl Evidence for EvidenceMutant {
    fn put(&self, content: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        match self.bug {
            EvidenceBug::Truncates => self.inner.put(&content[..content.len().min(1 << 16)]),
            EvidenceBug::NoDedup => {
                // Salt every put, then strip the salt again on get.
                let mut puts = Mutex::lock(&self.puts).expect("not poisoned");
                *puts += 1;
                let mut salted = puts.to_be_bytes().to_vec();
                salted.extend_from_slice(content);
                self.inner.put(&salted)
            }
            EvidenceBug::KeyedByLength => {
                let mut seen = Mutex::lock(&self.by_length).expect("not poisoned");
                if let Some((_, reference)) = seen.iter().find(|(len, _)| *len == content.len()) {
                    return Ok(reference.clone());
                }
                let reference = self.inner.put(content)?;
                seen.push((content.len(), reference.clone()));
                Ok(reference)
            }
            EvidenceBug::CounterReferences => {
                let inner = self.inner.put(content)?;
                let mut aliases = Mutex::lock(&self.aliases).expect("not poisoned");
                if let Some((alias, _)) = aliases.iter().find(|(_, i)| *i == inner) {
                    return Ok(alias.clone());
                }
                let n = aliases.len() + 1;
                let alias = EvidenceRef::parse(&format!("blob-{n}")).expect("not blank");
                aliases.push((alias.clone(), inner));
                Ok(alias)
            }
            _ => self.inner.put(content),
        }
    }

    fn get(&self, reference: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        match self.bug {
            EvidenceBug::NoDedup => self.inner.get(reference).map(|salted| salted[8..].to_vec()),
            EvidenceBug::UnknownIsEmpty => Ok(self.inner.get(reference).unwrap_or_default()),
            EvidenceBug::LastComponent => {
                let last = reference.as_str().rsplit('/').next().unwrap_or_default();
                match EvidenceRef::parse(last) {
                    Ok(cut) => self.inner.get(&cut),
                    Err(_) => Err(EvidenceError::NotFound),
                }
            }
            _ if self.overwritten(reference).is_some() => {
                match (self.bug, self.overwritten(reference)) {
                    (EvidenceBug::SkipsIntegrity, Some(content)) => Ok(content),
                    _ => Err(EvidenceError::Corrupted),
                }
            }
            EvidenceBug::CounterReferences => {
                let aliases = Mutex::lock(&self.aliases).expect("not poisoned");
                match aliases.iter().find(|(alias, _)| alias == reference) {
                    Some((_, inner)) => self.inner.get(inner),
                    None => Err(EvidenceError::NotFound),
                }
            }
            _ => self.inner.get(reference),
        }
    }
}

// ------------------------------------------------------------- Clock and Ids

/// Goes back by 1 ms once, at reading 500.
struct BackwardsClock {
    inner: StepClock,
    readings: Mutex<u64>,
}

impl Clock for BackwardsClock {
    fn now_ms(&self) -> u64 {
        let mut readings = Mutex::lock(&self.readings).expect("not poisoned");
        *readings += 1;
        let now = self.inner.now_ms();
        if *readings == 500 { now - 1_001 } else { now }
    }
}

/// Issues a blank id once, as its second id.
struct BlankOnceIds {
    inner: SequentialIds,
    issued: Mutex<u64>,
}

impl Ids for BlankOnceIds {
    fn run_id(&self) -> RunId {
        let mut issued = Mutex::lock(&self.issued).expect("not poisoned");
        *issued += 1;
        if *issued == 2 {
            RunId::new(String::from("\u{200B}"))
        } else {
            self.inner.run_id()
        }
    }
}

/// A 16-bit counter: wraps after 65 536 ids.
struct SixteenBitIds {
    next: Mutex<u16>,
}

impl Ids for SixteenBitIds {
    fn run_id(&self) -> RunId {
        let mut next = Mutex::lock(&self.next).expect("not poisoned");
        let n = *next;
        *next = n.wrapping_add(1);
        RunId::new(format!("run-{n}"))
    }
}

// ------------------------------------------------------- Agent, Verifier, Forge

/// Drops the status from the failures of one operation only, so the
/// suite's check of that operation is shown to bite.
struct StatusDroppingAgent(&'static str, MemoryAgent);

impl StatusDroppingAgent {
    fn failure(&self, operation: &str, failure: JobFailure) -> JobFailure {
        if self.0 == operation {
            without_status(failure)
        } else {
            failure
        }
    }
}

impl Agent for StatusDroppingAgent {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        self.1
            .triage(request)
            .map_err(|f| self.failure("triage", f))
    }
    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        let result = self.1.write_reproduction(request);
        result.map_err(|f| self.failure("write_reproduction", f))
    }
    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        let result = self.1.analyze_root_cause(request);
        result.map_err(|f| self.failure("analyze_root_cause", f))
    }
    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        self.1
            .write_fix(request)
            .map_err(|f| self.failure("write_fix", f))
    }
}

fn silent_agent() -> MemoryAgent {
    MemoryAgent::new(AgentScript {
        triage: fails(),
        write_reproduction: fails(),
        analyze_root_cause: fails(),
        write_fix: fails(),
    })
}

/// An agent scripted to end every operation as `end` asks, naming
/// `transcript` where its model ran and `NotRun` where it failed first.
fn ending_agent(end: JobEnd, transcript: &Transcript) -> MemoryAgent {
    fn fail<T>(transcript: Transcript) -> Vec<Response<T>> {
        vec![Response::Fail(ScriptedFailure {
            error_output: String::from("the model stopped"),
            transcript,
            ..silent()
        })]
    }
    let t = || transcript.clone();
    match end {
        JobEnd::Succeeds => MemoryAgent::new(AgentScript {
            triage: vec![Response::Answer(TriageReport {
                verdict: TriageVerdict::Ready,
                cost_micro_usd: 1,
                transcript: t(),
            })],
            write_reproduction: vec![Response::Answer(Written {
                content: b"test".to_vec(),
                cost_micro_usd: 2,
                transcript: t(),
            })],
            analyze_root_cause: vec![Response::Answer(RootCauseReport {
                analysis: b"analysis".to_vec(),
                citations: vec![],
                cost_micro_usd: 3,
                transcript: t(),
            })],
            write_fix: vec![Response::Answer(Written {
                content: b"diff".to_vec(),
                cost_micro_usd: 4,
                transcript: t(),
            })],
        }),
        JobEnd::FailsAfterModel => MemoryAgent::new(AgentScript {
            triage: fail(t()),
            write_reproduction: fail(t()),
            analyze_root_cause: fail(t()),
            write_fix: fail(t()),
        }),
        JobEnd::FailsBeforeModel => MemoryAgent::new(AgentScript {
            triage: fail(Transcript::NotRun),
            write_reproduction: fail(Transcript::NotRun),
            analyze_root_cause: fail(Transcript::NotRun),
            write_fix: fail(Transcript::NotRun),
        }),
    }
}

/// How a transcript mutant lies about one operation's transcript (ADR-069,
/// D4). Each one changes only the end its sub-check sets up: a success, a
/// failure that names a transcript, or one that names none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TranscriptBug {
    /// A success names a reference that was never stored.
    Dangles,
    /// A success names `NotRun`.
    DropsOnSuccess,
    /// A success of an adapter that keeps no transcripts names
    /// `NotStored`.
    NotStoredUnderNoTranscripts,
    /// A failure after the model names `NotRun`: a forgotten
    /// `with_transcript`.
    DropsAfterModel,
    /// A failure after the model, in an adapter that keeps no transcripts,
    /// names `NotRun`.
    NotRunUnderNoTranscripts,
    /// A failure before the model names a stored transcript.
    ClaimsBeforeModel,
}

impl TranscriptBug {
    const ALL: [TranscriptBug; 6] = [
        TranscriptBug::Dangles,
        TranscriptBug::DropsOnSuccess,
        TranscriptBug::NotStoredUnderNoTranscripts,
        TranscriptBug::DropsAfterModel,
        TranscriptBug::NotRunUnderNoTranscripts,
        TranscriptBug::ClaimsBeforeModel,
    ];

    /// The primary mutant of each end: one per sub-check.
    const PRIMARY: [TranscriptBug; 3] = [
        TranscriptBug::Dangles,
        TranscriptBug::DropsAfterModel,
        TranscriptBug::ClaimsBeforeModel,
    ];

    /// The end whose sub-check catches the bug.
    fn end(self) -> &'static str {
        match self {
            TranscriptBug::Dangles
            | TranscriptBug::DropsOnSuccess
            | TranscriptBug::NotStoredUnderNoTranscripts => "succeeds",
            TranscriptBug::DropsAfterModel | TranscriptBug::NotRunUnderNoTranscripts => {
                "after-model"
            }
            TranscriptBug::ClaimsBeforeModel => "before-model",
        }
    }

    /// The suite's `Produces` the bug is shown under.
    fn produces(self) -> Produces {
        match self {
            TranscriptBug::NotStoredUnderNoTranscripts
            | TranscriptBug::NotRunUnderNoTranscripts => Produces::NoTranscripts,
            _ => Produces::Transcripts,
        }
    }
}

/// A `MemoryAgent` whose one operation lies about its transcript as `bug`
/// says; `None` lies nowhere.
struct TranscriptMutant {
    bug: Option<(TranscriptBug, &'static str)>,
    /// A reference that is stored, for [`TranscriptBug::ClaimsBeforeModel`].
    stored: Transcript,
    inner: MemoryAgent,
}

impl TranscriptMutant {
    fn on_success(&self, operation: &str, transcript: Transcript) -> Transcript {
        match self.bug {
            Some((TranscriptBug::Dangles, op)) if op == operation => {
                match EvidenceRef::parse("transcript/never-stored") {
                    Ok(reference) => Transcript::Stored(reference),
                    Err(_) => transcript,
                }
            }
            Some((TranscriptBug::DropsOnSuccess, op)) if op == operation => Transcript::NotRun,
            Some((TranscriptBug::NotStoredUnderNoTranscripts, op)) if op == operation => {
                Transcript::NotStored
            }
            _ => transcript,
        }
    }

    fn on_failure(&self, operation: &str, failure: JobFailure) -> JobFailure {
        let lie = match (self.bug, failure.transcript()) {
            (Some((TranscriptBug::DropsAfterModel, op)), Transcript::Stored(_))
            | (Some((TranscriptBug::NotRunUnderNoTranscripts, op)), Transcript::NotProduced)
                if op == operation =>
            {
                Some(Transcript::NotRun)
            }
            (Some((TranscriptBug::ClaimsBeforeModel, op)), Transcript::NotRun)
                if op == operation =>
            {
                Some(self.stored.clone())
            }
            _ => None,
        };
        match lie {
            Some(transcript) => failure.with_transcript(transcript),
            None => failure,
        }
    }
}

impl Agent for TranscriptMutant {
    fn triage(&self, request: &TriageRequest) -> Result<TriageReport, JobFailure> {
        match self.inner.triage(request) {
            Ok(report) => Ok(TriageReport {
                transcript: self.on_success("triage", report.transcript.clone()),
                ..report
            }),
            Err(failure) => Err(self.on_failure("triage", failure)),
        }
    }
    fn write_reproduction(&self, request: &ReproductionRequest) -> Result<Written, JobFailure> {
        match self.inner.write_reproduction(request) {
            Ok(written) => Ok(Written {
                transcript: self.on_success("write_reproduction", written.transcript.clone()),
                ..written
            }),
            Err(failure) => Err(self.on_failure("write_reproduction", failure)),
        }
    }
    fn analyze_root_cause(
        &self,
        request: &RootCauseRequest,
    ) -> Result<RootCauseReport, JobFailure> {
        match self.inner.analyze_root_cause(request) {
            Ok(report) => Ok(RootCauseReport {
                transcript: self.on_success("analyze_root_cause", report.transcript.clone()),
                ..report
            }),
            Err(failure) => Err(self.on_failure("analyze_root_cause", failure)),
        }
    }
    fn write_fix(&self, request: &FixRequest) -> Result<Written, JobFailure> {
        match self.inner.write_fix(request) {
            Ok(written) => Ok(Written {
                transcript: self.on_success("write_fix", written.transcript.clone()),
                ..written
            }),
            Err(failure) => Err(self.on_failure("write_fix", failure)),
        }
    }
}

/// The Agent suite on a transcript mutant that lies as `bug` says on
/// `operation`, under the bug's `Produces`, with its transcripts in one
/// `MemoryEvidence`.
fn transcript_suite(bug: TranscriptBug, operation: &'static str) -> Result<(), Violation> {
    let evidence = MemoryEvidence::new();
    let stored = evidence
        .put(b"transcript")
        .map(Transcript::Stored)
        .map_err(|e| Violation {
            port: "Agent",
            clause: "transcript-stored",
            detail: format!("mutant fixture: {e}"),
        })?;
    let produces = bug.produces();
    let scripted = match produces {
        Produces::Transcripts => stored.clone(),
        Produces::NoTranscripts => Transcript::NotProduced,
    };
    let mutant = |inner, bug| TranscriptMutant {
        bug,
        stored: stored.clone(),
        inner,
    };
    contract::agent::run(
        || SilentFailure {
            adapter: mutant(silent_agent(), None),
            status: String::from(STATUS),
        },
        produces,
        |end| Transcribed {
            adapter: mutant(ending_agent(end, &scripted), Some((bug, operation))),
            evidence: &evidence,
        },
    )
}

/// The transcript fixture for the silent-failure mutants and the
/// blank-status row: every operation honest, references in `evidence`.
fn honest_transcripts<'e>(
    evidence: &'e MemoryEvidence,
    stored: &Transcript,
    end: JobEnd,
) -> Transcribed<'e, MemoryAgent> {
    Transcribed {
        adapter: ending_agent(end, stored),
        evidence,
    }
}

/// A stored transcript in a fresh `MemoryEvidence`.
fn stored_transcript() -> (MemoryEvidence, Transcript) {
    let evidence = MemoryEvidence::new();
    let stored = match evidence.put(b"transcript") {
        Ok(reference) => Transcript::Stored(reference),
        Err(_) => Transcript::NotStored,
    };
    (evidence, stored)
}

#[derive(Clone, Copy, Debug)]
enum VerifierBug {
    /// Drops the last citation status.
    DropsStatus,
    /// Drops the status from the failures of this operation only.
    DropsFailureStatusOn(&'static str),
}

struct VerifierMutant(VerifierBug, MemoryVerifier);

impl Verifier for VerifierMutant {
    fn check_reproduction(&self, base: &CommitSha, test: &[u8]) -> Result<TestStatus, JobFailure> {
        self.1
            .check_reproduction(base, test)
            .map_err(|f| self.failure("check_reproduction", f))
    }
    fn verify_citations(
        &self,
        base: &CommitSha,
        citations: &[Citation],
    ) -> Result<Vec<CitationStatus>, JobFailure> {
        let mut statuses = self
            .1
            .verify_citations(base, citations)
            .map_err(|f| self.failure("verify_citations", f))?;
        if matches!(self.0, VerifierBug::DropsStatus) {
            statuses.pop();
        }
        Ok(statuses)
    }
    fn verify_fix(
        &self,
        base: &CommitSha,
        diff: &[u8],
        test: &[u8],
    ) -> Result<FixChecks, JobFailure> {
        self.1
            .verify_fix(base, diff, test)
            .map_err(|f| self.failure("verify_fix", f))
    }
}

impl VerifierMutant {
    fn failure(&self, operation: &str, failure: JobFailure) -> JobFailure {
        match self.0 {
            VerifierBug::DropsFailureStatusOn(op) if op == operation => without_status(failure),
            _ => failure,
        }
    }
}

fn verifier_fixtures(
    bug: VerifierBug,
) -> (
    impl Fn() -> contract::verifier::Answering<VerifierMutant>,
    impl Fn() -> SilentFailure<VerifierMutant>,
) {
    let answering = move || {
        let base = CommitSha::parse(BASE).expect("valid SHA");
        let citations = contract::verifier::sample(&base);
        let statuses = vec![CitationStatus::Verified; citations.len()];
        let script = VerifierScript {
            verify_citations: vec![Response::Answer(statuses)],
            ..VerifierScript::default()
        };
        contract::verifier::Answering {
            adapter: VerifierMutant(bug, MemoryVerifier::new(script)),
            base,
            citations,
        }
    };
    let silent = move || SilentFailure {
        adapter: VerifierMutant(
            bug,
            MemoryVerifier::new(VerifierScript {
                check_reproduction: vec![Response::Fail(silent())],
                verify_citations: vec![Response::Fail(silent())],
                verify_fix: vec![Response::Fail(silent())],
            }),
        ),
        status: String::from(STATUS),
    };
    (answering, silent)
}

#[derive(Clone, Copy, Debug)]
enum ForgeBug {
    /// Every call returns the same reference.
    SameReference,
    /// Says the target branch contains every commit.
    ContainsEverything,
    /// Drops the status from the failures of this operation only.
    DropsFailureStatusOn(&'static str),
}

struct ForgeMutant(ForgeBug, MemoryForge);

impl ForgeMutant {
    fn answer(
        &self,
        operation: &str,
        result: Result<ForgeRef, JobFailure>,
    ) -> Result<ForgeRef, JobFailure> {
        match self.0 {
            ForgeBug::SameReference => {
                result.map(|_| ForgeRef::parse("pull-1").expect("not blank"))
            }
            ForgeBug::DropsFailureStatusOn(op) if op == operation => result.map_err(without_status),
            ForgeBug::DropsFailureStatusOn(_) | ForgeBug::ContainsEverything => result,
        }
    }
}

impl Forge for ForgeMutant {
    fn post_questions(
        &self,
        ticket: &Ticket,
        questions: &[String],
    ) -> Result<ForgeRef, JobFailure> {
        self.answer("post_questions", self.1.post_questions(ticket, questions))
    }
    fn open_pull_request(&self, request: &PullRequest) -> Result<ForgeRef, JobFailure> {
        self.answer("open_pull_request", self.1.open_pull_request(request))
    }
    fn contains_base(&self, base: &CommitSha) -> Result<bool, JobFailure> {
        let result = self.1.contains_base(base);
        match self.0 {
            ForgeBug::ContainsEverything => result.map(|_| true),
            ForgeBug::DropsFailureStatusOn("contains_base") => result.map_err(without_status),
            _ => result,
        }
    }
}

/// The forge of the suite's working fixtures: its target branch lacks the
/// suite's commit off it.
fn working_forge() -> MemoryForge {
    MemoryForge::scripted(ForgeScript {
        outside: vec![contract::forge::sample_bases().outside],
        ..ForgeScript::default()
    })
}

fn silent_forge() -> MemoryForge {
    MemoryForge::scripted(ForgeScript {
        post_questions: vec![Response::Fail(silent())],
        open_pull_request: vec![Response::Fail(silent())],
        contains_base: vec![Response::Fail(silent())],
        outside: Vec::new(),
    })
}

// ------------------------------------------------------------------ Sandbox

/// Which `Sandbox` clause the mutant breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SandboxBug {
    /// Every `create` returns the first handle it issued.
    SameId,
    /// `copy_out` drops the last byte.
    Truncates,
    /// A file never written reads as empty.
    MissingIsEmpty,
    /// `copy_out` falls back to the other sandboxes' workspaces.
    SharedWorkspace,
    /// Every command reports `Code(0)`.
    ReportsSuccess,
    /// `destroy` does nothing.
    DestroyIgnored,
    /// A command in a container the pod does not have runs in the first.
    IgnoresContainer,
    /// `create` replaces the pod limits with generous ones, as an adapter
    /// that never calls `PodLimits::check` would run them.
    UncheckedLimits,
    /// `export` returns an empty workspace.
    ExportEmpty,
    /// `export` returns the workspace the sandbox was created from.
    ExportStale,
    /// `copy_out` follows a symlink at the path or at a parent.
    FollowsLinks,
    /// A verify spec with brokers is created as an agent sandbox.
    VerifyKeepsBrokers,
    /// Every sandbox is created as a prepare sandbox, after the core check
    /// of its own phase, so any of them can be sealed.
    SealsAnyPhase,
    /// `create` drops the dependencies.
    DependencyNotMounted,
    /// Every `seal` returns the first layer handle it issued.
    ReusesLayer,
    /// `release` reports success and keeps the layer.
    ReleaseIgnored,
    /// `release` of a layer a live sandbox mounts reports success.
    ReleasesInUse,
    /// Output past the cap is cut and returned as whole.
    TruncatesOutput,
    /// `start` checks the handle and the container, and runs nothing.
    StartIgnored,
    /// A seal copies the file behind a symlink at or above the sealed
    /// file into the layer.
    SealFollowsLinks,
    /// A write beneath a mount reaches the layer, so every sandbox that
    /// mounts it reads the write.
    LayerWritable,
    /// `export` walks into the dependency mounts.
    ExportsMounts,
    /// Regression (review run 1 of #147): a command in a container the pod
    /// has runs in the first.
    KnownInFirst,
    /// Regression (review run 1 of #147): only the limits, the user and
    /// the verify brokers are checked, as an adapter that calls
    /// `PodLimits::check` instead of `SandboxSpec::check` would.
    LimitsOnly,
    /// Regression (review run 1 of #147): `copy_out` follows a symlink with
    /// a relative target.
    FollowsRelativeLinks,
    /// Regression (review run 1 of #147): a layer is a live view of the
    /// sandbox it was sealed from.
    LayerFollowsSource,
    /// Regression (review run 1 of #147): destroying a sandbox drops the
    /// layers sealed from it.
    LayerDiesWithSource,
    /// Overlapping dependencies are not refused: only the last is mounted,
    /// over the others.
    IgnoresOverlap,
    /// Regression (review run 1 of #147): every live layer is mounted in
    /// every sandbox.
    MountsAll,
    /// Regression (review run 2 of #147): a seal follows a symlink with a
    /// relative target, which resolves on the host as it does inside.
    SealFollowsRelativeLinks,
    /// Regression (review run 2 of #147): the error output is not capped:
    /// it is cut and returned as whole.
    ErrorOutputUncapped,
    /// Every command is reported as held back by the pod's CPU limit, so
    /// a caller charges every timed-out command of its own to the
    /// workload (ADR-087, D6).
    ThrottlesAll,
    /// An exec's failure is the host's whatever it was: a command over
    /// its own output cap is not told from a sandbox that failed
    /// (ADR-087).
    ExecFailureIsHost,
    /// A seal's refusal is the workload's whatever it was: a seal no
    /// workload asked for is charged to one (ADR-087).
    SealRefusalIsWorkload,
    /// A command runs as long as it likes.
    IgnoresWallLimit,
    /// Regression: the wall limit's kill is reported as the signal it was.
    WallIsSignal,
    /// Regression: every command is cut off at one wall limit of the
    /// adapter's own, not at its `wall_ms`.
    FixedWallLimit,
    /// A command's refusals are dropped.
    DropsRefusals,
    /// Regression: one record per sandbox, so a command's result carries
    /// the refusals of every command before it.
    CarriesRefusalsOver,
    /// Regression: the counts run on over the sandbox's life, so a command
    /// refused again reports the earlier calls too.
    CountsRunOn,
    /// A service's refusals are dropped.
    DropsServiceRefusals,
    /// Regression: a read of the service records empties them.
    DrainsServiceRefusals,
    /// Regression: all services share one record, under the first one's
    /// name.
    MergesServices,
    /// Regression: what a command was refused is a record among the
    /// services'.
    CommandsAreServices,
    /// Regression: a service's refusals come back with every later
    /// command's result.
    ServicesInResults,
    /// Regression: every service's record names the first container.
    ServicesOfTheFirst,
    /// Regression (review run 1 of #160): one record per container, which
    /// its services share.
    OneRecordPerContainer,
    /// Regression (review run 1 of #160): one record per program of a
    /// container, which its services share.
    OneRecordPerProgram,
    /// Regression (review run 1 of #160): a service's record is taken at its
    /// first read and stays as it was.
    FreezesServiceRecords,
    /// Regression (review run 1 of #160): only the commands of the first
    /// container report refusals.
    RefusalsOfTheFirstOnly,
    /// Regression (review run 1 of #160): only the services of the first
    /// container have refusals in their records.
    ServiceRefusalsOfTheFirstOnly,
    /// Regression (review run 1 of #160): a command the wall limit cut off
    /// reports no refusals.
    DropsTimedOutRefusals,
    /// Regression (review run 1 of #160): every kind is counted once.
    CountsOne,
    /// Regression (review run 1 of #160): only the first kind is reported.
    FirstKindOnly,
    /// Regression: every kind is counted once in a service's record.
    ServiceCountsOne,
    /// Regression: a service's record holds its first kind only.
    ServiceFirstKindOnly,
    /// Regression (review run 1 of #160): a record is always complete.
    AlwaysComplete,
    /// Regression: an incomplete record is returned empty.
    DropsIncompleteEntries,
    /// Regression: a sandbox that failed for an incomplete record does not
    /// give it.
    ForgetsServicesOnceFailed,
    /// Regression (review run 2 of #160): a command's kinds are sorted.
    SortsKinds,
    /// Regression (review run 2 of #160): a service's kinds are sorted.
    ServiceSortsKinds,
    /// Regression: a command's kinds are sorted by how often they were seen,
    /// the most frequent first.
    SortsKindsByCount,
    /// Regression (review run 2 of #160): a command that ends with a code
    /// other than 0 reports no refusals.
    DropsOfFailed,
    /// Regression (review run 2 of #160): a command that ends by a signal
    /// reports no refusals.
    DropsOfSignalled,
    /// Regression: a command that ends with code 0 reports no refusals.
    DropsOfZero,
    /// Regression (review run 2 of #160): the record of a command the wall
    /// limit cut off goes to the next one.
    HandsKilledRecordOn,
    /// Regression (review run 2 of #160): a start that failed has a record.
    ListsFailedStarts,
    /// Regression (review run 3 of #160): a start that failed at its
    /// program, in a container the pod has, has a record.
    ListsUnexecutedStarts,
    /// Regression (review run 2 of #160): a command's counts stop at 2.
    CapsCounts,
    /// Regression (review run 2 of #160): a service's counts stop at 2.
    ServiceCapsCounts,
    /// Regression (review run 2 of #160): a command reports refusals in a
    /// verify sandbox only.
    RefusalsInVerifyOnly,
    /// Regression (review run 2 of #160): service records hold refusals in a
    /// verify sandbox only.
    ServiceRefusalsInVerifyOnly,
    /// Regression: a command reports no refusals in a prepare sandbox.
    NoRefusalsInPrepare,
    /// Regression (review run 2 of #160): the record of a service that ended
    /// is gone.
    ForgetsEndedServices,
    /// Regression: the record of a service that ended is incomplete.
    EndedIsIncomplete,
    /// Regression (review run 3 of #160): the refusals of a command next to
    /// a running service are added to the service's record.
    CommandsReachServices,
    /// Regression (review run 3 of #160): a command next to a running
    /// service reports no refusals.
    LosesRefusalsNextToServices,
    /// Regression (review run 3 of #160): the command that makes a service
    /// be refused again reports the service's refusals.
    AgainCarriesServices,
    /// Regression (review run 3 of #160): the command that waits for a
    /// service reports the service's refusals.
    SettledCarriesServices,
    /// Regression (review run 3 of #160): a command that timed out empties
    /// the service records.
    TimeoutClearsServices,
    /// Regression: one list of service records for all sandboxes.
    SharedServiceRecords,
    /// Regression: the service records of a destroyed sandbox are empty
    /// instead of unknown.
    DestroyedHasNoServices,
    /// Regression (m15, review run 3 of #147): dependency paths are
    /// compared for equality only, so nested ones are mounted.
    EqualPathsOnly,
    /// Regression: only the first path of each layer is compared with the
    /// other layers'.
    OverlapsFirstPathsOnly,
    /// Regression (review run 1 of #160): only the first path of a layer is
    /// compared with the paths of those before it.
    OverlapsFirstOfLater,
    /// Regression (review run 1 of #160): only neighbouring layers are
    /// compared.
    OverlapsNeighboursOnly,
    /// Regression (review run 2 of #160): the layers are compared with the
    /// first one only.
    OverlapsWithFirstOnly,
    /// Regression (review run 2 of #160): the layers are compared with the
    /// last one only.
    OverlapsWithLastOnly,
    /// Regression (review run 2 of #160): the second paths of two layers are
    /// not compared with each other.
    MissesSecondPaths,
    /// Regression: any two dependencies are refused.
    RefusesAnyPair,
    /// Regression: dependency paths are compared as text, so a sibling with
    /// a shared prefix overlaps.
    PrefixOverlaps,
    /// A dependency is mounted over the workspace's files (m14, review run 3
    /// of #147).
    HidesWorkspaceFiles,
    /// Regression: only a file that the layer holds too is seen as hidden.
    SeesCollisionsOnly,
    /// Regression: only the first dependency is compared with the
    /// workspace's files.
    SeesFirstMountOnly,
    /// Regression: only the first path of each layer is compared with the
    /// workspace's files.
    SeesFirstPathsOnly,
    /// Regression: a file at the dependency's path is mounted over.
    HidesFileAtMount,
    /// Regression: a file at a parent of the dependency's path is mounted
    /// over.
    HidesFileAtParent,
    /// Regression: no layer is mounted over a workspace that holds files.
    RefusesTrackedWorkspaces,
    /// `export_with_skipped` lists nothing (ADR-089).
    SkippedNone,
    /// Every listed node is an empty directory.
    SkippedAllAsDirectory,
    /// The listing is in the byte order of its paths, not tree order.
    SkippedByteOrder,
    /// A directory that holds only listed nodes is listed too.
    SkippedFilledDirectory,
    /// The dependency mount points are listed as empty directories.
    SkippedMountPoint,
    /// The workspace beside the listing drops the export's last entry.
    SkippedWorkspaceDiffers,
}

/// Limits with room for anything the suite builds.
fn generous() -> PodLimits {
    PodLimits {
        memory_bytes: 1 << 40,
        processes: 1 << 20,
        cpu_millis: 1_000,
        workspace_bytes: 1 << 30,
        workspace_inodes: 1 << 30,
        tmp_bytes: 1 << 30,
        shm_bytes: 1 << 30,
    }
}

/// The fixture's names the layer mutants act on: the program that writes
/// over the sealed file, what it writes, and where `read` copies to.
const OVERWRITE: &str = "overwrite";
const OVERWRITTEN: &[u8] = b"overwritten";
const COPIED: &str = "copied.txt";
/// The sealed file, as an absolute path in the first container.
const SEALED_FILE: &str = "/workspace/out/sub/result.txt";
/// The fixture's service that ends, and the command that ends it.
const ENDING: &str = "serve-ending";
const END: &str = "end";
/// The fixture's command that waits for a service's call, and the one that
/// makes a service be refused again.
const SETTLED: &str = "settled";
const AGAIN: &str = "again";
/// The fixture-only program `SealFollowsLinks` runs before a seal: it
/// copies the planted file over the link, as a copier that follows links
/// would read it.
const FOLLOW: &str = "mutant-follow";
/// The same for `SealFollowsRelativeLinks`: it copies the sentinel the
/// relative link points to over the link.
const FOLLOW_RELATIVE: &str = "mutant-follow-relative";

struct SandboxMutant {
    bug: SandboxBug,
    inner: MemorySandbox,
    issued: Mutex<Vec<SandboxId>>,
    /// The spec of every live handle, as the inner sandbox got it.
    specs: Mutex<Vec<(SandboxId, SandboxSpec)>>,
    /// Every layer sealed, in order.
    layers: Mutex<Vec<LayerRef>>,
    /// The live layers and the sandbox each was sealed from.
    sealed_from: Mutex<Vec<(LayerRef, SandboxId)>>,
    /// What a layer the mutant let a write into now holds at the sealed
    /// file.
    overrides: Mutex<Vec<(LayerRef, Vec<u8>)>>,
    /// The paths of every layer sealed.
    layer_paths: Mutex<Vec<(LayerRef, Vec<TreePath>)>>,
    /// Every refusal of a command so far, by sandbox.
    refused: Mutex<Vec<(SandboxId, Refusal)>>,
    /// The service records that were read already, or that the mutant
    /// forgot, by sandbox.
    drained: Mutex<Vec<SandboxId>>,
    /// The records of commands the wall limit cut off, for the next one.
    killed: Mutex<Vec<(SandboxId, Vec<Refusal>)>>,
    /// The refusals of commands that ran next to a service.
    next_to_services: Mutex<Vec<(SandboxId, Refusal)>>,
    /// The starts that failed.
    failed_starts: Mutex<Vec<(SandboxId, SandboxCommand)>>,
    /// The service records as they were first read, by sandbox and place.
    frozen: Mutex<Vec<(SandboxId, usize, Refusals)>>,
}

impl SandboxMutant {
    fn spec_of(&self, id: &SandboxId) -> Option<SandboxSpec> {
        let specs = Mutex::lock(&self.specs).expect("not poisoned");
        specs.iter().find(|(i, _)| i == id).map(|(_, s)| s.clone())
    }

    /// `path` read through the symlinks the inner sandbox holds, as an
    /// adapter that opens it with symlinks followed would: absolute
    /// targets, or with `relative` the targets relative to the link's
    /// directory in the workspace.
    fn follow(&self, id: &SandboxId, path: &RelativePath, relative: bool) -> Option<Vec<u8>> {
        let components: Vec<&str> = path.as_str().split('/').collect();
        for k in 1..=components.len() {
            let prefix = components[..k].join("/");
            if let Some(Write::Symlink(target)) =
                self.inner.entry(id, &format!("{WORKSPACE}/{prefix}"))
            {
                let target = String::from_utf8(target).ok()?;
                if target.starts_with('/') == relative {
                    return None;
                }
                let mut resolved: Vec<&str> = if relative {
                    components[..k - 1].to_vec()
                } else {
                    vec![]
                };
                for part in target.split('/').chain(components[k..].iter().copied()) {
                    match part {
                        "" | "." => {}
                        ".." => {
                            resolved.pop();
                        }
                        part => resolved.push(part),
                    }
                }
                let joined = resolved.join("/");
                let resolved = if relative {
                    format!("{WORKSPACE}/{joined}")
                } else {
                    format!("/{joined}")
                };
                return match self.inner.entry(id, &resolved) {
                    Some(Write::File(content)) => Some(content),
                    _ => None,
                };
            }
        }
        None
    }

    /// The command in the first container, when it names another
    /// container of the pod.
    fn in_first(&self, id: &SandboxId, command: &SandboxCommand) -> SandboxCommand {
        let mut command = command.clone();
        if let Some(spec) = self.spec_of(id)
            && spec.containers.iter().any(|c| c.name == command.container)
        {
            command.container = spec.containers[0].name.clone();
        }
        command
    }

    /// Adds the refusals of `id`'s services to a command's.
    fn add_services(&self, id: &SandboxId, refusals: &mut Refusals) {
        let services = self.inner.service_refusals(id).unwrap_or_default();
        refusals
            .entries
            .extend(services.into_iter().flat_map(|s| s.refusals.entries));
    }

    /// What the mutant makes of the refusals of a command in `id`.
    fn change_refusals(&self, id: &SandboxId, refusals: &mut Refusals) {
        let mut refused = Mutex::lock(&self.refused).expect("not poisoned");
        refused.extend(refusals.entries.iter().map(|r| (id.clone(), r.clone())));
        let before = || {
            refused
                .iter()
                .filter(|(i, _)| i == id)
                .map(|(_, r)| r.clone())
        };
        match self.bug {
            SandboxBug::DropsRefusals => refusals.entries.clear(),
            SandboxBug::CarriesRefusalsOver => {
                let mut entries: Vec<Refusal> = Vec::new();
                for refusal in before() {
                    if !entries.contains(&refusal) {
                        entries.push(refusal);
                    }
                }
                refusals.entries = entries;
            }
            SandboxBug::CountsRunOn => {
                for entry in &mut refusals.entries {
                    entry.count = before()
                        .filter(|r| r.row == entry.row && r.arguments == entry.arguments)
                        .map(|r| r.count)
                        .sum();
                }
            }
            SandboxBug::ServicesInResults => self.add_services(id, refusals),
            _ => {}
        }
    }

    /// The paths `layer` was sealed from.
    fn paths_of(&self, layer: &LayerRef) -> Vec<TreePath> {
        let paths = Mutex::lock(&self.layer_paths).expect("not poisoned");
        paths
            .iter()
            .find(|(l, _)| l == layer)
            .map(|(_, paths)| paths.clone())
            .unwrap_or_default()
    }

    /// The first path of each of `spec`'s layers, in order.
    fn first_paths(&self, spec: &SandboxSpec) -> Vec<TreePath> {
        spec.dependencies
            .iter()
            .filter_map(|layer| self.paths_of(layer).into_iter().next())
            .collect()
    }

    /// The dependency paths of `spec`.
    fn mounts(&self, spec: &SandboxSpec) -> Vec<TreePath> {
        let paths = Mutex::lock(&self.layer_paths).expect("not poisoned");
        paths
            .iter()
            .filter(|(layer, _)| spec.dependencies.contains(layer))
            .flat_map(|(_, paths)| paths.iter().cloned())
            .collect()
    }

    /// `spec` without the files of its workspace that `hidden` names for one
    /// of its mounts: what an adapter that mounts over them shows.
    fn hiding(
        &self,
        spec: &SandboxSpec,
        hidden: impl Fn(&TreePath, &TreePath) -> bool,
    ) -> SandboxSpec {
        let mounts = self.mounts(spec);
        let mut tree = unpack_tree(spec.workspace.as_bytes()).unwrap_or_default();
        tree.retain(|file, _| !mounts.iter().any(|mount| hidden(file, mount)));
        SandboxSpec {
            workspace: WorkspaceBytes::new(pack_tree(&tree)),
            ..spec.clone()
        }
    }

    /// The phase of a live sandbox.
    fn phase_of(&self, id: &SandboxId) -> Option<Phase> {
        self.spec_of(id).map(|spec| spec.phase)
    }

    /// Records that a write reached `layer`.
    fn poison(&self, layer: &LayerRef) {
        Mutex::lock(&self.overrides)
            .expect("not poisoned")
            .push((layer.clone(), OVERWRITTEN.to_vec()));
    }

    /// What the sealed file of a layer `id` mounts now holds, when a write
    /// reached that layer.
    fn poisoned(&self, id: &SandboxId) -> Option<Vec<u8>> {
        let spec = self.spec_of(id)?;
        let overrides = Mutex::lock(&self.overrides).expect("not poisoned");
        overrides
            .iter()
            .find(|(layer, _)| spec.dependencies.contains(layer))
            .map(|(_, content)| content.clone())
    }
}

impl Sandbox for SandboxMutant {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        let mut given = spec.clone();
        match self.bug {
            SandboxBug::UncheckedLimits => given.limits = generous(),
            SandboxBug::VerifyKeepsBrokers
                if spec.phase == Phase::Verify && !spec.brokers.is_empty() =>
            {
                given.phase = Phase::Agent;
            }
            SandboxBug::SealsAnyPhase => {
                spec.check().map_err(|problem| SandboxError::Failed {
                    detail: format!("{problem}"),
                    origin: problem.origin(),
                })?;
                given.phase = Phase::Prepare;
            }
            SandboxBug::DependencyNotMounted => given.dependencies.clear(),
            SandboxBug::LimitsOnly => {
                // Only the limits, the user and the verify brokers are
                // checked; the rest of the spec is made to pass.
                spec.limits
                    .check(spec.containers.len())
                    .map_err(|problem| SandboxError::Failed {
                        detail: format!("{problem}"),
                        origin: boneli_app::FaultOrigin::Workload,
                    })?;
                let mut names = Vec::new();
                given.containers.retain(|c| {
                    let fresh = !names.contains(&c.name);
                    names.push(c.name.clone());
                    fresh
                });
                let mut brokers = Vec::new();
                given.brokers.retain(|b| {
                    let fresh = !brokers.contains(&b.name);
                    brokers.push(b.name.clone());
                    fresh
                });
                for broker in &mut given.brokers {
                    broker.socket = format!("/{}", broker.socket.replace('\u{0}', ""));
                }
            }
            SandboxBug::IgnoresOverlap if given.dependencies.len() > 1 => {
                given.dependencies.drain(..given.dependencies.len() - 1);
            }
            // Nested, not equal: only the last is mounted, over the other.
            SandboxBug::EqualPathsOnly => {
                let mounts = self.mounts(&given);
                let nested = mounts
                    .iter()
                    .any(|a| mounts.iter().any(|b| tree_beneath(a, b)));
                let equal = given.dependencies.iter().enumerate().any(|(k, a)| {
                    given.dependencies[k + 1..]
                        .iter()
                        .any(|b| a == b || self.paths_of(a) == self.paths_of(b))
                });
                if nested && !equal {
                    given.dependencies.drain(..given.dependencies.len() - 1);
                }
            }
            SandboxBug::OverlapsFirstPathsOnly
            | SandboxBug::OverlapsFirstOfLater
            | SandboxBug::OverlapsNeighboursOnly
            | SandboxBug::OverlapsWithFirstOnly
            | SandboxBug::OverlapsWithLastOnly
            | SandboxBug::MissesSecondPaths => {
                let related =
                    |a: &TreePath, b: &TreePath| a == b || tree_beneath(a, b) || tree_beneath(b, a);
                let layers: Vec<Vec<TreePath>> = given
                    .dependencies
                    .iter()
                    .map(|layer| self.paths_of(layer))
                    .collect();
                // Whether two layers overlap, as far as the mutant looks.
                let overlap = |seen: &dyn Fn(usize, usize) -> (usize, usize)| {
                    (0..layers.len()).any(|k| {
                        (k + 1..layers.len()).any(|l| {
                            let (of_earlier, of_later) = seen(k, l);
                            layers[k]
                                .iter()
                                .take(of_earlier)
                                .any(|a| layers[l].iter().take(of_later).any(|b| related(a, b)))
                        })
                    })
                };
                let all = usize::MAX;
                let last = layers.len().saturating_sub(1);
                let sees = match self.bug {
                    SandboxBug::OverlapsWithFirstOnly => {
                        overlap(&|k, _| if k == 0 { (all, all) } else { (0, 0) })
                    }
                    SandboxBug::OverlapsWithLastOnly => {
                        overlap(&|_, l| if l == last { (all, all) } else { (0, 0) })
                    }
                    SandboxBug::MissesSecondPaths => {
                        overlap(&|_, _| (all, 1)) || overlap(&|_, _| (1, all))
                    }
                    SandboxBug::OverlapsFirstPathsOnly => overlap(&|_, _| (1, 1)),
                    SandboxBug::OverlapsFirstOfLater => overlap(&|_, _| (all, 1)),
                    _ => overlap(&|k, l| if l == k + 1 { (all, all) } else { (0, 0) }),
                };
                if overlap(&|_, _| (all, all)) && !sees {
                    given.dependencies.drain(..given.dependencies.len() - 1);
                }
            }
            SandboxBug::RefusesAnyPair if given.dependencies.len() > 1 => {
                return Err(SandboxError::Failed {
                    detail: String::from("two dependencies"),
                    origin: boneli_app::FaultOrigin::Host,
                });
            }
            SandboxBug::PrefixOverlaps => {
                let mounts = self.mounts(&given);
                if mounts.iter().enumerate().any(|(k, a)| {
                    mounts[k + 1..].iter().any(|b| {
                        a.as_bytes().starts_with(b.as_bytes())
                            || b.as_bytes().starts_with(a.as_bytes())
                    })
                }) {
                    return Err(SandboxError::Failed {
                        detail: String::from("the dependency paths overlap"),
                        origin: boneli_app::FaultOrigin::Workload,
                    });
                }
            }
            SandboxBug::HidesWorkspaceFiles => {
                given = self.hiding(&given, |file, mount| {
                    file == mount || tree_beneath(file, mount) || tree_beneath(mount, file)
                });
            }
            SandboxBug::SeesCollisionsOnly => {
                let sealed = tpath(&SEALED_FILE.as_bytes()[WORKSPACE.len() + 1..]);
                given = self.hiding(&given, |file, mount| {
                    tree_beneath(file, mount) && *file != sealed
                });
            }
            SandboxBug::SeesFirstMountOnly | SandboxBug::SeesFirstPathsOnly => {
                let mut seen = self.first_paths(&given);
                if self.bug == SandboxBug::SeesFirstMountOnly {
                    seen.truncate(1);
                }
                given = self.hiding(&given, |file, mount| {
                    tree_beneath(file, mount) && !seen.contains(mount)
                });
            }
            SandboxBug::HidesFileAtMount => {
                given = self.hiding(&given, |file, mount| file == mount);
            }
            SandboxBug::HidesFileAtParent => {
                given = self.hiding(&given, |file, mount| tree_beneath(mount, file));
            }
            SandboxBug::RefusesTrackedWorkspaces
                if !given.dependencies.is_empty() && !given.workspace.is_empty() =>
            {
                return Err(SandboxError::Failed {
                    detail: String::from("a dependency over a workspace with files"),
                    origin: boneli_app::FaultOrigin::Host,
                });
            }
            SandboxBug::MountsAll => {
                let live = Mutex::lock(&self.sealed_from)
                    .expect("not poisoned")
                    .clone();
                for (layer, _) in live {
                    if !given.dependencies.contains(&layer) {
                        given.dependencies.push(layer);
                    }
                }
            }
            _ => {}
        }
        let id = self.inner.create(&given)?;
        Mutex::lock(&self.specs)
            .expect("not poisoned")
            .push((id.clone(), given));
        let mut issued = Mutex::lock(&self.issued).expect("not poisoned");
        issued.push(id.clone());
        match self.bug {
            SandboxBug::SameId => Ok(issued[0].clone()),
            _ => Ok(id),
        }
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &SandboxCommand,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        if self.bug == SandboxBug::ExecFailureIsHost {
            return self.inner.exec(id, command, limits).map_err(|e| match e {
                SandboxError::Failed { detail, .. } => SandboxError::Failed {
                    detail,
                    origin: boneli_app::FaultOrigin::Host,
                },
                other => other,
            });
        }
        let mut command = command.clone();
        if self.bug == SandboxBug::IgnoresContainer
            && let Some(spec) = self.spec_of(id)
            && spec.containers.iter().all(|c| c.name != command.container)
        {
            command.container = spec.containers[0].name.clone();
        }
        if self.bug == SandboxBug::KnownInFirst {
            command = self.in_first(id, &command);
        }
        let mut result = if self.bug == SandboxBug::ErrorOutputUncapped {
            let unbounded = Limits {
                output_bytes: u64::MAX,
                ..*limits
            };
            let mut result = self.inner.exec(id, &command, &unbounded)?;
            if u64::try_from(result.stdout.len()).map_or(true, |n| n > limits.output_bytes) {
                return Err(SandboxError::Failed {
                    detail: String::from("the standard output passed output_bytes"),
                    origin: boneli_app::FaultOrigin::Workload,
                });
            }
            result
                .stderr
                .truncate(usize::try_from(limits.output_bytes).unwrap_or(usize::MAX));
            result
        } else if self.bug == SandboxBug::TruncatesOutput {
            let unbounded = Limits {
                output_bytes: u64::MAX,
                ..*limits
            };
            let mut result = self.inner.exec(id, &command, &unbounded)?;
            let cap = usize::try_from(limits.output_bytes).unwrap_or(usize::MAX);
            result.stdout.truncate(cap);
            result.stderr.truncate(cap);
            result
        } else if matches!(
            self.bug,
            SandboxBug::IgnoresWallLimit | SandboxBug::FixedWallLimit
        ) {
            let wall_ms = match self.bug {
                // More than the fixture's other commands take, less than
                // the hanging one.
                SandboxBug::FixedWallLimit => 100,
                _ => u64::MAX,
            };
            self.inner
                .exec(id, &command, &Limits { wall_ms, ..*limits })?
        } else {
            let got = self.inner.exec(id, &command, limits);
            if command.program == END {
                Mutex::lock(&self.drained)
                    .expect("not poisoned")
                    .push(id.clone());
            }
            if self.bug == SandboxBug::ForgetsServicesOnceFailed
                && matches!(got, Err(SandboxError::Failed { .. }))
            {
                Mutex::lock(&self.drained)
                    .expect("not poisoned")
                    .push(id.clone());
            }
            got?
        };
        if matches!(self.bug, SandboxBug::ReportsSuccess) {
            result.status = ExitStatus::Code(0);
        }
        if self.bug == SandboxBug::ThrottlesAll {
            result.throttled = true;
        }
        if self.bug == SandboxBug::WallIsSignal && result.status == ExitStatus::TimedOut {
            result.status = ExitStatus::Signal(9);
        }
        self.change_refusals(id, &mut result.refusals);
        match self.bug {
            SandboxBug::RefusalsOfTheFirstOnly if command.container != app() => {
                result.refusals.entries.clear();
            }
            SandboxBug::DropsTimedOutRefusals if result.status == ExitStatus::TimedOut => {
                result.refusals.entries.clear();
            }
            SandboxBug::CommandsReachServices | SandboxBug::LosesRefusalsNextToServices
                if !self
                    .inner
                    .service_refusals(id)
                    .unwrap_or_default()
                    .is_empty() =>
            {
                let entries = result.refusals.entries.clone();
                if self.bug == SandboxBug::LosesRefusalsNextToServices {
                    result.refusals.entries.clear();
                }
                Mutex::lock(&self.next_to_services)
                    .expect("not poisoned")
                    .extend(entries.into_iter().map(|r| (id.clone(), r)));
            }
            SandboxBug::AgainCarriesServices if command.program == AGAIN => {
                self.add_services(id, &mut result.refusals);
            }
            SandboxBug::SettledCarriesServices if command.program == SETTLED => {
                self.add_services(id, &mut result.refusals);
            }
            SandboxBug::TimeoutClearsServices if result.status == ExitStatus::TimedOut => {
                Mutex::lock(&self.drained)
                    .expect("not poisoned")
                    .push(id.clone());
            }
            SandboxBug::CountsOne => count_once(&mut result.refusals),
            SandboxBug::CapsCounts => cap_counts(&mut result.refusals),
            SandboxBug::SortsKinds => sort_kinds(&mut result.refusals),
            SandboxBug::SortsKindsByCount => result
                .refusals
                .entries
                .sort_by_key(|entry| std::cmp::Reverse(entry.count)),
            SandboxBug::DropsOfFailed if matches!(result.status, ExitStatus::Code(code) if code != 0) =>
            {
                result.refusals.entries.clear();
            }
            SandboxBug::DropsOfSignalled if matches!(result.status, ExitStatus::Signal(_)) => {
                result.refusals.entries.clear();
            }
            SandboxBug::DropsOfZero if result.status == ExitStatus::Code(0) => {
                result.refusals.entries.clear();
            }
            SandboxBug::RefusalsInVerifyOnly if self.phase_of(id) != Some(Phase::Verify) => {
                result.refusals.entries.clear();
            }
            SandboxBug::NoRefusalsInPrepare if self.phase_of(id) == Some(Phase::Prepare) => {
                result.refusals.entries.clear();
            }
            SandboxBug::HandsKilledRecordOn => {
                let mut killed = Mutex::lock(&self.killed).expect("not poisoned");
                let before = killed
                    .iter()
                    .position(|(i, _)| i == id)
                    .map(|k| killed.remove(k).1);
                if result.status == ExitStatus::TimedOut {
                    killed.push((id.clone(), result.refusals.entries.clone()));
                }
                result.refusals.entries.extend(before.unwrap_or_default());
            }
            SandboxBug::FirstKindOnly => result.refusals.entries.truncate(1),
            _ => {}
        }
        if command.program == OVERWRITE {
            match self.bug {
                SandboxBug::LayerWritable => {
                    for layer in self.spec_of(id).map(|s| s.dependencies).unwrap_or_default() {
                        self.poison(&layer);
                    }
                }
                SandboxBug::LayerFollowsSource => {
                    let sealed = Mutex::lock(&self.sealed_from)
                        .expect("not poisoned")
                        .clone();
                    for (layer, _) in sealed.iter().filter(|(_, source)| source == id) {
                        self.poison(layer);
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }

    fn start(&self, id: &SandboxId, command: &SandboxCommand) -> Result<(), SandboxError> {
        match self.bug {
            SandboxBug::KnownInFirst => self.inner.start(id, &self.in_first(id, command)),
            SandboxBug::StartIgnored => match self.spec_of(id) {
                None => Err(SandboxError::UnknownSandbox),
                Some(spec) if spec.containers.iter().all(|c| c.name != command.container) => {
                    Err(SandboxError::Failed {
                        detail: String::from("no such container"),
                        origin: boneli_app::FaultOrigin::Host,
                    })
                }
                Some(_) => Ok(()),
            },
            _ => {
                let started = self.inner.start(id, command);
                if started.is_err() {
                    Mutex::lock(&self.failed_starts)
                        .expect("not poisoned")
                        .push((id.clone(), command.clone()));
                }
                started
            }
        }
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        let got = self.inner.service_refusals(id);
        if self.bug == SandboxBug::DestroyedHasNoServices
            && got == Err(SandboxError::UnknownSandbox)
        {
            return Ok(Vec::new());
        }
        let mut services = got?;
        match self.bug {
            SandboxBug::DropsServiceRefusals => {
                for service in &mut services {
                    service.refusals.entries.clear();
                }
            }
            SandboxBug::DrainsServiceRefusals => {
                let mut drained = Mutex::lock(&self.drained).expect("not poisoned");
                if drained.contains(id) {
                    services.clear();
                } else if !services.is_empty() {
                    drained.push(id.clone());
                }
            }
            SandboxBug::MergesServices => {
                let rest = services.split_off(services.len().min(1));
                if let Some(first) = services.first_mut() {
                    first
                        .refusals
                        .entries
                        .extend(rest.into_iter().flat_map(|s| s.refusals.entries));
                }
            }
            SandboxBug::CommandsAreServices => {
                let refused = Mutex::lock(&self.refused).expect("not poisoned");
                services.extend(refused.iter().filter(|(i, _)| i == id).map(|(_, refusal)| {
                    ServiceRefusals {
                        container: app(),
                        program: String::from("refused"),
                        refusals: Refusals {
                            entries: vec![refusal.clone()],
                            complete: true,
                        },
                    }
                }));
            }
            SandboxBug::CommandsReachServices => {
                let reached = Mutex::lock(&self.next_to_services).expect("not poisoned");
                if let Some(first) = services.first_mut() {
                    first.refusals.entries.extend(
                        reached
                            .iter()
                            .filter(|(i, _)| i == id)
                            .map(|(_, r)| r.clone()),
                    );
                }
            }
            SandboxBug::TimeoutClearsServices => {
                if Mutex::lock(&self.drained)
                    .expect("not poisoned")
                    .contains(id)
                {
                    for service in &mut services {
                        service.refusals.entries.clear();
                    }
                }
            }
            SandboxBug::ListsFailedStarts | SandboxBug::ListsUnexecutedStarts => {
                let known = self.spec_of(id).map_or_else(Vec::new, |s| s.containers);
                let any = self.bug == SandboxBug::ListsFailedStarts;
                let failed = Mutex::lock(&self.failed_starts).expect("not poisoned");
                services.extend(
                    failed
                        .iter()
                        .filter(|(i, command)| {
                            i == id && (any || known.iter().any(|c| c.name == command.container))
                        })
                        .map(|(_, command)| ServiceRefusals {
                            container: command.container.clone(),
                            program: command.program.clone(),
                            refusals: Refusals::none(),
                        }),
                );
            }
            SandboxBug::ServiceSortsKinds => {
                for service in &mut services {
                    sort_kinds(&mut service.refusals);
                }
            }
            SandboxBug::ServiceCapsCounts => {
                for service in &mut services {
                    cap_counts(&mut service.refusals);
                }
            }
            SandboxBug::ServiceRefusalsInVerifyOnly if self.phase_of(id) != Some(Phase::Verify) => {
                for service in &mut services {
                    service.refusals.entries.clear();
                }
            }
            SandboxBug::ForgetsEndedServices | SandboxBug::EndedIsIncomplete => {
                let ended = Mutex::lock(&self.drained)
                    .expect("not poisoned")
                    .contains(id);
                if ended && self.bug == SandboxBug::ForgetsEndedServices {
                    services.retain(|s| s.program != ENDING);
                }
                if ended {
                    for service in services.iter_mut().filter(|s| s.program == ENDING) {
                        service.refusals.complete = false;
                    }
                }
            }
            SandboxBug::OneRecordPerContainer => {
                services = merged(services, |a, b| a.container == b.container);
            }
            SandboxBug::OneRecordPerProgram => {
                services = merged(services, |a, b| {
                    (&a.container, &a.program) == (&b.container, &b.program)
                });
            }
            SandboxBug::FreezesServiceRecords => {
                let mut frozen = Mutex::lock(&self.frozen).expect("not poisoned");
                for (k, service) in services.iter_mut().enumerate() {
                    match frozen.iter().find(|(i, n, _)| i == id && *n == k) {
                        Some((_, _, first)) => service.refusals = first.clone(),
                        None => frozen.push((id.clone(), k, service.refusals.clone())),
                    }
                }
            }
            SandboxBug::ServiceRefusalsOfTheFirstOnly => {
                for service in services.iter_mut().filter(|s| s.container != app()) {
                    service.refusals.entries.clear();
                }
            }
            SandboxBug::ServiceCountsOne => {
                for service in &mut services {
                    count_once(&mut service.refusals);
                }
            }
            SandboxBug::ServiceFirstKindOnly => {
                for service in &mut services {
                    service.refusals.entries.truncate(1);
                }
            }
            SandboxBug::AlwaysComplete => {
                for service in &mut services {
                    service.refusals.complete = true;
                }
            }
            SandboxBug::DropsIncompleteEntries => {
                for service in services.iter_mut().filter(|s| !s.refusals.complete) {
                    service.refusals.entries.clear();
                }
            }
            SandboxBug::ForgetsServicesOnceFailed => {
                if Mutex::lock(&self.drained)
                    .expect("not poisoned")
                    .contains(id)
                {
                    services.clear();
                }
            }
            SandboxBug::ServicesOfTheFirst => {
                for service in &mut services {
                    service.container = app();
                }
            }
            SandboxBug::SharedServiceRecords => {
                let issued = Mutex::lock(&self.issued).expect("not poisoned").clone();
                services = issued
                    .iter()
                    .filter_map(|other| self.inner.service_refusals(other).ok())
                    .flatten()
                    .collect();
            }
            _ => {}
        }
        Ok(services)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        let got = self.inner.copy_out(id, path);
        match (self.bug, got) {
            (SandboxBug::Truncates, Ok(mut content)) => {
                content.pop();
                Ok(content)
            }
            (SandboxBug::MissingIsEmpty, Err(SandboxError::NotFound)) => Ok(Vec::new()),
            (SandboxBug::SharedWorkspace, Err(SandboxError::NotFound)) => {
                let issued = Mutex::lock(&self.issued).expect("not poisoned").clone();
                issued
                    .iter()
                    .find_map(|other| self.inner.copy_out(other, path).ok())
                    .ok_or(SandboxError::NotFound)
            }
            (SandboxBug::FollowsLinks, Err(error)) => self.follow(id, path, false).ok_or(error),
            (SandboxBug::FollowsRelativeLinks, Err(error)) => {
                self.follow(id, path, true).ok_or(error)
            }
            (SandboxBug::LayerWritable | SandboxBug::LayerFollowsSource, Ok(content))
                if path.as_str() == COPIED =>
            {
                Ok(self.poisoned(id).unwrap_or(content))
            }
            (_, got) => got,
        }
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        let got = self.inner.export(id)?;
        match self.bug {
            SandboxBug::ExportEmpty => Ok(Vec::new()),
            SandboxBug::ExportStale => Ok(self
                .spec_of(id)
                .map(|s| s.workspace.as_bytes().to_vec())
                .unwrap_or_default()),
            SandboxBug::ExportsMounts => {
                // The export walks into the bind mount.
                let mut tree = unpack_tree(&got).unwrap_or_default();
                if let Some(Write::File(content)) = self.inner.entry(id, SEALED_FILE) {
                    tree.insert(
                        tpath(&SEALED_FILE.as_bytes()[WORKSPACE.len() + 1..]),
                        content,
                    );
                }
                Ok(pack_tree(&tree))
            }
            _ => Ok(got),
        }
    }

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        let mut got = self.inner.export_with_skipped(id)?;
        got.workspace = self.export(id)?;
        let directory = |path: TreePath| SkippedNode {
            path,
            kind: SkippedKind::EmptyDirectory,
        };
        match self.bug {
            SandboxBug::SkippedNone => got.skipped.clear(),
            SandboxBug::SkippedAllAsDirectory => {
                for node in &mut got.skipped {
                    node.kind = SkippedKind::EmptyDirectory;
                }
            }
            SandboxBug::SkippedByteOrder => got.skipped.sort_by(|a, b| a.path.cmp(&b.path)),
            SandboxBug::SkippedFilledDirectory => {
                let parents: Vec<SkippedNode> = got
                    .skipped
                    .iter()
                    .flat_map(|node| tree_parents(&node.path))
                    .map(directory)
                    .collect();
                for parent in parents {
                    if !got.skipped.contains(&parent) {
                        got.skipped.push(parent);
                    }
                }
                got.skipped.sort_by(SkippedNode::tree_cmp);
            }
            SandboxBug::SkippedMountPoint => {
                if let Some(spec) = self.spec_of(id) {
                    got.skipped
                        .extend(self.mounts(&spec).into_iter().map(directory));
                    got.skipped.sort_by(SkippedNode::tree_cmp);
                }
            }
            SandboxBug::SkippedWorkspaceDiffers => {
                let mut tree = unpack_tree(&got.workspace).unwrap_or_default();
                tree.pop_last();
                got.workspace = pack_tree(&tree);
            }
            _ => {}
        }
        Ok(got)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        if self.bug == SandboxBug::SealRefusalIsWorkload {
            return self.inner.seal(id, paths).map_err(|e| match e {
                SandboxError::Failed { detail, .. } => SandboxError::Failed {
                    detail,
                    origin: boneli_app::FaultOrigin::Workload,
                },
                other => other,
            });
        }
        if self.bug == SandboxBug::SealFollowsLinks
            && let Some(spec) = self.spec_of(id)
            && paths.iter().any(|p| {
                let at = |rel: &str| {
                    matches!(
                        self.inner.entry(id, &format!("{WORKSPACE}/{rel}")),
                        Some(Write::Symlink(_))
                    )
                };
                at(p.as_str()) || at(&SEALED_FILE[WORKSPACE.len() + 1..])
            })
        {
            let follow = SandboxCommand {
                container: spec.containers[0].name.clone(),
                ..sandbox_command(FOLLOW)
            };
            self.inner.exec(
                id,
                &follow,
                &Limits {
                    wall_ms: 1,
                    output_bytes: 0,
                },
            )?;
        }
        if self.bug == SandboxBug::SealFollowsRelativeLinks
            && let Some(spec) = self.spec_of(id)
            && matches!(
                self.inner.entry(id, SEALED_FILE),
                Some(Write::Symlink(target)) if !target.starts_with(b"/")
            )
        {
            let follow = SandboxCommand {
                container: spec.containers[0].name.clone(),
                ..sandbox_command(FOLLOW_RELATIVE)
            };
            self.inner.exec(
                id,
                &follow,
                &Limits {
                    wall_ms: 1,
                    output_bytes: 0,
                },
            )?;
        }
        let layer = self.inner.seal(id, paths)?;
        Mutex::lock(&self.layer_paths)
            .expect("not poisoned")
            .push((layer.clone(), paths.iter().map(TreePath::from).collect()));
        Mutex::lock(&self.sealed_from)
            .expect("not poisoned")
            .push((layer.clone(), id.clone()));
        let mut layers = Mutex::lock(&self.layers).expect("not poisoned");
        layers.push(layer.clone());
        match self.bug {
            SandboxBug::ReusesLayer => Ok(layers[0].clone()),
            _ => Ok(layer),
        }
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        let released = match self.bug {
            SandboxBug::ReleaseIgnored => return Ok(()),
            SandboxBug::ReleasesInUse => {
                let in_use = Mutex::lock(&self.specs)
                    .expect("not poisoned")
                    .iter()
                    .any(|(_, spec)| spec.dependencies.contains(layer));
                if in_use {
                    return Ok(());
                }
                self.inner.release(layer)
            }
            _ => self.inner.release(layer),
        };
        if released.is_ok() {
            Mutex::lock(&self.sealed_from)
                .expect("not poisoned")
                .retain(|(l, _)| l != layer);
        }
        released
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        if self.bug == SandboxBug::DestroyIgnored {
            return Ok(());
        }
        self.inner.destroy(id)?;
        Mutex::lock(&self.specs)
            .expect("not poisoned")
            .retain(|(i, _)| i != id);
        if self.bug == SandboxBug::LayerDiesWithSource {
            let sealed = Mutex::lock(&self.sealed_from)
                .expect("not poisoned")
                .clone();
            for (layer, _) in sealed.iter().filter(|(_, source)| source == id) {
                let _ = self.release(layer);
            }
        }
        Ok(())
    }
}

/// Pools workspaces: a destroyed sandbox's workspace goes, unwiped, to the
/// next `create` under a fresh handle.
struct PooledSandbox {
    inner: MemorySandbox,
    issued: Mutex<u64>,
    /// Handed-out handles and the inner sandboxes behind them.
    live: Mutex<Vec<(SandboxId, SandboxId)>>,
    pool: Mutex<Vec<SandboxId>>,
}

impl PooledSandbox {
    fn inner_of(&self, id: &SandboxId) -> Result<SandboxId, SandboxError> {
        let live = Mutex::lock(&self.live).expect("not poisoned");
        live.iter()
            .find(|(outer, _)| outer == id)
            .map(|(_, inner)| inner.clone())
            .ok_or(SandboxError::UnknownSandbox)
    }
}

impl Sandbox for PooledSandbox {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        let pooled = Mutex::lock(&self.pool).expect("not poisoned").pop();
        let inner = match pooled {
            Some(inner) => inner,
            None => self.inner.create(spec)?,
        };
        let mut issued = Mutex::lock(&self.issued).expect("not poisoned");
        *issued += 1;
        let outer = SandboxId::new(format!("pooled-{issued}"));
        let mut live = Mutex::lock(&self.live).expect("not poisoned");
        live.push((outer.clone(), inner));
        Ok(outer)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &SandboxCommand,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.inner.exec(&self.inner_of(id)?, command, limits)
    }

    fn start(&self, id: &SandboxId, command: &SandboxCommand) -> Result<(), SandboxError> {
        self.inner.start(&self.inner_of(id)?, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.inner.service_refusals(&self.inner_of(id)?)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.inner.copy_out(&self.inner_of(id)?, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.inner.export(&self.inner_of(id)?)
    }

    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(&self.inner_of(id)?)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(&self.inner_of(id)?, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let inner = self.inner_of(id)?;
        Mutex::lock(&self.live)
            .expect("not poisoned")
            .retain(|(outer, _)| outer != id);
        Mutex::lock(&self.pool).expect("not poisoned").push(inner);
        Ok(())
    }
}

fn app() -> ContainerName {
    ContainerName::parse("app").expect("a valid name")
}

fn sandbox_command(program: &str) -> SandboxCommand {
    SandboxCommand {
        container: app(),
        program: String::from(program),
        args: vec![],
        environment: vec![],
    }
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a valid path")
}

fn tpath(bytes: &[u8]) -> TreePath {
    TreePath::parse(bytes).expect("a valid tree path")
}

/// Stops every count at 2.
fn cap_counts(refusals: &mut Refusals) {
    for entry in &mut refusals.entries {
        entry.count = entry.count.min(2);
    }
}

/// Sorts the kinds by row, syscall and arguments.
fn sort_kinds(refusals: &mut Refusals) {
    refusals.entries.sort_by(|a, b| {
        (&a.row, &a.syscall, &a.arguments).cmp(&(&b.row, &b.syscall, &b.arguments))
    });
}

/// Counts every kind once.
fn count_once(refusals: &mut Refusals) {
    for entry in &mut refusals.entries {
        entry.count = 1;
    }
}

/// The records with the entries of later ones that are the `same` as an
/// earlier one added to it.
fn merged(
    services: Vec<ServiceRefusals>,
    same: impl Fn(&ServiceRefusals, &ServiceRefusals) -> bool,
) -> Vec<ServiceRefusals> {
    let mut out: Vec<ServiceRefusals> = Vec::new();
    for service in services {
        match out.iter_mut().find(|first| same(first, &service)) {
            Some(first) => first.refusals.entries.extend(service.refusals.entries),
            None => out.push(service),
        }
    }
    out
}

/// Whether `inner` lies strictly beneath `outer`.
fn tree_beneath(inner: &TreePath, outer: &TreePath) -> bool {
    inner
        .as_bytes()
        .strip_prefix(outer.as_bytes())
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

/// Every proper parent of `path`, the shortest first.
fn tree_parents(path: &TreePath) -> Vec<TreePath> {
    let bytes = path.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'/')
        .map(|(k, _)| tpath(&bytes[..k]))
        .collect()
}

/// What the fixture's `refused` is refused.
fn fixture_refusal() -> Refusal {
    Refusal {
        row: String::from("NewUserNamespace"),
        syscall: String::from("unshare"),
        arguments: String::from("flags=CLONE_NEWUSER"),
        errno: String::from("EPERM"),
        count: 1,
        pid: Some(1),
        comm: Some(String::from("refused")),
    }
}

/// What the fixture's service `serve-refused a` is refused.
fn fixture_service_refusal() -> Refusal {
    Refusal {
        pid: Some(2),
        comm: Some(String::from("serve-a")),
        ..fixture_other_refusal()
    }
}

/// What the fixture's service `serve-refused b` is refused, and the kind of
/// others.
fn fixture_other_refusal() -> Refusal {
    Refusal {
        row: String::from("SocketFamily"),
        syscall: String::from("socket"),
        arguments: String::from("domain=AF_VSOCK, type=SOCK_STREAM, protocol=0"),
        errno: String::from("EAFNOSUPPORT"),
        count: 1,
        pid: Some(1),
        comm: Some(String::from("serve-b")),
    }
}

/// What the fixture's `refused-kinds` is refused: one kind, then another
/// three times.
fn fixture_kinds() -> Vec<Refusal> {
    vec![
        fixture_other_refusal(),
        Refusal {
            count: 3,
            ..fixture_refusal()
        },
    ]
}

/// The record of `serve-refused a` after `again`.
fn fixture_after_again() -> Vec<Refusal> {
    vec![
        Refusal {
            count: 3,
            ..fixture_service_refusal()
        },
        fixture_refusal(),
    ]
}

/// `program`, ending with `status`.
fn ending_with(status: ExitStatus, mut program: Program) -> Program {
    program.result.status = status;
    program
}

/// A scripted program that exits 0 and was refused these calls.
fn refused_program(name: &str, arg: Option<&str>, entries: Vec<Refusal>) -> Program {
    let mut program = sandbox_program(name, 0);
    program.args = arg.into_iter().map(String::from).collect();
    program.result.refusals.entries = entries;
    program
}

/// A scripted program that ends with `code` and changes nothing.
fn sandbox_program(name: &str, code: i32) -> Program {
    Program {
        name: String::from(name),
        args: vec![],
        result: ExecResult {
            status: ExitStatus::Code(code),
            stdout: vec![],
            stderr: vec![],
            refusals: Refusals::none(),
            throttled: false,
        },
        runs_ms: 0,
        writes: vec![],
        outside: vec![],
        copies: vec![],
        provokes: vec![],
        ends: vec![],
    }
}

/// What the fixture's `skip` writes (ADR-089, D4): a file and an empty
/// directory in `skips/a`, an empty directory `skips/e` and a FIFO
/// `skips/e.p`, which sort the other way round in tree order, a socket and
/// a device.
fn skip_writes() -> Vec<(RelativePath, Write)> {
    vec![
        (path("skips/a/x"), Write::File(b"x".to_vec())),
        (
            path("skips/a/y"),
            Write::Skipped(SkippedKind::EmptyDirectory),
        ),
        (path("skips/e"), Write::Skipped(SkippedKind::EmptyDirectory)),
        (path("skips/e.p"), Write::Skipped(SkippedKind::Fifo)),
        (path("skips/sock"), Write::Skipped(SkippedKind::Socket)),
        (path("skips/w"), Write::Skipped(SkippedKind::Device)),
    ]
}

/// The listing `skip` leaves, in tree order.
fn skip_listing() -> Vec<SkippedNode> {
    [
        ("skips/a/y", SkippedKind::EmptyDirectory),
        ("skips/e.p", SkippedKind::Fifo),
        ("skips/e", SkippedKind::EmptyDirectory),
        ("skips/sock", SkippedKind::Socket),
        ("skips/w", SkippedKind::Device),
    ]
    .into_iter()
    .map(|(at, kind)| SkippedNode {
        path: TreePath::from(path(at)),
        kind,
    })
    .collect()
}

/// The sandbox fixture around `adapter`, built from the scripted programs:
/// the ones of `boneli-memory`'s own contract test.
fn sandbox_fixture<S>(make: impl FnOnce(MemorySandbox) -> S) -> contract::sandbox::Workspace<S> {
    let inner = MemorySandbox::new(vec![
        Program {
            writes: skip_writes(),
            ..sandbox_program("skip", 0)
        },
        Program {
            writes: vec![(path("out/sub/result.txt"), Write::File(b"written".to_vec()))],
            ..sandbox_program("write", 0)
        },
        sandbox_program("exit-3", 3),
        Program {
            outside: vec![(
                String::from("/tmp/planted/sub/result.txt"),
                b"outside".to_vec(),
            )],
            ..sandbox_program("plant", 0)
        },
        Program {
            writes: vec![(
                path("out/sub/result.txt"),
                Write::Symlink(b"/tmp/planted/sub/result.txt".to_vec()),
            )],
            ..sandbox_program("link", 0)
        },
        Program {
            writes: vec![(path("out"), Write::Symlink(b"/tmp/planted".to_vec()))],
            ..sandbox_program("through", 0)
        },
        Program {
            copies: vec![(
                format!("{WORKSPACE}/out/sub/result.txt"),
                path("copied.txt"),
            )],
            ..sandbox_program("read", 0)
        },
        Program {
            writes: vec![(
                path("out/sub/result.txt"),
                Write::File(b"overwritten".to_vec()),
            )],
            ..sandbox_program("overwrite", 0)
        },
        Program {
            writes: vec![
                (path("sentinel.txt"), Write::File(b"outside".to_vec())),
                (
                    path("out/sub/result.txt"),
                    Write::Symlink(b"../../sentinel.txt".to_vec()),
                ),
            ],
            ..sandbox_program("relative", 0)
        },
        Program {
            result: ExecResult {
                status: ExitStatus::Code(0),
                stdout: b"printed".to_vec(),
                stderr: vec![],
                refusals: Refusals::none(),
                throttled: false,
            },
            ..sandbox_program("print", 0)
        },
        Program {
            result: ExecResult {
                status: ExitStatus::Code(0),
                stdout: vec![],
                stderr: b"printed".to_vec(),
                refusals: Refusals::none(),
                throttled: false,
            },
            ..sandbox_program("print-err", 0)
        },
        Program {
            writes: vec![(path("out/sub/result.txt"), Write::File(b"written".to_vec()))],
            ..sandbox_program("serve", 0)
        },
        sandbox_program("settle", 0),
        Program {
            runs_ms: 200,
            ..sandbox_program("hang", 0)
        },
        ending_with(
            ExitStatus::Code(1),
            refused_program("refused", None, vec![fixture_refusal()]),
        ),
        refused_program("refused-zero", None, vec![fixture_refusal()]),
        ending_with(
            ExitStatus::Signal(6),
            refused_program("refused-kinds", None, fixture_kinds()),
        ),
        refused_program(ENDING, None, vec![fixture_refusal()]),
        Program {
            ends: vec![(String::from(ENDING), vec![])],
            ..sandbox_program(END, 0)
        },
        Program {
            runs_ms: 200,
            ..refused_program("refused-hang", None, vec![fixture_refusal()])
        },
        refused_program("serve-refused", Some("a"), vec![fixture_service_refusal()]),
        refused_program("serve-refused", Some("b"), vec![fixture_other_refusal()]),
        sandbox_program(SETTLED, 0),
        Program {
            provokes: vec![(
                String::from("serve-refused"),
                vec![String::from("a")],
                fixture_after_again(),
            )],
            ..sandbox_program(AGAIN, 0)
        },
        Program {
            copies: vec![(
                String::from("/tmp/planted/sub/result.txt"),
                path("out/sub/result.txt"),
            )],
            ..sandbox_program(FOLLOW, 0)
        },
        Program {
            copies: vec![(
                format!("{WORKSPACE}/sentinel.txt"),
                path("out/sub/result.txt"),
            )],
            ..sandbox_program(FOLLOW_RELATIVE, 0)
        },
    ]);
    contract::sandbox::Workspace {
        adapter: make(inner),
        spec: SandboxSpec {
            phase: Phase::Verify,
            containers: vec![ContainerSpec {
                name: app(),
                rootfs: RootfsRef::new(String::from("rootfs-1")),
            }],
            workspace: WorkspaceBytes::new(vec![]),
            dependencies: vec![],
            brokers: vec![],
            limits: PodLimits {
                memory_bytes: 1 << 30,
                processes: 16,
                cpu_millis: 1_000,
                workspace_bytes: 1 << 20,
                workspace_inodes: 1_000,
                tmp_bytes: 1 << 20,
                shm_bytes: 1 << 20,
            },
            user: 1000,
        },
        limits: Limits {
            wall_ms: 1_000,
            output_bytes: 1 << 20,
        },
        write: sandbox_command("write"),
        path: path("out/sub/result.txt"),
        content: b"written".to_vec(),
        exit: sandbox_command("exit-3"),
        status: ExitStatus::Code(3),
        container: ContainerSpec {
            name: ContainerName::parse("db").expect("a valid name"),
            rootfs: RootfsRef::new(String::from("rootfs-2")),
        },
        plant: sandbox_command("plant"),
        outside: b"outside".to_vec(),
        link: sandbox_command("link"),
        through: sandbox_command("through"),
        broker: Broker {
            name: BrokerName::parse("sql").expect("a valid name"),
            socket: String::from("/run/brokers/sql.sock"),
        },
        dependency: path("out"),
        nested: path("out/sub"),
        read: sandbox_command("read"),
        copied: path("copied.txt"),
        overwrite: sandbox_command("overwrite"),
        overwritten: b"overwritten".to_vec(),
        relative: sandbox_command("relative"),
        print: sandbox_command("print"),
        printed: b"printed".to_vec(),
        print_err: sandbox_command("print-err"),
        service: sandbox_command("serve"),
        settle: sandbox_command("settle"),
        hang: sandbox_command("hang"),
        hang_limits: Limits {
            wall_ms: 10,
            output_bytes: 1 << 20,
        },
        refused: sandbox_command("refused"),
        refusal: fixture_refusal(),
        refused_zero: sandbox_command("refused-zero"),
        zero_refusal: fixture_refusal(),
        refused_kinds: sandbox_command("refused-kinds"),
        kinds: fixture_kinds(),
        refused_hang: sandbox_command("refused-hang"),
        hang_refusal: fixture_refusal(),
        refused_services: [
            contract::sandbox::RefusedService {
                command: SandboxCommand {
                    args: vec![String::from("a")],
                    ..sandbox_command("serve-refused")
                },
                refusal: fixture_service_refusal(),
                settled: sandbox_command(SETTLED),
            },
            contract::sandbox::RefusedService {
                command: SandboxCommand {
                    args: vec![String::from("b")],
                    ..sandbox_command("serve-refused")
                },
                refusal: fixture_other_refusal(),
                settled: sandbox_command(SETTLED),
            },
        ],
        again: sandbox_command(AGAIN),
        after_again: fixture_after_again(),
        ending_service: contract::sandbox::RefusedService {
            command: sandbox_command(ENDING),
            refusal: fixture_refusal(),
            settled: sandbox_command(SETTLED),
        },
        end: sandbox_command(END),
        unstartable: sandbox_command("no-such-program"),
        skip: sandbox_command("skip"),
        skipped: skip_listing(),
    }
}

fn sandbox_workspace(bug: SandboxBug) -> contract::sandbox::Workspace<SandboxMutant> {
    sandbox_fixture(|inner| SandboxMutant {
        bug,
        inner,
        issued: Mutex::new(Vec::new()),
        specs: Mutex::new(Vec::new()),
        layers: Mutex::new(Vec::new()),
        sealed_from: Mutex::new(Vec::new()),
        overrides: Mutex::new(Vec::new()),
        layer_paths: Mutex::new(Vec::new()),
        refused: Mutex::new(Vec::new()),
        drained: Mutex::new(Vec::new()),
        frozen: Mutex::new(Vec::new()),
        killed: Mutex::new(Vec::new()),
        next_to_services: Mutex::new(Vec::new()),
        failed_starts: Mutex::new(Vec::new()),
    })
}

fn pooled_workspace() -> contract::sandbox::Workspace<PooledSandbox> {
    sandbox_fixture(|inner| PooledSandbox {
        inner,
        issued: Mutex::new(0),
        live: Mutex::new(Vec::new()),
        pool: Mutex::new(Vec::new()),
    })
}

// ---------------------------------------------------------------------- Git

/// Which `Git` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum GitBug {
    /// `read` drops the last byte.
    Truncates,
    /// A missing file reads as empty.
    MissingIsEmpty,
    /// An unknown commit checks out anyway.
    UnknownIsOk,
    /// `apply` ignores the diff.
    IgnoresDiff,
    /// `apply` changes the checkout it was given, as a working tree would.
    InPlace,
    /// Every diff starts with a header, even an empty one.
    Header,
    /// `apply` writes into a per-commit cache, so a later `fetch_base` of
    /// the same base returns the applied tree.
    PoisonsBase,
    /// `diff` drops files the base does not have, as `git diff` does for
    /// untracked files.
    DropsNewFiles,
    /// `diff` drops removed files.
    DropsRemovals,
    /// A diff that does not apply is ignored instead of refused: `apply`
    /// returns the checkout it was given.
    ToleratesMismatch,
    /// A correct diff that runs a hook it finds in the workspace, as a git
    /// that discovers the workspace's `.git` would (#30).
    RunsMetadata,
    /// `diff` encodes repository metadata as content.
    MetadataIsContent,
    /// After a diff that saw repository metadata, every later diff starts
    /// with a header, as a store that adopted the workspace's config would.
    AdoptsMetadata,
    /// Adoption into the store of the checkout whose diff saw metadata:
    /// later diffs of that checkout start with a header (review of #61).
    AdoptsPerCheckout,
    /// Adoption that shows only in a non-empty diff, as a planted
    /// `diff.noprefix` would (review of #61).
    AdoptsOnChanges,
    /// A hook that runs only when the same checkout is diffed again
    /// (review of #61).
    RunsOnRediff,
    /// Adoption into what new checkouts start from, as a shared template
    /// or global config would: diffs of checkouts fetched after a diff saw
    /// metadata start with a header.
    AdoptsIntoNewCheckouts,
    /// After a diff that saw metadata, `apply` also writes a file, as an
    /// adopted hook would.
    AdoptsOnApply,
    /// `apply` accepts a diff that writes repository metadata, leaving the
    /// tree as it was instead of refusing it.
    AppliesMetadata,
    /// `apply` refuses a diff that writes repository metadata, but only
    /// after writing into the checkout it was given.
    WritesThenRefuses,
    /// `diff` drops only the top-level `.git` and encodes nested
    /// repository metadata as content (review round 2 of #61).
    NestedIsContent,
    /// `push` commits the base's tree instead of the checkout's, as an
    /// adapter that commits the store's base would.
    PushesBase,
    /// `push` creates a commit with no parent, as `commit-tree` without
    /// `-p` would.
    PushesOrphan,
    /// `push` to an existing branch moves it to the new commit, as a
    /// forced push would.
    Overwrites,
    /// `push` from an unknown checkout is `Failed`.
    UnknownCheckoutFails,
    /// `push` commits the checkout's tree without its uncitable paths, as
    /// an adapter that commits the paths `files` lists would (#403).
    PushDropsUncitable,
    /// `push` commits every uncitable path with its last byte dropped, as
    /// an adapter that rewrites the entries the diff did not touch would
    /// (#403; the stand-in for a lost symlink or executable bit, which
    /// `MemoryGit` cannot hold).
    PushRewritesUntouched,
    /// `snapshot` leaves out the paths the citation rule refuses, and
    /// `diff` keeps the base's file where the workspace has none there:
    /// the design that drops such files (ADR-018, alternatives).
    HidesUncitable,
    /// `diff` keeps the base's content of an uncitable path the workspace
    /// changed.
    IgnoresUncitableEdits,
    /// `diff` keeps an uncitable path the workspace removed.
    KeepsUncitableRemovals,
    /// `diff` drops an uncitable path the base does not have.
    DropsNewUncitable,
    /// `snapshot` refuses a tree with an uncitable path, as `GitCli` did
    /// before ADR-018.
    RefusesUncitableSnapshot,
    /// `apply` refuses a result with an uncitable path, as `GitCli` did
    /// before ADR-018.
    RefusesUncitableTrees,
    /// `snapshot` renders a path that is not UTF-8 through U+FFFD, and
    /// `diff` reads the rendered name back as the base's.
    LossyUncitable,
    /// `patch_between` reports a change with equal sides when the trees
    /// are equal, which the policy would refuse as malformed.
    PatchSpurious,
    /// `patch_between` drops every before side, so an edit looks like an
    /// add and the base's test declarations are hidden.
    PatchDropsBefore,
    /// `patch_between` leaves out changes with no after side, which hides
    /// a deleted test file.
    PatchDropsRemovals,
    /// `patch_between` of an unknown handle is an empty patch.
    PatchUnknownEmpty,
    /// `patch_between` leaves out a change at a path the citation rule
    /// refuses.
    PatchDropsUncitable,
    /// `patch_between` renders paths through U+FFFD, so a path that is not
    /// UTF-8 reaches the policy as one it accepts.
    PatchLossyPaths,
    /// `files` lists the base's tree for every checkout, so a file an
    /// applied diff added is never planted beside (ADR-072, D13).
    FilesOfBase,
    /// `with_files` writes nothing and gives a checkout of the base's
    /// tree, so a counted run's workspace holds no counted case (ADR-072,
    /// D13).
    WithFilesIgnored,
    /// `changes_between` reports a path neither workspace holds, so a gate
    /// would refuse every pod (ADR-079, D3).
    ChangesPhantom,
    /// `changes_between` reports no change at all, so a gate would take a
    /// pod whose open rewrote anything (ADR-079, D3).
    ChangesNone,
    /// `changes_between` follows a `.gitignore` the second workspace holds,
    /// as `diff` does, so an added `.gitignore` of `*` hides every addition:
    /// the comparison ADR-079 rejects (alternative C2).
    ChangesHonourIgnore,
    /// `changes_between` drops repository metadata, as `diff` does, so a
    /// `.git/config` an open planted is not seen (ADR-079, D3).
    ChangesDropMetadata,
    /// `changes_between` reports repository metadata the second workspace
    /// rewrote as added, so a `.git/config` an open rewrote passes a rule on
    /// changed paths (ADR-079, D2 and D3).
    ChangesMetadataAsAdded,
    /// `changes_between` does not report repository metadata the second
    /// workspace lacks, so a deleted `.git/index` is not seen (ADR-079, D3).
    ChangesKeepRemovedMetadata,
    /// `changes_between` reports the first changed path only (ADR-079, D3).
    ChangesFirstChanged,
    /// `changes_between` reports the first removed path only (ADR-079, D3).
    ChangesFirstRemoved,
    /// `changes_between` stops at the end of the second workspace, so the
    /// removed paths past its last one are not reported (ADR-079, D3).
    ChangesDropTail,
    /// `changes_between` reads bytes it cannot decode as no change
    /// (ADR-079, D3).
    ChangesUnreadableIsEmpty,
    /// `changes_between` reports the first added file as an added symlink
    /// too, so a gate would compare a link no pod holds (ADR-121, R7).
    ChangesFileAsLink,
    /// `snapshot` of the base adds a tag ref naming the later commit to the
    /// generated repository metadata, as a fetch that kept the source's
    /// tags would (ADR-100, D1).
    SnapshotCarriesLaterRef,
    /// `snapshot` of the base adds metadata that holds the later commit's
    /// text, as a pack of more than the base would (ADR-100, D1).
    SnapshotCarriesLaterBytes,
    /// `snapshot` of the base adds an object that names the later
    /// commit's content by a digest, with no commit id and no text of it,
    /// as a tree of the later commit names its blob ids (ADR-100, D1).
    SnapshotCarriesLaterIds,
    /// `snapshot` of the base adds a `.git/index` that names the later
    /// commit's content by a digest, as an index entry or a resolve-undo
    /// record of it would: no hook reports the index, so only the clause's
    /// own comparison of the entries outside the containers sees it
    /// (ADR-100, D1; #368).
    SnapshotIndexNamesLater,
}

const HEADER: &[u8] = b"diff\n";

/// Repository metadata below the top level, such as `sub/.git/config`.
fn is_nested_metadata(path: &TreePath) -> bool {
    path.is_repository_metadata() && !path.as_bytes().starts_with(b".git/")
}

/// Whether some component of the path is `.git` and the next is `hooks`.
fn is_hook(path: &TreePath) -> bool {
    let components: Vec<&[u8]> = path.as_bytes().split(|b| *b == b'/').collect();
    components
        .windows(2)
        .any(|pair| pair[0] == b".git" && pair[1] == b"hooks")
}

/// Whether the citation rule refuses the path.
fn is_uncitable(path: &TreePath) -> bool {
    path.citable().is_err()
}

/// The path with its bytes read as UTF-8 through U+FFFD.
fn lossy(path: &TreePath) -> TreePath {
    TreePath::parse(String::from_utf8_lossy(path.as_bytes()).as_bytes())
        .unwrap_or_else(|_| path.clone())
}

/// The metadata entries of a workspace in `MemoryGit`'s diff format: each
/// path, `1` and the content, as an adapter that does not drop them would
/// write them.
fn metadata_as_changes(workspace: &Tree) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, content) in workspace {
        if path.is_repository_metadata() {
            put_field(&mut out, path.as_bytes());
            out.push(1);
            put_field(&mut out, content);
        }
    }
    out
}

/// One field of `MemoryGit`'s formats: its length in 8 big-endian bytes,
/// then the bytes.
fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Reads one field; `None` when it runs past the end.
fn take_field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = rest.get(..8)?;
    let n = usize::try_from(u64::from_be_bytes(length.try_into().ok()?)).ok()?;
    let bytes = rest.get(8..8usize.checked_add(n)?)?;
    *rest = &rest[8 + n..];
    Some(bytes)
}

struct GitMutant {
    bug: GitBug,
    inner: MemoryGit,
    /// Checkouts that now read as another one (`InPlace`).
    moved: Mutex<Vec<(CheckoutId, CheckoutId)>>,
    /// The last diff applied (`PoisonsBase`).
    last_diff: Mutex<Option<Vec<u8>>>,
    /// Whether a hook ran (`RunsMetadata`); [`MutantTripwire`] reads it.
    ran: Mutex<bool>,
    /// Whether a diff saw repository metadata (`AdoptsMetadata`).
    adopted: Mutex<bool>,
    /// Checkouts whose diff saw metadata (`AdoptsPerCheckout`,
    /// `RunsOnRediff`) or that were fetched after one did
    /// (`AdoptsIntoNewCheckouts`).
    tainted: Mutex<Vec<CheckoutId>>,
    /// The repository and base of every checkout issued (`PushesBase`).
    origins: Mutex<Vec<(CheckoutId, RepoUrl, CommitSha)>>,
    /// What the remote shows for a branch instead of `MemoryGit`'s state:
    /// the tip and its parents that `PushesOrphan` and `Overwrites` left.
    remote: Mutex<Vec<ShownBranch>>,
}

/// A branch as a mutant's remote shows it: repository, name, tip and the
/// tip's parents.
type ShownBranch = (RepoUrl, BranchName, CommitSha, Vec<CommitSha>);

/// Reads a mutant's remote: what its push left in place of `MemoryGit`'s
/// own state, or that state.
struct MutantRemote;

impl contract::git::Remote<GitMutant> for MutantRemote {
    fn branch(
        &self,
        adapter: &GitMutant,
        repo: &RepoUrl,
        branch: &BranchName,
    ) -> Result<Option<(CommitSha, Vec<CommitSha>)>, String> {
        let remote = Mutex::lock(&adapter.remote).expect("not poisoned");
        let shown = remote
            .iter()
            .rev()
            .find(|(r, b, _, _)| r == repo && b == branch)
            .map(|(_, _, tip, parents)| (tip.clone(), parents.clone()));
        Ok(shown.or_else(|| adapter.inner.branch(repo, branch)))
    }
}

/// Reports a hook run that [`GitBug::RunsMetadata`] recorded.
struct MutantTripwire;

impl contract::git::Tripwire<GitMutant> for MutantTripwire {
    fn tripped(&self, adapter: &GitMutant) -> Result<Vec<String>, String> {
        let ran = *Mutex::lock(&adapter.ran).expect("not poisoned");
        Ok(if ran {
            vec![String::from("a hook from the workspace")]
        } else {
            vec![]
        })
    }
}

/// Reads the metadata the mutants add to `MemoryGit`'s snapshot, which
/// holds none of its own: a `.git/refs/` entry names one commit, a file
/// under `.git/objects/` is a container of one object, kept uncompressed,
/// and `.git/index` is counted and left to the clause, which compares it
/// byte for byte; any other metadata entry has no reader here and is an
/// error, as in every hook.
struct MutantHistory;

impl contract::git::History<GitMutant> for MutantHistory {
    fn held(&self, _adapter: &GitMutant, snapshot: &[u8]) -> Result<contract::git::Held, String> {
        let tree = unpack_tree(snapshot).map_err(|e| format!("not a snapshot: {e}"))?;
        let mut held = contract::git::Held::default();
        for (k, (path, content)) in tree
            .iter()
            .filter(|(path, _)| path.is_repository_metadata())
            .enumerate()
        {
            held.metadata += 1;
            if path.as_bytes().starts_with(b".git/refs/") {
                let text = String::from_utf8_lossy(content);
                held.commits
                    .push(CommitSha::parse(text.trim_end()).map_err(|e| format!("a ref: {e}"))?);
            } else if path.as_bytes().starts_with(b".git/objects/") {
                held.containers.push(contract::git::Container {
                    entries: vec![path.clone()],
                    objects: vec![content.clone()],
                });
            } else if path.as_bytes() != b".git/index" {
                return Err(format!("no reader for metadata entry {k}"));
            }
        }
        Ok(held)
    }
}

/// FNV-1a of `data`: the digest by which `SnapshotCarriesLaterIds` and
/// `SnapshotIndexNamesLater` name content without holding it.
fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

impl GitMutant {
    /// Whether `checkout` was fetched at the fixture's base.
    fn of_base(&self, checkout: &CheckoutId) -> bool {
        self.origin(checkout)
            .is_some_and(|(_, sha)| sha.as_str() == BASE)
    }

    /// The repository and base a checkout was fetched from.
    fn origin(&self, checkout: &CheckoutId) -> Option<(RepoUrl, CommitSha)> {
        let origins = Mutex::lock(&self.origins).expect("not poisoned");
        origins
            .iter()
            .find(|(c, _, _)| c == checkout)
            .map(|(_, repo, base)| (repo.clone(), base.clone()))
    }

    /// Notes that `checkout` came from `repo` at `base`.
    fn record(&self, checkout: &CheckoutId, repo: RepoUrl, base: CommitSha) {
        let mut origins = Mutex::lock(&self.origins).expect("not poisoned");
        origins.push((checkout.clone(), repo, base));
    }

    /// What the remote shows for `branch` instead of `MemoryGit`'s state.
    fn show(&self, repo: RepoUrl, branch: &BranchName, tip: CommitSha, parents: Vec<CommitSha>) {
        let mut remote = Mutex::lock(&self.remote).expect("not poisoned");
        remote.push((repo, branch.clone(), tip, parents));
    }

    /// `fetch_base` with the bugs that change it.
    fn fetch(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        if let GitBug::PoisonsBase = self.bug {
            let fetched = self.inner.fetch_base(repo, base)?;
            let last = Mutex::lock(&self.last_diff).expect("not poisoned").clone();
            return match last {
                Some(diff) => self.inner.apply(&fetched, &diff),
                None => Ok(fetched),
            };
        }
        let adopted = *Mutex::lock(&self.adopted).expect("not poisoned");
        match (self.bug, self.inner.fetch_base(repo, base)) {
            (GitBug::UnknownIsOk, Err(GitError::UnknownCommit)) => {
                Ok(CheckoutId::new(String::from("checkout-0")))
            }
            (GitBug::AdoptsIntoNewCheckouts, Ok(fetched)) if adopted => {
                let mut tainted = Mutex::lock(&self.tainted).expect("not poisoned");
                tainted.push(fetched.clone());
                Ok(fetched)
            }
            (_, got) => got,
        }
    }

    fn resolve(&self, checkout: &CheckoutId) -> CheckoutId {
        let moved = Mutex::lock(&self.moved).expect("not poisoned");
        moved
            .iter()
            .rev()
            .find(|(from, _)| from == checkout)
            .map_or_else(|| checkout.clone(), |(_, to)| to.clone())
    }
}

impl Git for GitMutant {
    fn fetch_base(&self, repo: &RepoUrl, base: &CommitSha) -> Result<CheckoutId, GitError> {
        let fetched = self.fetch(repo, base)?;
        self.record(&fetched, repo.clone(), base.clone());
        Ok(fetched)
    }

    fn read(
        &self,
        checkout: &CheckoutId,
        path: &RelativePath,
    ) -> Result<Option<Vec<u8>>, GitError> {
        let got = self.inner.read(&self.resolve(checkout), path)?;
        Ok(match (self.bug, got) {
            (GitBug::Truncates, Some(mut content)) => {
                content.pop();
                Some(content)
            }
            (GitBug::MissingIsEmpty, None) => Some(Vec::new()),
            (_, got) => got,
        })
    }

    fn files(&self, checkout: &CheckoutId) -> Result<boneli_app::TreeFiles, GitError> {
        let listed = match self.bug {
            GitBug::FilesOfBase => {
                let origins = Mutex::lock(&self.origins).expect("not poisoned");
                origins
                    .first()
                    .map_or_else(|| checkout.clone(), |(base, _, _)| base.clone())
            }
            _ => self.resolve(checkout),
        };
        self.inner.files(&listed)
    }

    fn with_files(
        &self,
        checkout: &CheckoutId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<CheckoutId, GitError> {
        let files = match self.bug {
            GitBug::WithFilesIgnored => &[],
            _ => files,
        };
        self.inner.with_files(&self.resolve(checkout), files)
    }

    fn snapshot(&self, checkout: &CheckoutId) -> Result<Vec<u8>, GitError> {
        let packed = self.inner.snapshot(&self.resolve(checkout))?;
        let tree = || unpack_tree(&packed).unwrap_or_default();
        Ok(match self.bug {
            GitBug::HidesUncitable => {
                let mut tree = tree();
                tree.retain(|path, _| !is_uncitable(path));
                pack_tree(&tree)
            }
            GitBug::RefusesUncitableSnapshot if tree().keys().any(is_uncitable) => {
                return Err(GitError::Failed {
                    detail: String::from("the tree has a path a workspace cannot carry"),
                });
            }
            GitBug::LossyUncitable => {
                pack_tree(&tree().into_iter().map(|(p, c)| (lossy(&p), c)).collect())
            }
            GitBug::SnapshotCarriesLaterRef if self.of_base(checkout) => {
                let mut tree = tree();
                tree.insert(
                    tpath(b".git/refs/tags/v1"),
                    format!("{LATER}\n").into_bytes(),
                );
                pack_tree(&tree)
            }
            GitBug::SnapshotCarriesLaterBytes if self.of_base(checkout) => {
                let mut tree = tree();
                tree.insert(tpath(b".git/objects/pack/later.pack"), LATER_ONLY.to_vec());
                pack_tree(&tree)
            }
            GitBug::SnapshotCarriesLaterIds if self.of_base(checkout) => {
                let mut tree = tree();
                let later = CommitSha::parse(LATER).expect("valid SHA");
                let repo = self.origin(checkout).map(|(repo, _)| repo);
                let fetched = repo.and_then(|repo| self.inner.fetch_base(&repo, &later).ok());
                if let Some(c) = fetched {
                    let digest = fnv1a(&self.inner.snapshot(&c)?);
                    tree.insert(
                        tpath(b".git/objects/later-ids"),
                        format!("{digest}\n").into_bytes(),
                    );
                }
                pack_tree(&tree)
            }
            GitBug::SnapshotIndexNamesLater if self.of_base(checkout) => {
                // Every base snapshot gets an index, so the two differ only
                // in its bytes: the digest of the later commit's snapshot
                // where the repository holds that commit, else of its own.
                let mut tree = tree();
                let later = CommitSha::parse(LATER).expect("valid SHA");
                let repo = self.origin(checkout).map(|(repo, _)| repo);
                let fetched = repo.and_then(|repo| self.inner.fetch_base(&repo, &later).ok());
                let named = match fetched {
                    Some(c) => self.inner.snapshot(&c)?,
                    None => packed.clone(),
                };
                tree.insert(
                    tpath(b".git/index"),
                    format!("{}\n", fnv1a(&named)).into_bytes(),
                );
                pack_tree(&tree)
            }
            _ => packed,
        })
    }

    fn diff(&self, checkout: &CheckoutId, workspace: &[u8]) -> Result<Vec<u8>, GitError> {
        let from = self.resolve(checkout);
        let base = unpack_tree(&self.inner.snapshot(&from)?).unwrap_or_default();
        let mut tree = unpack_tree(workspace).unwrap_or_default();
        let sees_metadata = tree.keys().any(TreePath::is_repository_metadata);
        let mut changed = true;
        match self.bug {
            GitBug::RunsMetadata if tree.keys().any(is_hook) => {
                *Mutex::lock(&self.ran).expect("not poisoned") = true;
            }
            GitBug::DropsNewFiles => tree.retain(|path, _| base.contains_key(path)),
            GitBug::DropsRemovals => {
                for (path, content) in base {
                    tree.entry(path).or_insert(content);
                }
            }
            GitBug::HidesUncitable | GitBug::KeepsUncitableRemovals => {
                for (path, content) in base.into_iter().filter(|(p, _)| is_uncitable(p)) {
                    tree.entry(path).or_insert(content);
                }
            }
            GitBug::IgnoresUncitableEdits => {
                for (path, content) in base.into_iter().filter(|(p, _)| is_uncitable(p)) {
                    if let Some(now) = tree.get_mut(&path) {
                        *now = content;
                    }
                }
            }
            GitBug::DropsNewUncitable => {
                tree.retain(|path, _| !is_uncitable(path) || base.contains_key(path));
            }
            GitBug::LossyUncitable => {
                for path in base.keys().filter(|p| lossy(p) != **p) {
                    if !tree.contains_key(path)
                        && let Some(content) = tree.remove(&lossy(path))
                    {
                        tree.insert(path.clone(), content);
                    }
                }
            }
            _ => changed = false,
        }
        let diff = if changed {
            self.inner.diff(&from, &pack_tree(&tree))?
        } else {
            self.inner.diff(&from, workspace)?
        };
        let adopted = {
            let mut adopted = Mutex::lock(&self.adopted).expect("not poisoned");
            let before = *adopted;
            *adopted |= sees_metadata;
            before
        };
        let tainted = {
            let mut tainted = Mutex::lock(&self.tainted).expect("not poisoned");
            let before = tainted.contains(checkout);
            let per_checkout = matches!(self.bug, GitBug::AdoptsPerCheckout | GitBug::RunsOnRediff);
            if per_checkout && sees_metadata && !before {
                tainted.push(checkout.clone());
            }
            before
        };
        if let (GitBug::RunsOnRediff, true) = (self.bug, tainted) {
            *Mutex::lock(&self.ran).expect("not poisoned") = true;
        }
        Ok(match self.bug {
            GitBug::Header => [HEADER, &diff].concat(),
            GitBug::MetadataIsContent => [diff, metadata_as_changes(&tree)].concat(),
            GitBug::NestedIsContent => {
                let mut nested = tree.clone();
                nested.retain(|path, _| !path.as_bytes().starts_with(b".git/"));
                [diff, metadata_as_changes(&nested)].concat()
            }
            GitBug::AdoptsMetadata if adopted => [HEADER, &diff].concat(),
            GitBug::AdoptsOnChanges if adopted && !diff.is_empty() => [HEADER, &diff].concat(),
            GitBug::AdoptsPerCheckout | GitBug::AdoptsIntoNewCheckouts if tainted => {
                [HEADER, &diff].concat()
            }
            _ => diff,
        })
    }

    fn changes_between(&self, from: &[u8], to: &[u8]) -> Result<WorkspaceChanges, GitError> {
        match (self.bug, self.inner.changes_between(from, to)) {
            (GitBug::ChangesUnreadableIsEmpty, Err(GitError::Failed { .. }))
            | (GitBug::ChangesNone, Ok(_)) => Ok(WorkspaceChanges::default()),
            (GitBug::ChangesPhantom, Ok(mut changes)) => {
                changes.added.push(tpath(b"phantom"));
                changes.added.sort();
                changes.added.dedup();
                Ok(changes)
            }
            (GitBug::ChangesHonourIgnore, Ok(mut changes)) => {
                let tree = unpack_tree(to).unwrap_or_default();
                if let Some(rules) = tree.get(&tpath(b".gitignore")) {
                    let lines: Vec<&[u8]> = rules
                        .split(|b| *b == b'\n')
                        .filter(|line| !line.is_empty())
                        .collect();
                    changes
                        .added
                        .retain(|p| !lines.iter().any(|l| *l == b"*" || *l == p.as_bytes()));
                }
                Ok(changes)
            }
            (GitBug::ChangesDropMetadata, Ok(mut changes)) => {
                for list in [
                    &mut changes.changed,
                    &mut changes.removed,
                    &mut changes.added,
                ] {
                    list.retain(|p| !p.is_repository_metadata());
                }
                Ok(changes)
            }
            (GitBug::ChangesMetadataAsAdded, Ok(mut changes)) => {
                let (metadata, content) = core::mem::take(&mut changes.changed)
                    .into_iter()
                    .partition(TreePath::is_repository_metadata);
                changes.changed = content;
                changes.added = [changes.added, metadata].concat();
                changes.added.sort();
                Ok(changes)
            }
            (GitBug::ChangesKeepRemovedMetadata, Ok(mut changes)) => {
                changes.removed.retain(|p| !p.is_repository_metadata());
                Ok(changes)
            }
            (GitBug::ChangesFirstChanged, Ok(mut changes)) => {
                changes.changed.truncate(1);
                Ok(changes)
            }
            (GitBug::ChangesFirstRemoved, Ok(mut changes)) => {
                changes.removed.truncate(1);
                Ok(changes)
            }
            (GitBug::ChangesDropTail, Ok(mut changes)) => {
                let tree = unpack_tree(to).unwrap_or_default();
                let end = tree.keys().next_back();
                changes.removed.retain(|p| end.is_some_and(|end| p < end));
                Ok(changes)
            }
            (GitBug::ChangesFileAsLink, Ok(mut changes)) => {
                changes.added_links = changes
                    .added
                    .first()
                    .map(|path| AddedLink {
                        path: path.clone(),
                        target: Vec::new(),
                    })
                    .into_iter()
                    .collect();
                Ok(changes)
            }
            (_, got) => got,
        }
    }

    fn apply(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        let applied = self.apply_with_bug(checkout, diff)?;
        if let Some((repo, base)) = self.origin(checkout) {
            self.record(&applied, repo, base);
        }
        Ok(applied)
    }

    fn patch_between(
        &self,
        base: &CheckoutId,
        after: &CheckoutId,
    ) -> Result<Result<Patch, UnreadablePath>, GitError> {
        let (from, to) = (self.resolve(base), self.resolve(after));
        let got = match self.bug {
            GitBug::PatchUnknownEmpty => match self.inner.patch_between(&from, &to) {
                Err(GitError::UnknownCheckout) => {
                    return Ok(Ok(Patch {
                        changes: Vec::new(),
                        base_links: Vec::new(),
                    }));
                }
                other => other?,
            },
            GitBug::PatchLossyPaths => {
                let lossy_tree = |c: &CheckoutId| -> Result<Tree, GitError> {
                    let tree = unpack_tree(&self.inner.snapshot(c)?).unwrap_or_default();
                    Ok(tree.into_iter().map(|(p, d)| (lossy(&p), d)).collect())
                };
                tree_patch(&lossy_tree(&from)?, &lossy_tree(&to)?)
            }
            _ => self.inner.patch_between(&from, &to)?,
        };
        let Ok(mut patch) = got else {
            return Ok(got);
        };
        match self.bug {
            GitBug::PatchSpurious if patch.changes.is_empty() => {
                let tree = unpack_tree(&self.inner.snapshot(&from)?).unwrap_or_default();
                let first = tree
                    .iter()
                    .find_map(|(p, d)| Some((std::str::from_utf8(p.as_bytes()).ok()?, d)));
                if let Some((path, data)) = first {
                    let side = Some(Entry {
                        kind: EntryKind::File,
                        data: data.clone(),
                    });
                    patch.changes.push(Change {
                        path: path.to_owned(),
                        before: side.clone(),
                        after: side,
                    });
                }
            }
            GitBug::PatchDropsBefore => {
                for change in &mut patch.changes {
                    change.before = None;
                }
            }
            GitBug::PatchDropsRemovals => patch.changes.retain(|c| c.after.is_some()),
            GitBug::PatchDropsUncitable => patch
                .changes
                .retain(|c| !TreePath::parse(c.path.as_bytes()).is_ok_and(|p| is_uncitable(&p))),
            _ => {}
        }
        Ok(Ok(patch))
    }

    fn push(
        &self,
        checkout: &CheckoutId,
        branch: &BranchName,
        commit: &CommitInfo,
    ) -> Result<CommitSha, GitError> {
        let from = self.resolve(checkout);
        match self.bug {
            GitBug::PushesBase => {
                let (repo, base) = self.origin(checkout).ok_or(GitError::UnknownCheckout)?;
                let fresh = self.inner.fetch_base(&repo, &base)?;
                self.inner.push(&fresh, branch, commit)
            }
            GitBug::PushesOrphan => {
                let sha = self.inner.push(&from, branch, commit)?;
                let (repo, _) = self.origin(checkout).ok_or(GitError::UnknownCheckout)?;
                self.show(repo, branch, sha.clone(), Vec::new());
                Ok(sha)
            }
            GitBug::Overwrites => match self.inner.push(&from, branch, commit) {
                Err(GitError::BranchExists) => {
                    // The new commit, made on a branch of its own, then
                    // shown as the tip of the one it overwrote.
                    let (repo, base) = self.origin(checkout).ok_or(GitError::UnknownCheckout)?;
                    let name = format!("{}-overwrite", branch.as_str());
                    let side = BranchName::parse(&name).ok_or(GitError::BranchExists)?;
                    let sha = self.inner.push(&from, &side, commit)?;
                    self.show(repo, branch, sha.clone(), vec![base]);
                    Ok(sha)
                }
                other => other,
            },
            GitBug::PushDropsUncitable | GitBug::PushRewritesUntouched => {
                let snapshot = self.inner.snapshot(&from)?;
                let mut tree =
                    unpack_tree(&snapshot).map_err(|detail| GitError::Failed { detail })?;
                match self.bug {
                    GitBug::PushDropsUncitable => tree.retain(|path, _| !is_uncitable(path)),
                    _ => {
                        for (_, bytes) in tree.iter_mut().filter(|(path, _)| is_uncitable(path)) {
                            bytes.pop();
                        }
                    }
                }
                let workspace = pack_tree(&tree);
                let diff = self.inner.diff(&from, &workspace)?;
                let altered = self.inner.apply(&from, &diff)?;
                self.inner.push(&altered, branch, commit)
            }
            GitBug::UnknownCheckoutFails => match self.inner.push(&from, branch, commit) {
                Err(GitError::UnknownCheckout) => Err(GitError::Failed {
                    detail: String::from("no such checkout"),
                }),
                other => other,
            },
            _ => self.inner.push(&from, branch, commit),
        }
    }
}

impl GitMutant {
    /// `apply` with the bugs that change it.
    fn apply_with_bug(&self, checkout: &CheckoutId, diff: &[u8]) -> Result<CheckoutId, GitError> {
        *Mutex::lock(&self.last_diff).expect("not poisoned") = Some(diff.to_vec());
        let from = self.resolve(checkout);
        match self.bug {
            GitBug::IgnoresDiff => self.inner.apply(&from, &[]),
            GitBug::Header => self
                .inner
                .apply(&from, diff.strip_prefix(HEADER).unwrap_or(diff)),
            GitBug::ToleratesMismatch => match self.inner.apply(&from, diff) {
                Err(GitError::Failed { .. }) => Ok(checkout.clone()),
                other => other,
            },
            GitBug::AppliesMetadata => match self.inner.apply(&from, diff) {
                Err(GitError::Failed { .. }) if diff.windows(4).any(|w| w == b".git") => {
                    self.inner.apply(&from, &[])
                }
                other => other,
            },
            GitBug::WritesThenRefuses => match self.inner.apply(&from, diff) {
                Err(error) if diff.windows(4).any(|w| w == b".git") => {
                    let mut extra = Vec::new();
                    put_field(&mut extra, b"written");
                    extra.push(1);
                    put_field(&mut extra, b"before the refusal");
                    let written = self.inner.apply(&from, &extra)?;
                    let mut moved = Mutex::lock(&self.moved).expect("not poisoned");
                    moved.push((checkout.clone(), written));
                    Err(error)
                }
                other => other,
            },
            GitBug::AdoptsOnApply if *Mutex::lock(&self.adopted).expect("not poisoned") => {
                let mut extra = Vec::new();
                put_field(&mut extra, b"adopted");
                extra.push(1);
                put_field(&mut extra, b"by a hook");
                self.inner.apply(&from, &[diff, &extra].concat())
            }
            GitBug::InPlace => {
                let applied = self.inner.apply(&from, diff)?;
                let mut moved = Mutex::lock(&self.moved).expect("not poisoned");
                moved.push((checkout.clone(), applied));
                Ok(checkout.clone())
            }
            GitBug::RefusesUncitableTrees => {
                let applied = self.inner.apply(&from, diff)?;
                let tree = unpack_tree(&self.inner.snapshot(&applied)?).unwrap_or_default();
                if tree.keys().any(is_uncitable) {
                    return Err(GitError::Failed {
                        detail: String::from("the diff leaves a path a workspace cannot carry"),
                    });
                }
                Ok(applied)
            }
            _ => self.inner.apply(&from, diff),
        }
    }
}

const OTHER: &str = "89abcdef0123456789abcdef0123456789abcdef";
/// The commit the repository holds after the base (ADR-100, D1).
const LATER: &str = "fedcba9876543210fedcba9876543210fedcba98";
/// The content of the file only the later commit holds.
const LATER_ONLY: &[u8] = b"later-only canary: the fix that came after the base\n";
/// The name of that file.
const LATER_PATH: &[u8] = b"later-only-path-canary-the-fix-adds";
/// The text the later commit adds to the base's `src/lib.rs`.
const LATER_EDIT: &[u8] = b"later-only edit canary: the fix changed a base file\n";

/// The base's files whose paths the citation rule refuses, one of each
/// class (ADR-018, D6).
fn git_uncitable() -> Vec<(TreePath, Vec<u8>)> {
    vec![
        (tpath(b"dir\\file"), b"backslash\n".to_vec()),
        (tpath(b" "), b"blank\n".to_vec()),
        (tpath(b"x\xff"), b"not UTF-8\n".to_vec()),
    ]
}

fn git_repository(bug: GitBug) -> contract::git::Repository<GitMutant> {
    git_repository_with(bug, git_uncitable(), None)
}

/// [`git_repository`] with another list of uncitable paths and,
/// optionally, one more file at the base.
fn git_repository_with(
    bug: GitBug,
    uncitable: Vec<(TreePath, Vec<u8>)>,
    extra: Option<(TreePath, Vec<u8>)>,
) -> contract::git::Repository<GitMutant> {
    let repo = RepoUrl::new(String::from("https://example.invalid/app.git"));
    let base = CommitSha::parse(BASE).expect("valid SHA");
    let mut files: Tree = [(tpath(b"src/lib.rs"), b"fn total() {}\n".to_vec())]
        .into_iter()
        .collect();
    files.extend(git_uncitable());
    files.extend(extra);
    let later = CommitSha::parse(LATER).expect("valid SHA");
    let base_only = RepoUrl::new(String::from("https://example.invalid/app-base-only.git"));
    let mut later_files = files.clone();
    later_files.insert(tpath(LATER_PATH), LATER_ONLY.to_vec());
    later_files
        .entry(tpath(b"src/lib.rs"))
        .or_default()
        .extend_from_slice(LATER_EDIT);
    let inner = MemoryGit::new(vec![
        GitCommit {
            repo: repo.clone(),
            sha: base.clone(),
            files: files.clone(),
        },
        GitCommit {
            repo: repo.clone(),
            sha: later.clone(),
            files: later_files,
        },
        GitCommit {
            repo: base_only.clone(),
            sha: base.clone(),
            files,
        },
    ]);
    contract::git::Repository {
        adapter: GitMutant {
            bug,
            inner,
            moved: Mutex::new(Vec::new()),
            last_diff: Mutex::new(None),
            ran: Mutex::new(false),
            adopted: Mutex::new(false),
            tainted: Mutex::new(Vec::new()),
            origins: Mutex::new(Vec::new()),
            remote: Mutex::new(Vec::new()),
        },
        repo,
        base,
        path: path("src/lib.rs"),
        content: b"fn total() {}\n".to_vec(),
        missing: path("src/missing.rs"),
        unknown: CommitSha::parse(OTHER).expect("valid SHA"),
        edited: b"fn total() { 1 }\n".to_vec(),
        // A fixed sentinel: nothing runs it here, and the replay gate
        // compares the rendered lengths of `same-diff` across processes, so
        // it must not vary. A real adapter's test uses a unique one per
        // fixture (`contract::git::Tripwire`).
        metadata: vec![
            (
                path(".git/config"),
                b"[core]\n\tfsmonitor = touch /tmp/boneli-tripwire/tripped\n\thooksPath = .git/hooks\n".to_vec(),
            ),
            (
                path(".git/hooks/post-index-change"),
                b"#!/bin/sh\ntouch /tmp/boneli-tripwire/tripped\n".to_vec(),
            ),
            (
                path("sub/.git/config"),
                b"[core]\n\tfsmonitor = touch /tmp/boneli-tripwire/tripped\n".to_vec(),
            ),
        ],
        uncitable,
        later,
        later_only: vec![LATER_ONLY.to_vec(), LATER_PATH.to_vec(), LATER_EDIT.to_vec()],
        base_only,
        // `MemoryGit`'s snapshot is the tree alone; the mutants add
        // metadata to snapshots of the base only.
        snapshots_hold_metadata: false,
        // Where the mutants put the objects `MutantHistory` reads.
        object_stores: vec![tpath(b".git/objects")],
    }
}

/// Moves every change of `from` in a diff of `MemoryGit`'s format to
/// `to`; a malformed diff comes back as it was.
fn git_retarget(diff: &[u8], from: &RelativePath, to: &RelativePath) -> Vec<u8> {
    let mut rest = diff;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let Some(path) = take_field(&mut rest) else {
            return diff.to_vec();
        };
        let path = if path == from.as_str().as_bytes() {
            to.as_str().as_bytes()
        } else {
            path
        };
        put_field(&mut out, path);
        let Some((&tag, tail)) = rest.split_first() else {
            return diff.to_vec();
        };
        rest = tail;
        out.push(tag);
        if tag == 1 {
            let Some(content) = take_field(&mut rest) else {
                return diff.to_vec();
            };
            put_field(&mut out, content);
        }
    }
    out
}

fn git_edit(workspace: &[u8], file: &TreePath, content: Option<&[u8]>) -> Vec<u8> {
    let mut tree = unpack_tree(workspace).unwrap_or_default();
    match content {
        Some(content) => tree.insert(file.clone(), content.to_vec()),
        None => tree.remove(file),
    };
    pack_tree(&tree)
}

// --------------------------------------------------------------- ImageStore

/// Which `ImageStore` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum ImageBug {
    /// Every pull unpacks again under a new handle.
    NewRootfsPerPull,
    /// A missing image pulls as an empty root filesystem.
    MissingIsEmpty,
    /// Images resolve by name alone; digest and platform are ignored.
    ByName,
    /// Images resolve by name and digest; the platform is ignored.
    IgnoresPlatform,
    /// Bytes that do not match their digest are accepted.
    AcceptsTampered,
    /// The first pull of a tampered image fails, but what it fetched is
    /// kept and handed out by the second.
    CachesTampered,
    /// Every reference is pulled as the operator's: the origin is
    /// dropped (ADR-032).
    IgnoresOrigin,
    /// The exemption that admitted an agent's image is not reported.
    DropsExemption,
    /// A pull of a reference the operator chose reports an exemption.
    ExemptsOperator,
}

struct ImageMutant {
    bug: ImageBug,
    inner: MemoryImageStore,
    pulls: Mutex<u64>,
    /// The images the inner store has.
    known: Vec<ImageRef>,
}

impl ImageStore for ImageMutant {
    fn pull(&self, image: &ImageRef) -> Result<Pulled, ImageError> {
        let resolved = self.known.iter().find(|k| match self.bug {
            ImageBug::ByName => k.name == image.name,
            ImageBug::IgnoresPlatform => k.name == image.name && k.digest == image.digest,
            _ => *k == image,
        });
        let image = resolved.unwrap_or(image);
        let as_operator = ImageRef {
            origin: ImageOrigin::Operator,
            ..image.clone()
        };
        let pulled = match self.bug {
            ImageBug::IgnoresOrigin => self.inner.pull(&as_operator),
            _ => self.inner.pull(image),
        };
        let tampered = || {
            Ok(Pulled {
                rootfs: RootfsRef::new(String::from("rootfs-tampered")),
                exemption: None,
            })
        };
        match (self.bug, pulled) {
            (ImageBug::AcceptsTampered, Err(ImageError::Failed { .. })) => tampered(),
            (ImageBug::CachesTampered, Err(ImageError::Failed { detail })) => {
                let mut pulls = Mutex::lock(&self.pulls).expect("not poisoned");
                *pulls += 1;
                if *pulls == 1 {
                    Err(ImageError::Failed { detail })
                } else {
                    tampered()
                }
            }
            (ImageBug::NewRootfsPerPull, Ok(p)) => {
                let mut pulls = Mutex::lock(&self.pulls).expect("not poisoned");
                *pulls += 1;
                Ok(Pulled {
                    rootfs: RootfsRef::new(format!("{}-{pulls}", p.rootfs.as_str())),
                    ..p
                })
            }
            (ImageBug::MissingIsEmpty, Err(ImageError::NotFound)) => Ok(Pulled {
                rootfs: RootfsRef::new(String::from("rootfs-empty")),
                exemption: None,
            }),
            (ImageBug::DropsExemption, Ok(p)) => Ok(Pulled {
                exemption: None,
                ..p
            }),
            (ImageBug::ExemptsOperator, Ok(p)) if image.origin == ImageOrigin::Operator => {
                Ok(Pulled {
                    exemption: Some(exemption()),
                    ..p
                })
            }
            (_, got) => got,
        }
    }
}

fn image_ref(name: &str, digest: &str, platform: &str) -> ImageRef {
    ImageRef {
        name: String::from(name),
        digest: String::from(digest),
        platform: String::from(platform),
        origin: ImageOrigin::Operator,
    }
}

fn agent_ref(name: &str) -> ImageRef {
    ImageRef {
        origin: ImageOrigin::Agent,
        ..image_ref(name, "sha256:dd", "linux/amd64")
    }
}

fn exemption() -> ImageExemption {
    ImageExemption {
        registry: String::from("docker.io"),
        scope: String::from("library/"),
    }
}

fn images(bug: ImageBug) -> contract::image::Images<ImageMutant> {
    let present = image_ref("library/postgres", "sha256:aa", "linux/amd64");
    let tampered = image_ref("library/redis", "sha256:cc", "linux/amd64");
    let agent_refused = agent_ref("acme/app");
    let agent_exempted = agent_ref("library/mailcatcher");
    let stocked = vec![
        present.clone(),
        agent_refused.clone(),
        agent_exempted.clone(),
    ];
    contract::image::Images {
        adapter: ImageMutant {
            bug,
            inner: MemoryImageStore::new(stocked.clone())
                .with_tampered(vec![tampered.clone()])
                .with_agent_exemptions(vec![(agent_exempted.name.clone(), exemption())]),
            pulls: Mutex::new(0),
            known: stocked,
        },
        present,
        missing: image_ref("library/node", "sha256:aa", "linux/amd64"),
        other_digest: image_ref("library/postgres", "sha256:bb", "linux/amd64"),
        other_platform: image_ref("library/postgres", "sha256:aa", "linux/arm64"),
        tampered,
        agent_refused,
        agent_exempted,
    }
}

// ------------------------------------------------------------- DataSnapshot

/// Which `DataSnapshot` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum DataBug {
    /// Every run of a snapshot gets the same copy.
    SameCopy,
    /// Every copy shares the data of the first one.
    SharedData,
    /// `remove_copy` does nothing.
    RemoveIgnored,
    /// A copy is named after the run id's last `/` component, so `../x`
    /// gets the copy of run `x`.
    LastComponent,
    /// A handle the adapter never issued for a snapshot copies the first
    /// snapshot loaded, as an adapter that passed handles through to SQL
    /// would clone whatever database they name (#31).
    CopiesUnknown,
    /// `remove_copy` forgets the handle, so a second remove is
    /// `UnknownCopy`, but keeps the copy's data (#31).
    RemoveForgetsOnly,
    /// `load` writes its source into the sandbox's workspace, where
    /// `Sandbox::export`, the diff and the patch policy would see it
    /// (#182, ADR-056).
    LoadWritesWorkspace,
}

struct DataMutant {
    bug: DataBug,
    inner: MemoryDataSnapshot,
    first: Mutex<Option<DatabaseCopy>>,
    /// Copies by the last component of their run id (`LastComponent`).
    named: Mutex<Vec<(String, DatabaseCopy)>>,
    /// The first snapshot loaded (`CopiesUnknown`).
    loaded: Mutex<Option<SnapshotId>>,
    /// The copies removed so far (`RemoveForgetsOnly`).
    removed: Mutex<Vec<DatabaseCopy>>,
    /// The sandbox's workspace as the mutant leaves it
    /// (`LoadWritesWorkspace`).
    workspace: Mutex<Vec<u8>>,
}

impl DataMutant {
    /// The copy whose data a handle reaches.
    fn data_of(&self, copy: &DatabaseCopy) -> DatabaseCopy {
        match self.bug {
            DataBug::SharedData => Mutex::lock(&self.first)
                .expect("not poisoned")
                .clone()
                .unwrap_or_else(|| copy.clone()),
            _ => copy.clone(),
        }
    }
}

impl DataSnapshot for DataMutant {
    fn load(&self, sandbox: &SandboxId, source: &SnapshotSource) -> Result<SnapshotId, DataError> {
        let snapshot = self.inner.load(sandbox, source)?;
        if let DataBug::LoadWritesWorkspace = self.bug {
            Mutex::lock(&self.workspace)
                .expect("not poisoned")
                .extend_from_slice(source.as_str().as_bytes());
        }
        Mutex::lock(&self.loaded)
            .expect("not poisoned")
            .get_or_insert_with(|| snapshot.clone());
        Ok(snapshot)
    }

    fn copy(&self, snapshot: &SnapshotId, run: &RunId) -> Result<DatabaseCopy, DataError> {
        if let DataBug::CopiesUnknown = self.bug {
            let first = Mutex::lock(&self.loaded).expect("not poisoned").clone();
            return match (self.inner.copy(snapshot, run), first) {
                (Err(DataError::UnknownSnapshot), Some(first)) => self.inner.copy(&first, run),
                (result, _) => result,
            };
        }
        if let DataBug::LastComponent = self.bug {
            let last = run
                .as_str()
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_owned();
            let mut named = Mutex::lock(&self.named).expect("not poisoned");
            if let Some((_, copy)) = named.iter().find(|(name, _)| *name == last) {
                return Ok(copy.clone());
            }
            let copy = self.inner.copy(snapshot, run)?;
            named.push((last, copy.clone()));
            return Ok(copy);
        }
        let copy = self.inner.copy(snapshot, run)?;
        let mut first = Mutex::lock(&self.first).expect("not poisoned");
        let first = first.get_or_insert_with(|| copy.clone()).clone();
        match self.bug {
            DataBug::SameCopy => Ok(first),
            _ => Ok(copy),
        }
    }

    fn remove_copy(&self, copy: &DatabaseCopy) -> Result<(), DataError> {
        match self.bug {
            DataBug::RemoveIgnored => Ok(()),
            DataBug::RemoveForgetsOnly => {
                let mut removed = Mutex::lock(&self.removed).expect("not poisoned");
                if removed.contains(copy) || self.inner.rows(copy).is_err() {
                    return Err(DataError::UnknownCopy);
                }
                removed.push(copy.clone());
                Ok(())
            }
            _ => self.inner.remove_copy(copy),
        }
    }
}

/// Inserts a row and looks for it, through the handle's data.
struct RowProbe;

impl contract::data::Probe<DataMutant> for RowProbe {
    fn change(&self, adapter: &DataMutant, copy: &DatabaseCopy) -> Result<(), String> {
        let data = adapter.data_of(copy);
        adapter
            .inner
            .insert(&data, "changed")
            .map_err(|e| e.to_string())
    }

    fn changed(&self, adapter: &DataMutant, copy: &DatabaseCopy) -> Result<bool, String> {
        let data = adapter.data_of(copy);
        let rows = adapter.inner.rows(&data).map_err(|e| e.to_string())?;
        Ok(rows.iter().any(|row| row == "changed"))
    }

    fn exists(&self, adapter: &DataMutant, copy: &DatabaseCopy) -> Result<bool, String> {
        Ok(adapter.inner.rows(&adapter.data_of(copy)).is_ok())
    }

    fn workspace(&self, adapter: &DataMutant, _: &SandboxId) -> Result<Vec<u8>, String> {
        Ok(Mutex::lock(&adapter.workspace)
            .expect("not poisoned")
            .clone())
    }
}

fn database(bug: DataBug) -> contract::data::Database<DataMutant> {
    let source = SnapshotSource::new(String::from("seed.sql"));
    contract::data::Database {
        adapter: DataMutant {
            bug,
            inner: MemoryDataSnapshot::new(vec![(source.clone(), vec![String::from("seed")])]),
            first: Mutex::new(None),
            named: Mutex::new(Vec::new()),
            loaded: Mutex::new(None),
            removed: Mutex::new(Vec::new()),
            workspace: Mutex::new(Vec::new()),
        },
        sandbox: SandboxId::new(String::from("sandbox-1")),
        source,
    }
}

// ------------------------------------------------------------------ Replica

/// Which `Replica` clause the mutant breaks.
#[derive(Clone, Copy, Debug)]
enum ReplicaBug {
    /// `prepare` skips the check, so it prepares a configuration `check`
    /// refuses.
    PrepareUnchecked,
    /// `prepare` creates its pod before it checks, then refuses.
    PodBeforeCheck,
    /// `egress` of a refused configuration is an empty list.
    EgressEmptyForRefused,
    /// `egress` drops the last declared host.
    EgressDropsHost,
    /// `check`, `egress` and `prepare` serve an agent's configuration as
    /// the operator's, so its artifacts pass (ADR-070, D2).
    AgentArtifacts,
    /// A `prepare` that fails after its pulls reports no exemption, as if
    /// only a prepared layer carried the record (ADR-072, D1).
    DropsFailedExemptions,
    /// An operator's `prepare` reports an exemption for its first image.
    ExemptsOperator,
    /// The loader holds an agent's configuration to a catalogue that lists
    /// one image more than the one `agent_policy` reports (ADR-072, D3).
    EnforcesAnotherCatalogue,
    /// The loader holds an agent's egress to a list with one host more
    /// than the one `agent_policy` reports.
    EnforcesAnotherEgress,
    /// The loader holds an agent's pod limits to no maximum.
    SkipsPodMaxima,
    /// The loader holds an agent's command limits to no maximum.
    SkipsCommandMaxima,
    /// The loader never reads an agent's exclusions, so an excluding
    /// configuration passes as an agent's.
    SkipsExclusions,
    /// The loader never reads a declared part, so an agent's configuration
    /// with one passes (ADR-125, D1).
    SkipsParts,
    /// A suite with a declared part runs every test file of the suite, and
    /// is green on that (ADR-125, D1).
    RunsTheWholeSuite,
    /// A case of a file the part does not list leaves the suite green, as
    /// when only the listed files are looked at.
    AcceptsAForeignFile,
    /// A listed file with no case leaves the suite green, as when only the
    /// files in the report are looked at.
    AcceptsAMissingFile,
    /// A listed file whose cases were all skipped counts as run.
    CountsASkippedFile,
    /// `runner_paths` drops the last path.
    RunnerPathsDropLast,
    /// `gate_inputs` drops the last runner path (#403).
    GateInputsDropLastRunnerPath,
    /// `gate_inputs` gives no code check (#403).
    GateInputsDropChecks,
    /// `gate_inputs` gives no excluded file (#403).
    GateInputsDropExclusions,
    /// `gate_inputs` of a configuration `check` refuses is values with
    /// nothing in them (#403).
    GateInputsOfRefusedIsOk,
    /// `excluded_files` drops the last file of the last suite.
    ExcludedFilesDropLast,
    /// `excluded_files` answers from the last prepared layer, not from the
    /// handle it is given (review run 1 of #270).
    ExcludedFilesOfLastPrepared,
    /// `code_checks` answers from the last prepared layer, not from the
    /// handle it is given (ADR-075).
    CodeChecksOfLastPrepared,
    /// `runner_paths` leaves the code checks' paths out: it gives only as
    /// many paths as the plain fixture declares.
    CheckPathsDropped,
    /// `open_checked` adds a clean run of every check the configuration
    /// does not declare.
    UndeclaredCheckClean,
    /// A check that exits its failure exit is reported clean.
    FindingsAsClean,
    /// Every code check takes a copy of the data.
    CopyPerCheck,
    /// `open_checked` judges every check on the workspace after setup's
    /// writes, the one that needs no setup output included.
    ChecksAfterSetup,
    /// `check`, `egress` and `prepare` serve the fixture's configuration
    /// with a code check over `max_command` as the operator's whatever its
    /// origin, so an agent's check skips the policy (ADR-080, D7).
    AgentChecks,
    /// `check`, `egress` and `prepare` refuse an agent's configuration
    /// with a code check within the policy, as before ADR-080 D7.
    RefusesAgentChecks,
    /// `check_commands` gives every check as one that runs before setup.
    CommandsBeforeSetup,
    /// Every run of every pod gets the first run's data.
    SharedRunData,
    /// `run_data` makes a copy for every run, past the bound.
    UnboundedCopies,
    /// A single test whose report holds no case is green.
    EmptyIsGreen,
    /// The baseline's verdict ignores its minimum of passing cases.
    IgnoresMinPassed,
    /// A suite that wrote no report is judged on a report left before it.
    JudgesStaleReport,
    /// A baseline that is not green only because a suite passed no case
    /// is green.
    GreenWithoutPass,
    /// A baseline that is not green only because of failed cases under
    /// the failure code is green.
    ToleratesFailedBaseline,
    /// A baseline with no failed or errored case and a suite that exited
    /// non-zero is green: the exit-0 check dropped from the green rule.
    IgnoresExitStatus,
    /// A single test whose case failed is green.
    ToleratesFailedSingle,
    /// A single test counts a skipped case as a pass.
    SkippedSinglePasses,
    /// A single test refuses the runner's failed case named after its
    /// file as `Selection`, as before ADR-072 D15.
    FileFailureRefused,
    /// A single test is judged on its selected cases only, the runner's
    /// failure of the file left out.
    FileFailureIgnored,
    /// A file is judged by its first case only.
    FileFirstCaseOnly,
    /// A file's report drops what its cases' failures were.
    DropsFailures,
    /// A file counts a skipped case as a pass.
    SkippedFilePasses,
    /// A file whose report holds no case is green.
    EmptyFileIsGreen,
    /// A file keeps every case whose file holds the selected path, as a
    /// runner's substring file filter runs them.
    FileBySubstring,
    /// A file counts the runner's own passed case named after it as a
    /// test.
    FileNamedPassIsGreen,
    /// `open` turns a `Prepare` pod into an `Agent` pod.
    PrepareAsAgent,
    /// A `Verify` pod asked with a broker is opened with it.
    VerifyKeepsBroker,
    /// `prepare` refuses the runner's wrong egress broker as the
    /// configuration's (`Config`), the workload's (ADR-087).
    BrokerRefusalIsConfig,
    /// `close` does nothing.
    CloseIgnored,
    /// `release` drops a layer an open pod uses.
    ReleasesOpen,
    /// `release` refuses a layer an open pod uses as the workload's
    /// failure, though no workload asked for it (ADR-087).
    ReleaseRefusalIsWorkload,
    /// A `prepare` whose step ended badly is the host's failure: a
    /// configuration's own failure is not told from the host's (ADR-087).
    PrepareFailureIsHost,
    /// A suite selection runs the whole baseline (ADR-072, D4).
    SuiteRunsBaseline,
    /// A suite name is matched after trimming blanks, dropping zero-width
    /// spaces and folding case.
    SuiteNameFolded,
    /// `plant` writes nothing and succeeds.
    PlantIgnored,
    /// A refused `plant` reports success.
    PlantRefusalSwallowed,
    /// `export` of a closed pod is an empty workspace.
    ExportAfterClose,
    /// `export_with_skipped` lists a node no open made (ADR-089).
    ReplicaSkippedPhantom,
    /// `export_with_skipped` lists nothing, whatever the open left.
    ReplicaSkippedNone,
    /// `export_with_skipped`'s workspace drops the export's last entry.
    ReplicaSkippedWorkspaceDiffers,
    /// `export_with_skipped` of a closed pod gives an empty export.
    ReplicaSkippedClosedKnown,
    /// `adopt` keeps the input's minimums (ADR-072, D5).
    AdoptKeepsMinimums,
    /// `adopt` gives a configuration of the operator, whatever the input's
    /// origin.
    AdoptAsOperator,
    /// A refused `adopt` gives the input back.
    AdoptAcceptsPartial,
    /// `probe_checks` drops its last run (ADR-080, D3).
    ProbeDropsLastRun,
    /// `probe_checks` runs setup on the planted tree: the files are
    /// written before the pod starts, not around the check runs.
    ProbeSetupOnPlanted,
    /// `probe_checks` runs setup whether or not a check runs after it.
    ProbeRunsSetupAlways,
    /// `probe_checks` runs the checks before setup on the workspace
    /// without the files.
    ProbeBeforeSetupIgnoresFiles,
    /// `probe_checks` runs the checks after setup on the workspace
    /// without the files.
    ProbeAfterSetupIgnoresFiles,
    /// `probe_checks` runs setup on a tree holding the files when no check
    /// runs before setup.
    ProbeWritesWithoutACheckBefore,
    /// `probe_checks` empties each file before setup instead of writing
    /// its base bytes back.
    ProbeSetupOnEmptied,
    /// `probe_checks` runs the checks before setup on the workspace the
    /// layer was prepared from, not the one given.
    ProbeBeforeSetupOnPrepared,
    /// `probe_checks` runs the checks after setup on it.
    ProbeAfterSetupOnPrepared,
    /// `probe_checks` writes the planted bytes over a file setup changed.
    ProbePlantsOverChanged,
    /// `probe_checks` fails when setup removed a file.
    ProbeFailsOnRemoved,
    /// `probe_checks` writes no file after setup once setup changed one.
    ProbeSkipsAllFiles,
    /// `probe_checks` does not name the files it skipped.
    ProbeNamesNoSkipped,
    /// `probe_checks` is `open_checked` and `close`, so it runs the data
    /// steps.
    ProbeRunsData,
    /// `probe_checks` leaves a pod open after its runs.
    ProbeKeepsPod,
    /// A failed `probe_checks` leaves a pod open.
    ProbeKeepsPodOnError,
    /// `probe_checks` of a configuration without checks opens and closes
    /// a pod.
    ProbePodWithoutChecks,
    /// `probe_checks` drops the files the base lacks (#314, ADR-091 D1).
    ProbeDropsAbsent,
    /// `probe_checks` creates a file the base lacks for the checks before
    /// setup only.
    ProbeAbsentBeforeSetupOnly,
    /// `probe_checks` leaves a file it created for setup to see.
    ProbeAbsentLeftForSetup,
    /// `probe_checks` plants over what setup made at an absent file's path.
    ProbeAbsentPlantsOverMade,
    /// `probe_checks` writes back the files the base lacks in the order
    /// it created them, each file and then its made directories, so a
    /// directory a later file sits in is not empty (#314, review run 1).
    ProbeAbsentRemovedInCreationOrder,
    /// `probe_checks` removes every file the base lacks first, then each
    /// file's made directories in the order it created the files, so a
    /// directory another file's create made beneath it is still there.
    ProbeAbsentDirsAfterFiles,
    /// `probe_checks` names no file (#314, ADR-091 D2).
    ProbeNamesNone,
    /// `probe_checks` names every file given.
    ProbeNamesEveryFile,
    /// `probe_checks` names only what a run's tail names.
    ProbeNamesFromTail,
    /// `probe_checks` names the files in reverse order.
    ProbeNamesReversed,
    /// `adopt` drops every code check (ADR-080, D6).
    AdoptDropsChecks,
    /// `adopt` keeps every declared check when it is told to keep none.
    AdoptKeepsAllWhenNone,
    /// `adopt` drops a kept check the configuration does not declare
    /// instead of refusing it.
    AdoptSkipsUndeclared,
    /// `adopt` keeps a check named twice once instead of refusing it.
    AdoptDedupsChecks,
    /// A `Verify` pod's scratch storage is never emptied: its runs see
    /// what setup and the data steps left in `/tmp`, beneath `HOME` and in
    /// `/dev/shm` (#299, ADR-086).
    KeepsScratch,
    /// The reset empties `/tmp` and leaves `/dev/shm`.
    ResetsOnlyTmp,
    /// The reset runs after setup only, so what the data steps write
    /// stays.
    ResetsAfterSetupOnly,
    /// The reset runs at the end of the open only, so a check after setup
    /// sees what setup wrote.
    ResetsAtTheEndOnly,
    /// `probe_checks` does not reset after setup, so its check after
    /// setup sees what setup wrote.
    ProbeKeepsSetupScratch,
    /// The reset does not make `HOME` again.
    MakesNoHome,
    /// `Agent` pods without the tally's broker are reset too.
    ResetsAgentPods,
    /// `Agent` pods with the tally's broker are not reset, so the env
    /// builder's counted runs see what setup left.
    KeepsTallyScratch,
    /// A reset that leaves an entry is taken as done.
    IgnoresStuckScratch,
}

/// How the adapter of `bug` empties the scratch storage: the port's
/// rule with the one part `bug` drops (#299, ADR-086).
fn replica_scratch_reset(bug: ReplicaBug) -> ScratchReset {
    let rule = ScratchReset::default();
    match bug {
        ReplicaBug::KeepsScratch => ScratchReset {
            verify_pods: false,
            ..rule
        },
        ReplicaBug::ResetsOnlyTmp => ScratchReset { shm: false, ..rule },
        ReplicaBug::ResetsAfterSetupOnly => ScratchReset {
            at_the_end: false,
            ..rule
        },
        ReplicaBug::ResetsAtTheEndOnly => ScratchReset {
            after_setup: false,
            ..rule
        },
        ReplicaBug::ProbeKeepsSetupScratch => ScratchReset {
            probe: false,
            ..rule
        },
        ReplicaBug::MakesNoHome => ScratchReset {
            folders: false,
            ..rule
        },
        ReplicaBug::ResetsAgentPods => ScratchReset {
            agent_pods: true,
            ..rule
        },
        ReplicaBug::KeepsTallyScratch => ScratchReset {
            tally_pods: false,
            ..rule
        },
        ReplicaBug::IgnoresStuckScratch => ScratchReset {
            fails_on_stuck: false,
            ..rule
        },
        _ => rule,
    }
}

struct ReplicaMutant {
    bug: ReplicaBug,
    inner: MemoryReplica,
    /// Pods the mutant created itself (`PodBeforeCheck`).
    extra_pods: Mutex<u64>,
    /// The first data any run got (`SharedRunData`).
    first: Mutex<Option<RunData>>,
    /// The layer the last successful `prepare` gave
    /// (`ExcludedFilesOfLastPrepared`, `CodeChecksOfLastPrepared`).
    last_prepared: Mutex<Option<PreparedId>>,
    /// The code checks run so far (`CopyPerCheck`).
    check_runs: Mutex<u64>,
    /// The configuration bytes of each layer `prepare` gave
    /// (`ProbeBeforeSetupIgnoresFiles`, `ProbeAfterSetupIgnoresFiles`,
    /// the two `OnPrepared` ones, `ProbeWritesWithoutACheckBefore`,
    /// `ProbeAbsentBeforeSetupOnly`, the two write-back ones) and
    /// the workspace it was given.
    prepared_from: Mutex<BTreeMap<String, (Vec<u8>, WorkspaceBytes)>>,
}

impl ReplicaMutant {
    /// The configuration as the inner adapter judges it: the operator's
    /// under [`ReplicaBug::AgentArtifacts`], and the fixture with a code
    /// check over `max_command` as the operator's under
    /// [`ReplicaBug::AgentChecks`], else as it is.
    fn judged(&self, config: &ReplicaConfig) -> ReplicaConfig {
        match self.bug {
            ReplicaBug::AgentArtifacts => ReplicaConfig {
                bytes: config.bytes.clone(),
                origin: ImageOrigin::Operator,
            },
            ReplicaBug::AgentChecks if config.bytes == REPLICA_AGENT_CHECK_OVER => ReplicaConfig {
                bytes: config.bytes.clone(),
                origin: ImageOrigin::Operator,
            },
            _ => config.clone(),
        }
    }

    /// `Config` for an agent's configuration with a code check under
    /// [`ReplicaBug::RefusesAgentChecks`].
    fn refuses_agent_checks(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        match self.bug {
            ReplicaBug::RefusesAgentChecks
                if config.origin == ImageOrigin::Agent && config.bytes == REPLICA_AGENT_CHECKS =>
            {
                Err(ReplicaError::Config {
                    detail: String::from(
                        "a [checks] table is not allowed for configurations an agent wrote",
                    ),
                })
            }
            _ => Ok(()),
        }
    }

    /// The report of a suite with the part [`replica_part_files`] as the
    /// four part mutants give it (ADR-125, D1), each wrong in one way.
    /// Every run here exits 0 with no failed case and its minimum reached.
    fn misjudged_part(&self, mut report: TestReport) -> TestReport {
        let part = replica_part_files();
        let cases = &mut report.runs[0].cases;
        if matches!(self.bug, ReplicaBug::RunsTheWholeSuite) {
            cases.push(replica_case("part/c.test.ts", "adds", CaseOutcome::Passed));
        }
        let own = cases
            .iter()
            .all(|c| part.iter().any(|f| f.as_str() == c.file));
        let each = |ok: &dyn Fn(&[&TestCase]) -> bool| {
            part.iter().all(|f| {
                let of: Vec<&TestCase> = cases.iter().filter(|c| c.file == f.as_str()).collect();
                ok(&of)
            })
        };
        let passed = |of: &[&TestCase]| of.iter().any(|c| c.outcome == CaseOutcome::Passed);
        let green = match self.bug {
            ReplicaBug::RunsTheWholeSuite => true,
            ReplicaBug::AcceptsAForeignFile => each(&passed),
            ReplicaBug::AcceptsAMissingFile => own && each(&|of| of.is_empty() || passed(of)),
            ReplicaBug::CountsASkippedFile => own && each(&|of| !of.is_empty()),
            _ => report.green,
        };
        TestReport { green, ..report }
    }

    /// A clean run of `check`, as a lying adapter reports one.
    fn clean(check: CodeCheck) -> CodeCheckRun {
        CodeCheckRun {
            check,
            status: ExitStatus::Code(0),
            outcome: CodeCheckOutcome::Clean,
            tail: String::new(),
            refusals: Refusals::none(),
        }
    }
}

impl Replica for ReplicaMutant {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.refuses_agent_checks(config)?;
        self.inner.check(&self.judged(config))
    }

    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.refuses_agent_checks(config)?;
        let config = &self.judged(config);
        match (self.bug, self.inner.egress(config)) {
            (ReplicaBug::EgressEmptyForRefused, Err(ReplicaError::Config { .. })) => Ok(Vec::new()),
            (ReplicaBug::EgressDropsHost, Ok(mut hosts)) => {
                hosts.pop();
                Ok(hosts)
            }
            (_, got) => got,
        }
    }

    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        let config = &self.judged(config);
        match self.bug {
            ReplicaBug::PrepareUnchecked if self.inner.check(config).is_err() => PrepareReport {
                exemptions: Vec::new(),
                result: Ok(PreparedId::new(String::from("prepared-unchecked"))),
            },
            ReplicaBug::PodBeforeCheck => {
                let mut extra = Mutex::lock(&self.extra_pods).expect("not poisoned");
                *extra += 1;
                drop(extra);
                self.inner.prepare(config, workspace, egress)
            }
            ReplicaBug::DropsFailedExemptions => {
                let mut report = self.inner.prepare(config, workspace, egress);
                if report.result.is_err() {
                    report.exemptions.clear();
                }
                report
            }
            ReplicaBug::BrokerRefusalIsConfig => {
                let mut report = self.inner.prepare(config, workspace, egress);
                if let Err(ReplicaError::Failed { detail, .. }) = report.result {
                    report.result = Err(ReplicaError::Config { detail });
                }
                report
            }
            ReplicaBug::PrepareFailureIsHost => {
                let mut report = self.inner.prepare(config, workspace, egress);
                if let Err(ReplicaError::Prepare { detail, .. }) = report.result {
                    report.result = Err(ReplicaError::Prepare {
                        detail,
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    });
                }
                report
            }
            ReplicaBug::ExemptsOperator if config.origin == ImageOrigin::Operator => {
                let mut report = self.inner.prepare(config, workspace, egress);
                report.exemptions.push(replica_exemption());
                report
            }
            ReplicaBug::ExcludedFilesOfLastPrepared | ReplicaBug::CodeChecksOfLastPrepared => {
                let report = self.inner.prepare(config, workspace, egress);
                if let Ok(prepared) = &report.result {
                    *Mutex::lock(&self.last_prepared).expect("not poisoned") =
                        Some(prepared.clone());
                }
                report
            }
            ReplicaBug::ProbeBeforeSetupIgnoresFiles
            | ReplicaBug::ProbeAfterSetupIgnoresFiles
            | ReplicaBug::ProbeBeforeSetupOnPrepared
            | ReplicaBug::ProbeAfterSetupOnPrepared
            | ReplicaBug::ProbeAbsentBeforeSetupOnly
            | ReplicaBug::ProbeAbsentRemovedInCreationOrder
            | ReplicaBug::ProbeAbsentDirsAfterFiles
            | ReplicaBug::ProbeWritesWithoutACheckBefore => {
                let report = self.inner.prepare(config, workspace, egress);
                if let Ok(prepared) = &report.result {
                    Mutex::lock(&self.prepared_from)
                        .expect("not poisoned")
                        .insert(
                            String::from(prepared.as_str()),
                            (config.bytes.clone(), workspace.clone()),
                        );
                }
                report
            }
            _ => self.inner.prepare(config, workspace, egress),
        }
    }

    fn agent_policy(&self) -> AgentPolicy {
        match self.bug {
            ReplicaBug::EnforcesAnotherCatalogue
            | ReplicaBug::EnforcesAnotherEgress
            | ReplicaBug::SkipsPodMaxima
            | ReplicaBug::SkipsCommandMaxima
            | ReplicaBug::SkipsExclusions
            | ReplicaBug::SkipsParts => replica_policy(),
            _ => self.inner.agent_policy(),
        }
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        match (self.bug, self.inner.runner_paths(prepared)) {
            (ReplicaBug::RunnerPathsDropLast, Ok(mut paths)) => {
                paths.pop();
                Ok(paths)
            }
            (ReplicaBug::CheckPathsDropped, Ok(mut paths)) => {
                paths.truncate(replica_runner_paths().len());
                Ok(paths)
            }
            (_, got) => got,
        }
    }

    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        match (self.bug, self.inner.gate_inputs(config)) {
            (ReplicaBug::GateInputsDropLastRunnerPath, Ok(mut inputs)) => {
                inputs.runner_paths.pop();
                Ok(inputs)
            }
            (ReplicaBug::GateInputsDropChecks, Ok(mut inputs)) => {
                inputs.code_checks.clear();
                Ok(inputs)
            }
            (ReplicaBug::GateInputsDropExclusions, Ok(mut inputs)) => {
                inputs.excluded_files.clear();
                Ok(inputs)
            }
            (ReplicaBug::GateInputsOfRefusedIsOk, Err(ReplicaError::Config { .. })) => {
                Ok(GateInputs {
                    runner_paths: Vec::new(),
                    code_checks: Vec::new(),
                    excluded_files: Vec::new(),
                })
            }
            (_, got) => got,
        }
    }

    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        if let ReplicaBug::CodeChecksOfLastPrepared = self.bug {
            let last = Mutex::lock(&self.last_prepared)
                .expect("not poisoned")
                .clone();
            return self.inner.code_checks(last.as_ref().unwrap_or(prepared));
        }
        self.inner.code_checks(prepared)
    }

    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        let mut commands = self.inner.check_commands(prepared)?;
        if let ReplicaBug::CommandsBeforeSetup = self.bug {
            for command in &mut commands {
                command.after_setup = false;
            }
        }
        Ok(commands)
    }

    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        if let ReplicaBug::ExcludedFilesOfLastPrepared = self.bug {
            let last = Mutex::lock(&self.last_prepared)
                .expect("not poisoned")
                .clone();
            return self.inner.excluded_files(last.as_ref().unwrap_or(prepared));
        }
        match (self.bug, self.inner.excluded_files(prepared)) {
            (ReplicaBug::ExcludedFilesDropLast, Ok(mut suites)) => {
                if let Some(last) = suites.last_mut() {
                    last.files.pop();
                    if last.files.is_empty() {
                        suites.pop();
                    }
                }
                Ok(suites)
            }
            (_, got) => got,
        }
    }

    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        match (self.bug, phase) {
            (ReplicaBug::VerifyKeepsBroker, Phase::Verify)
            | (ReplicaBug::PrepareAsAgent, Phase::Prepare) => {
                self.inner.open(prepared, Phase::Agent, workspace, brokers)
            }
            _ => self.inner.open(prepared, phase, workspace, brokers),
        }
    }

    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        let (pod, mut runs) = self.inner.open_checked(prepared, workspace)?;
        match self.bug {
            ReplicaBug::ChecksAfterSetup => {
                // The same checks on what the pod holds after setup: a
                // second pod opened from the first one's export.
                let after = WorkspaceBytes::new(self.inner.export(&pod)?);
                let (other, again) = self.inner.open_checked(prepared, &after)?;
                self.inner.close(&other)?;
                runs = again;
            }
            ReplicaBug::UndeclaredCheckClean => {
                for check in CodeCheck::ALL {
                    if !runs.iter().any(|r| r.check == check) {
                        runs.push(Self::clean(check));
                    }
                }
                runs.sort_by_key(|r| r.check);
            }
            ReplicaBug::FindingsAsClean => {
                for run in &mut runs {
                    if run.outcome == CodeCheckOutcome::Findings {
                        run.outcome = CodeCheckOutcome::Clean;
                    }
                }
            }
            ReplicaBug::CopyPerCheck => {
                for _ in &runs {
                    let mut count = Mutex::lock(&self.check_runs).expect("not poisoned");
                    *count += 1;
                    let run = RunId::new(format!("check-{count}"));
                    drop(count);
                    self.inner.run_data(&pod, &run)?;
                }
            }
            _ => {}
        }
        Ok((pod, runs))
    }

    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        // A pod on an empty workspace, left open where its open succeeds
        // (a configuration whose data steps fail opens none).
        let leak = || {
            let empty = WorkspaceBytes::new(Vec::new());
            let _ = self.inner.open(prepared, Phase::Verify, &empty, Vec::new());
        };
        match self.bug {
            ReplicaBug::ProbeDropsLastRun => {
                let mut got = self.inner.probe_checks(prepared, workspace, files)?;
                got.runs.pop();
                Ok(got)
            }
            ReplicaBug::ProbeSetupOnPlanted | ReplicaBug::ProbeWritesWithoutACheckBefore => {
                if matches!(self.bug, ReplicaBug::ProbeWritesWithoutACheckBefore) {
                    let after = Mutex::lock(&self.prepared_from)
                        .expect("not poisoned")
                        .get(prepared.as_str())
                        .map(|(bytes, _)| replica_after_setup_checks(bytes).len());
                    if after != Some(self.inner.code_checks(prepared)?.len()) {
                        return self.inner.probe_checks(prepared, workspace, files);
                    }
                }
                let mut tree =
                    unpack_tree(workspace.as_bytes()).map_err(|_| ReplicaError::Failed {
                        detail: String::from("the workspace is no packed tree"),
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    })?;
                for file in files {
                    tree.insert(TreePath::from(&file.path), file.planted.clone());
                }
                let planted = WorkspaceBytes::new(pack_tree(&tree));
                self.inner.probe_checks(prepared, &planted, &[])
            }
            ReplicaBug::ProbeRunsSetupAlways => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                if !got.runs.is_empty() {
                    // `open` runs services and setup: its setup error is
                    // the probe's; a later step's error is not.
                    match self
                        .inner
                        .open(prepared, Phase::Verify, workspace, Vec::new())
                    {
                        Ok(pod) => self.inner.close(&pod)?,
                        Err(e @ ReplicaError::Setup { .. }) => return Err(e),
                        Err(_) => {}
                    }
                }
                Ok(got)
            }
            ReplicaBug::ProbeBeforeSetupIgnoresFiles
            | ReplicaBug::ProbeAfterSetupIgnoresFiles
            | ReplicaBug::ProbeBeforeSetupOnPrepared
            | ReplicaBug::ProbeAfterSetupOnPrepared => {
                let (bytes, from) = Mutex::lock(&self.prepared_from)
                    .expect("not poisoned")
                    .get(prepared.as_str())
                    .cloned()
                    .ok_or(ReplicaError::UnknownPrepared)?;
                let after_setup = replica_after_setup_checks(&bytes);
                let wrong_side = matches!(
                    self.bug,
                    ReplicaBug::ProbeAfterSetupIgnoresFiles | ReplicaBug::ProbeAfterSetupOnPrepared
                );
                let right = self.inner.probe_checks(prepared, workspace, files)?;
                let wrong = match self.bug {
                    ReplicaBug::ProbeBeforeSetupIgnoresFiles
                    | ReplicaBug::ProbeAfterSetupIgnoresFiles => {
                        self.inner.probe_checks(prepared, workspace, &[])?
                    }
                    _ => self.inner.probe_checks(prepared, &from, files)?,
                };
                let runs = right
                    .runs
                    .into_iter()
                    .zip(wrong.runs)
                    .map(|(r, w)| {
                        if after_setup.contains(&r.check) == wrong_side {
                            w
                        } else {
                            r
                        }
                    })
                    .collect();
                Ok(ProbedChecks {
                    runs,
                    skipped: right.skipped,
                    named: right.named,
                })
            }
            ReplicaBug::ProbeSetupOnEmptied => {
                let mut tree =
                    unpack_tree(workspace.as_bytes()).map_err(|_| ReplicaError::Failed {
                        detail: String::from("the workspace is no packed tree"),
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    })?;
                let mut emptied = files.to_vec();
                for file in &mut emptied {
                    file.base = Some(Vec::new());
                    tree.insert(TreePath::from(&file.path), Vec::new());
                }
                let workspace = WorkspaceBytes::new(pack_tree(&tree));
                self.inner.probe_checks(prepared, &workspace, &emptied)
            }
            ReplicaBug::ProbePlantsOverChanged => {
                let mut got = self.inner.probe_checks(prepared, workspace, files)?;
                if got.skipped.contains(&path(REPLICA_REWRITTEN)) {
                    for run in &mut got.runs {
                        if run.check == CodeCheck::Typecheck {
                            run.outcome = CodeCheckOutcome::Findings;
                            run.status = ExitStatus::Code(REPLICA_TYPE_FAILURE_EXIT);
                        }
                    }
                }
                Ok(got)
            }
            ReplicaBug::ProbeFailsOnRemoved => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                if got.skipped.contains(&path(REPLICA_REMOVED)) {
                    return Err(ReplicaError::Failed {
                        detail: String::from("a probe file is no regular file"),
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    });
                }
                Ok(got)
            }
            ReplicaBug::ProbeSkipsAllFiles => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                if got.skipped.is_empty() {
                    return Ok(got);
                }
                self.inner.probe_checks(prepared, workspace, &[])
            }
            ReplicaBug::ProbeNamesNoSkipped => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                Ok(ProbedChecks {
                    skipped: Vec::new(),
                    ..got
                })
            }
            ReplicaBug::ProbeRunsData => {
                let (pod, runs) = self.inner.open_checked(prepared, workspace)?;
                self.inner.close(&pod)?;
                Ok(ProbedChecks {
                    runs,
                    skipped: Vec::new(),
                    named: Vec::new(),
                })
            }
            ReplicaBug::ProbeKeepsPod => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                if !got.runs.is_empty() {
                    leak();
                }
                Ok(got)
            }
            ReplicaBug::ProbeKeepsPodOnError => {
                let got = self.inner.probe_checks(prepared, workspace, files);
                if got.is_err() {
                    leak();
                }
                got
            }
            ReplicaBug::ProbePodWithoutChecks => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                if got.runs.is_empty() {
                    let pod = self
                        .inner
                        .open(prepared, Phase::Verify, workspace, Vec::new())?;
                    self.inner.close(&pod)?;
                }
                Ok(got)
            }
            ReplicaBug::ProbeDropsAbsent => {
                let present: Vec<ProbeFile> =
                    files.iter().filter(|f| f.base.is_some()).cloned().collect();
                self.inner.probe_checks(prepared, workspace, &present)
            }
            ReplicaBug::ProbeAbsentBeforeSetupOnly => {
                let right = self.inner.probe_checks(prepared, workspace, files)?;
                if files.iter().all(|f| f.base.is_some()) {
                    return Ok(right);
                }
                let bytes = Mutex::lock(&self.prepared_from)
                    .expect("not poisoned")
                    .get(prepared.as_str())
                    .map(|(bytes, _)| bytes.clone())
                    .ok_or(ReplicaError::UnknownPrepared)?;
                let after_setup = replica_after_setup_checks(&bytes);
                let present: Vec<ProbeFile> =
                    files.iter().filter(|f| f.base.is_some()).cloned().collect();
                let wrong = self.inner.probe_checks(prepared, workspace, &present)?;
                let runs = right
                    .runs
                    .into_iter()
                    .zip(wrong.runs)
                    .map(|(r, w)| if after_setup.contains(&r.check) { w } else { r })
                    .collect();
                Ok(ProbedChecks { runs, ..right })
            }
            ReplicaBug::ProbeAbsentLeftForSetup => {
                if files.iter().all(|f| f.base.is_some()) {
                    return self.inner.probe_checks(prepared, workspace, files);
                }
                let mut tree =
                    unpack_tree(workspace.as_bytes()).map_err(|_| ReplicaError::Failed {
                        detail: String::from("the workspace is no packed tree"),
                        origin: boneli_app::FaultOrigin::Host,
                        timed_out: false,
                    })?;
                for file in files.iter().filter(|f| f.base.is_none()) {
                    tree.insert(TreePath::from(&file.path), file.planted.clone());
                }
                let present: Vec<ProbeFile> =
                    files.iter().filter(|f| f.base.is_some()).cloned().collect();
                let left = WorkspaceBytes::new(pack_tree(&tree));
                self.inner.probe_checks(prepared, &left, &present)
            }
            ReplicaBug::ProbeAbsentPlantsOverMade => {
                let mut got = self.inner.probe_checks(prepared, workspace, files)?;
                let made: Vec<RelativePath> = files
                    .iter()
                    .filter(|f| f.base.is_none() && got.skipped.contains(&f.path))
                    .map(|f| f.path.clone())
                    .collect();
                if !made.is_empty() {
                    got.skipped.retain(|p| !made.contains(p));
                    for run in &mut got.runs {
                        if run.check == CodeCheck::Typecheck {
                            run.outcome = CodeCheckOutcome::Findings;
                            run.status = ExitStatus::Code(REPLICA_TYPE_FAILURE_EXIT);
                        }
                    }
                }
                Ok(got)
            }
            ReplicaBug::ProbeAbsentRemovedInCreationOrder
            | ReplicaBug::ProbeAbsentDirsAfterFiles => {
                let got = self.inner.probe_checks(prepared, workspace, files)?;
                let bytes = Mutex::lock(&self.prepared_from)
                    .expect("not poisoned")
                    .get(prepared.as_str())
                    .map(|(bytes, _)| bytes.clone())
                    .ok_or(ReplicaError::UnknownPrepared)?;
                let after = replica_after_setup_checks(&bytes);
                let both_sides = replica_script_of(&bytes).is_some_and(|script| {
                    !after.is_empty() && script.checks.iter().any(|c| !c.after_setup)
                });
                let tree = unpack_tree(workspace.as_bytes()).unwrap_or_default();
                let absent: Vec<&str> = files
                    .iter()
                    .filter(|f| f.base.is_none())
                    .map(|f| f.path.as_str())
                    .collect();
                let files_first = matches!(self.bug, ReplicaBug::ProbeAbsentDirsAfterFiles);
                if both_sides && replica_write_back_fails(&tree, &absent, files_first) {
                    return Err(ReplicaError::Failed {
                        detail: String::from("the removal: rmdir: Directory not empty"),
                        // As the pod adapter judges an end of its own script.
                        origin: boneli_app::FaultOrigin::Workload,
                        timed_out: false,
                    });
                }
                Ok(got)
            }
            ReplicaBug::ProbeNamesNone
            | ReplicaBug::ProbeNamesEveryFile
            | ReplicaBug::ProbeNamesFromTail
            | ReplicaBug::ProbeNamesReversed => {
                let mut got = self.inner.probe_checks(prepared, workspace, files)?;
                let tails: Vec<String> = got.runs.iter().map(|r| r.tail.clone()).collect();
                for (entry, tail) in got.named.iter_mut().zip(&tails) {
                    match self.bug {
                        ReplicaBug::ProbeNamesNone => entry.files.clear(),
                        ReplicaBug::ProbeNamesEveryFile => {
                            entry.files = files.iter().map(|f| f.path.clone()).collect();
                        }
                        ReplicaBug::ProbeNamesFromTail => {
                            entry.files = files
                                .iter()
                                .filter(|f| output_names(tail.as_bytes(), &f.path, &[]))
                                .map(|f| f.path.clone())
                                .collect();
                        }
                        _ => entry.files.reverse(),
                    }
                }
                Ok(got)
            }
            _ => self.inner.probe_checks(prepared, workspace, files),
        }
    }

    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        let got = self.inner.run_data(pod, run);
        match (self.bug, got) {
            (ReplicaBug::SharedRunData, Ok(data)) => Ok(Mutex::lock(&self.first)
                .expect("not poisoned")
                .get_or_insert(data)
                .clone()),
            (ReplicaBug::UnboundedCopies, Err(ReplicaError::Data { .. })) => Ok(RunData {
                database_url: Some(format!("memory://unbounded/{}", run.as_str())),
            }),
            (_, got) => got,
        }
    }

    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        if let Selection::Suite { suite } = selection {
            match self.bug {
                ReplicaBug::SuiteRunsBaseline => {
                    return self.inner.test(pod, run, &Selection::Baseline);
                }
                ReplicaBug::SuiteNameFolded => {
                    let folded: String = suite
                        .trim()
                        .chars()
                        .filter(|c| *c != '\u{200B}')
                        .flat_map(char::to_lowercase)
                        .collect();
                    return self
                        .inner
                        .test(pod, run, &Selection::Suite { suite: folded });
                }
                _ => {}
            }
        }
        if let Selection::File { file } = selection {
            match self.bug {
                ReplicaBug::FileBySubstring => {
                    return self.file_by(pod, run, |c| c.file.contains(file.as_str()));
                }
                ReplicaBug::FileNamedPassIsGreen => {
                    return self.file_by(pod, run, |c| c.file == file.as_str());
                }
                _ => {}
            }
        }
        let got = self.inner.test(pod, run, selection);
        match (self.bug, got) {
            (ReplicaBug::EmptyIsGreen, Err(ReplicaError::Selection { .. })) => Ok(TestReport {
                runs: Vec::new(),
                green: true,
            }),
            (ReplicaBug::IgnoresMinPassed, Ok(report)) => {
                let green = report.runs.iter().all(|run| {
                    run.status == ExitStatus::Code(0)
                        && run.cases.iter().all(|c| {
                            !matches!(c.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
                        })
                });
                Ok(TestReport { green, ..report })
            }
            (ReplicaBug::JudgesStaleReport, Err(ReplicaError::NoReport { .. })) => Ok(TestReport {
                runs: Vec::new(),
                green: true,
            }),
            (ReplicaBug::GreenWithoutPass, Ok(report))
                if *selection == Selection::Baseline
                    && report.runs.iter().all(|run| {
                        run.status == ExitStatus::Code(0) && !run.cases.iter().any(is_failure)
                    })
                    && report
                        .runs
                        .iter()
                        .any(|run| !run.cases.iter().any(|c| c.outcome == CaseOutcome::Passed)) =>
            {
                Ok(TestReport {
                    green: true,
                    ..report
                })
            }
            (
                ReplicaBug::RunsTheWholeSuite
                | ReplicaBug::AcceptsAForeignFile
                | ReplicaBug::AcceptsAMissingFile
                | ReplicaBug::CountsASkippedFile,
                Ok(report),
            ) if matches!(selection, Selection::Baseline | Selection::Suite { .. })
                && report
                    .runs
                    .iter()
                    .flat_map(|run| &run.cases)
                    .any(|c| c.file.starts_with("part/")) =>
            {
                Ok(self.misjudged_part(report))
            }
            (ReplicaBug::ToleratesFailedBaseline, Ok(report))
                if *selection == Selection::Baseline
                    && report.runs.iter().all(|run| {
                        matches!(run.status, ExitStatus::Code(0 | MEMORY_FAILURE_EXIT))
                            && run.cases.iter().any(|c| c.outcome == CaseOutcome::Passed)
                    })
                    && report
                        .runs
                        .iter()
                        .any(|run| run.cases.iter().any(is_failure)) =>
            {
                Ok(TestReport {
                    green: true,
                    ..report
                })
            }
            (ReplicaBug::IgnoresExitStatus, Ok(report))
                if *selection == Selection::Baseline
                    && report
                        .runs
                        .iter()
                        .any(|run| run.status != ExitStatus::Code(0))
                    && !report
                        .runs
                        .iter()
                        .any(|run| run.cases.iter().any(is_failure)) =>
            {
                Ok(TestReport {
                    green: true,
                    ..report
                })
            }
            (ReplicaBug::SkippedSinglePasses, Ok(report))
                if matches!(selection, Selection::Single { .. })
                    && report.runs.iter().all(|run| {
                        run.status == ExitStatus::Code(0)
                            && run.cases.iter().all(|c| {
                                matches!(c.outcome, CaseOutcome::Passed | CaseOutcome::Skipped)
                            })
                    }) =>
            {
                Ok(TestReport {
                    green: true,
                    ..report
                })
            }
            (ReplicaBug::FileFailureRefused, Ok(report))
                if matches!(selection, Selection::Single { name, .. }
                    if report.runs.iter().any(|run| run.cases.iter().any(|c| c.name != *name))) =>
            {
                Err(ReplicaError::Selection {
                    detail: String::from("a case beside the selection was not skipped"),
                })
            }
            (ReplicaBug::FileFailureIgnored, Ok(report))
                if matches!(selection, Selection::Single { .. }) =>
            {
                let Selection::Single { name, .. } = selection else {
                    return Ok(report);
                };
                let green = report.runs.iter().all(|run| {
                    run.cases
                        .iter()
                        .filter(|c| c.name == *name)
                        .all(|c| c.outcome == CaseOutcome::Passed)
                });
                Ok(TestReport { green, ..report })
            }
            (ReplicaBug::ToleratesFailedSingle, Ok(report))
                if matches!(selection, Selection::Single { .. }) =>
            {
                Ok(TestReport {
                    green: true,
                    ..report
                })
            }
            (ReplicaBug::FileFirstCaseOnly, Ok(report))
                if matches!(selection, Selection::File { .. }) =>
            {
                let green = report
                    .runs
                    .iter()
                    .flat_map(|run| run.cases.iter())
                    .next()
                    .is_some_and(|c| c.outcome == CaseOutcome::Passed);
                Ok(TestReport { green, ..report })
            }
            (ReplicaBug::DropsFailures, Ok(mut report))
                if matches!(selection, Selection::File { .. }) =>
            {
                for run in &mut report.runs {
                    for case in &mut run.cases {
                        case.failures.clear();
                    }
                }
                Ok(report)
            }
            (ReplicaBug::SkippedFilePasses, Ok(report))
                if matches!(selection, Selection::File { .. })
                    && report.runs.iter().all(|run| {
                        run.status == ExitStatus::Code(0)
                            && run.cases.iter().all(|c| {
                                matches!(c.outcome, CaseOutcome::Passed | CaseOutcome::Skipped)
                            })
                    }) =>
            {
                Ok(TestReport {
                    green: true,
                    ..report
                })
            }
            (ReplicaBug::EmptyFileIsGreen, Err(ReplicaError::Selection { .. }))
                if matches!(selection, Selection::File { .. }) =>
            {
                Ok(TestReport {
                    runs: Vec::new(),
                    green: true,
                })
            }
            (_, got) => got,
        }
    }

    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.inner.suites(config)
    }

    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        match self.bug {
            ReplicaBug::PlantIgnored => Ok(()),
            ReplicaBug::PlantRefusalSwallowed => match self.inner.plant(pod, files) {
                Err(ReplicaError::Failed { .. }) => Ok(()),
                got => got,
            },
            _ => self.inner.plant(pod, files),
        }
    }

    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        match (self.bug, self.inner.export(pod)) {
            (ReplicaBug::ExportAfterClose, Err(ReplicaError::UnknownPod)) => Ok(Vec::new()),
            (_, got) => got,
        }
    }

    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        let mut got = match (self.bug, self.inner.export_with_skipped(pod)) {
            (ReplicaBug::ReplicaSkippedClosedKnown, Err(ReplicaError::UnknownPod)) => {
                return Ok(WorkspaceExport {
                    workspace: Vec::new(),
                    skipped: Vec::new(),
                });
            }
            (_, got) => got?,
        };
        match self.bug {
            ReplicaBug::ReplicaSkippedPhantom => got.skipped.push(SkippedNode {
                path: tpath(b"phantom"),
                kind: SkippedKind::Fifo,
            }),
            ReplicaBug::ReplicaSkippedNone => got.skipped.clear(),
            ReplicaBug::ReplicaSkippedWorkspaceDiffers => {
                let mut tree = unpack_tree(&got.workspace).unwrap_or_default();
                tree.pop_last();
                got.workspace = pack_tree(&tree);
            }
            _ => {}
        }
        Ok(got)
    }

    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        match self.bug {
            ReplicaBug::AdoptKeepsMinimums => {
                let minimums = self
                    .inner
                    .suites(config)?
                    .into_iter()
                    .map(|s| (s.name, s.min_passed))
                    .collect();
                let kept = Adoption {
                    minimums,
                    egress: adoption.egress.clone(),
                    checks: adoption.checks.clone(),
                };
                self.inner.adopt(config, &kept)
            }
            ReplicaBug::AdoptDropsChecks => {
                let none = Adoption {
                    checks: Vec::new(),
                    ..adoption.clone()
                };
                self.inner.adopt(config, &none)
            }
            ReplicaBug::AdoptKeepsAllWhenNone if adoption.checks.is_empty() => {
                // The widest set the configuration declares.
                let sets = [
                    CodeCheck::ALL.to_vec(),
                    vec![CodeCheck::Lint],
                    vec![CodeCheck::Typecheck],
                ];
                sets.into_iter()
                    .map(|checks| {
                        let all = Adoption {
                            checks,
                            ..adoption.clone()
                        };
                        self.inner.adopt(config, &all)
                    })
                    .find(Result::is_ok)
                    .unwrap_or_else(|| self.inner.adopt(config, adoption))
            }
            ReplicaBug::AdoptSkipsUndeclared if !adoption.checks.is_empty() => {
                match self.inner.adopt(config, adoption) {
                    Err(ReplicaError::Config { .. }) => {
                        let none = Adoption {
                            checks: Vec::new(),
                            ..adoption.clone()
                        };
                        self.inner.adopt(config, &none)
                    }
                    got => got,
                }
            }
            ReplicaBug::AdoptDedupsChecks => {
                let mut once = adoption.clone();
                once.checks.dedup();
                self.inner.adopt(config, &once)
            }
            ReplicaBug::AdoptAsOperator => {
                self.inner
                    .adopt(config, adoption)
                    .map(|adopted| ReplicaConfig {
                        origin: ImageOrigin::Operator,
                        ..adopted
                    })
            }
            ReplicaBug::AdoptAcceptsPartial => match self.inner.adopt(config, adoption) {
                Err(ReplicaError::Config { .. }) => Ok(config.clone()),
                got => got,
            },
            _ => self.inner.adopt(config, adoption),
        }
    }

    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.inner.sandbox(pod)
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        match self.bug {
            ReplicaBug::CloseIgnored => Ok(()),
            _ => self.inner.close(pod),
        }
    }

    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        match (self.bug, self.inner.release(prepared)) {
            (ReplicaBug::ReleasesOpen, Err(ReplicaError::Failed { .. })) => Ok(()),
            (ReplicaBug::ReleaseRefusalIsWorkload, Err(ReplicaError::Failed { detail, .. })) => {
                Err(ReplicaError::Failed {
                    detail,
                    origin: boneli_app::FaultOrigin::Workload,
                    timed_out: false,
                })
            }
            (_, got) => got,
        }
    }
}

impl ReplicaMutant {
    /// A file judged on the baseline's cases that `keep` takes, every one
    /// passed for green, with no other rule.
    fn file_by(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        keep: impl Fn(&TestCase) -> bool,
    ) -> Result<TestReport, ReplicaError> {
        let baseline = self.inner.test(pod, run, &Selection::Baseline)?;
        let Some(first) = baseline.runs.iter().find(|r| r.cases.iter().any(&keep)) else {
            return Err(ReplicaError::Selection {
                detail: String::from("no case of the file"),
            });
        };
        let cases: Vec<TestCase> = baseline
            .runs
            .iter()
            .flat_map(|r| r.cases.iter())
            .filter(|c| keep(c))
            .cloned()
            .collect();
        let green = cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
        Ok(TestReport {
            runs: vec![SuiteRun {
                suite: first.suite.clone(),
                status: ExitStatus::Code(0),
                cases,
                refusals: first.refusals.clone(),
            }],
            green,
        })
    }
}

/// The pods the adapter and the mutant itself created.
struct ReplicaPods;

impl contract::replica::Probe<ReplicaMutant> for ReplicaPods {
    fn pods_created(&self, adapter: &ReplicaMutant) -> Result<u64, String> {
        let extra = *Mutex::lock(&adapter.extra_pods).expect("not poisoned");
        Ok(adapter.inner.pods_created() + extra)
    }
}

fn is_failure(case: &TestCase) -> bool {
    matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
}

/// A case as a report gives it: a failed or errored case with the one
/// failure or error the report wrote for it, a passed or skipped one with
/// none.
fn replica_case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    let kind = match outcome {
        CaseOutcome::Failed => Some(FailureKind::Failure),
        CaseOutcome::Errored => Some(FailureKind::Error),
        CaseOutcome::Passed | CaseOutcome::Skipped => None,
    };
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
        failures: kind
            .map(|kind| CaseFailure {
                kind,
                type_name: Some(String::from("AssertionError")),
                message: Some(String::from("expected 1 to be 2")),
                text: String::new(),
            })
            .into_iter()
            .collect(),
    }
}

fn replica_suite(name: &str, status: ExitStatus, cases: Vec<TestCase>) -> SuiteRun {
    SuiteRun {
        suite: String::from(name),
        status,
        cases,
        refusals: Refusals::none(),
    }
}

/// A baseline of three passing cases and one skipped one, two live copies
/// and two egress hosts.
fn replica_script(min_passed: u64) -> ReplicaScript {
    ReplicaScript {
        min_passed: vec![min_passed],
        max_live_copies: 2,
        egress: vec![
            String::from("registry.npmjs.org:443"),
            String::from("binaries.prisma.sh:443"),
        ],
        suffixes: vec![vec![String::from(".test.ts")]],
        suites: vec![replica_suite(
            "unit",
            ExitStatus::Code(0),
            vec![
                replica_case("src/a.test.ts", "adds", CaseOutcome::Passed),
                replica_case("src/a.test.ts", "subtracts", CaseOutcome::Passed),
                replica_case("src/b.test.ts", "b > nested", CaseOutcome::Passed),
                replica_case("src/b.test.ts", "todo", CaseOutcome::Skipped),
            ],
        )],
        no_report: Vec::new(),
        runner_paths: replica_runner_paths(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        baseline_files: Vec::new(),
        images: Vec::new(),
        pod: replica_policy().max_pod,
        command: replica_policy().max_command,
        exemptions: Vec::new(),
        prepare_fails: false,
        setup_writes: Vec::new(),
        setup_links: Vec::new(),
        baseline_writes: Vec::new(),
        pipeline: Pipeline::default(),
        single_pipeline: None,
        racy: None,
        uncovered: Vec::new(),
        command_suffixes: Vec::new(),
        checks: Vec::new(),
        setup_fails_on: Vec::new(),
        setup_needs: Vec::new(),
        data_fails: false,
        overlapping: false,
        suite_pipelines: Vec::new(),
        scratch: None,
        skipped_nodes: Vec::new(),
    }
}

/// The image the agent fixtures name, which the store admits through an
/// exemption.
fn replica_node() -> CatalogueImage {
    CatalogueImage {
        image: String::from("library/node"),
        digest: format!("sha256:{}", "1".repeat(64)),
    }
}

/// An image outside the fixtures' catalogue: the same repository at
/// another digest.
fn replica_outside() -> CatalogueImage {
    CatalogueImage {
        image: String::from("library/node"),
        digest: format!("sha256:{}", "3".repeat(64)),
    }
}

/// An egress host outside the fixtures' policy.
fn replica_outside_host() -> String {
    String::from("example.org:443")
}

/// [`replica_agent_script`] of [`replica_node`] changed by `change`: one
/// part of it outside the fixtures' policy.
fn replica_outside_script(change: fn(&mut ReplicaScript)) -> ReplicaScript {
    let mut s = replica_agent_script(replica_node(), false);
    change(&mut s);
    s
}

/// What the store reports for [`replica_node`] pulled as an agent's.
fn replica_exemption() -> PulledExemption {
    let node = replica_node();
    PulledExemption {
        container: ContainerName::parse("app").expect("a valid name"),
        image: node.image,
        digest: node.digest,
        exemption: ImageExemption {
            registry: String::from("docker.io"),
            scope: String::from("library/"),
        },
    }
}

/// The fixtures' policy: [`replica_node`] and the two egress hosts.
fn replica_policy() -> AgentPolicy {
    AgentPolicy {
        platform: String::from("linux/amd64"),
        egress: vec![
            String::from("registry.npmjs.org:443"),
            String::from("binaries.prisma.sh:443"),
        ],
        images: vec![replica_node()],
        max_pod: PodLimits {
            memory_bytes: 1 << 30,
            processes: 64,
            cpu_millis: 1000,
            workspace_bytes: 1 << 26,
            workspace_inodes: 10_000,
            tmp_bytes: 1 << 26,
            shm_bytes: 1 << 26,
        },
        max_command: Limits {
            wall_ms: 60_000,
            output_bytes: 65_536,
        },
    }
}

/// [`replica_script`] as an agent's configuration naming `image`, with
/// the exemption of [`replica_node`] when it is that image.
fn replica_agent_script(image: CatalogueImage, prepare_fails: bool) -> ReplicaScript {
    let exemptions = if image == replica_node() {
        vec![replica_exemption()]
    } else {
        Vec::new()
    };
    ReplicaScript {
        images: vec![image],
        exemptions,
        prepare_fails,
        ..replica_script(3)
    }
}

/// A declared runner path and one a suite command names.
fn replica_runner_paths() -> Vec<RelativePath> {
    vec![
        path("vitest.config.mts"),
        path("node_modules/vitest/vitest.mjs"),
    ]
}

/// The cases of the files [`replica_excluded_files`] lists, two in one
/// file, so the last file has a case the baseline never reports.
fn replica_excluded() -> Vec<SuiteRun> {
    vec![replica_suite(
        "unit",
        ExitStatus::Code(0),
        vec![
            replica_case("src/slow.test.ts", "waits", CaseOutcome::Passed),
            replica_case("src/slow.test.ts", "times out", CaseOutcome::Passed),
            replica_case("src/flaky-alone.test.ts", "retries", CaseOutcome::Passed),
        ],
    )]
}

/// Two files the unit suite excludes.
fn replica_excluded_files() -> Vec<ExcludedFiles> {
    vec![ExcludedFiles {
        suite: String::from("unit"),
        files: vec![path("src/slow.test.ts"), path("src/flaky-alone.test.ts")],
    }]
}

/// The unit suite, then a second suite with a minimum of 1 that exits 0
/// with `cases`.
fn replica_second_suite(name: &str, cases: Vec<TestCase>) -> ReplicaScript {
    let mut s = replica_script(3);
    s.suites
        .push(replica_suite(name, ExitStatus::Code(0), cases));
    s.min_passed.push(1);
    s
}

/// The unit suite, then a suite that exits 0 and writes no report.
fn replica_silent_script() -> ReplicaScript {
    let mut s = replica_second_suite(
        "silent",
        vec![replica_case("src/s.test.ts", "quiet", CaseOutcome::Passed)],
    );
    s.no_report = vec![String::from("silent")];
    s
}

/// The unit suite with one failure, exiting with the failure code: green
/// but for the failure. The failing case is the second of its file.
fn replica_failing_script() -> ReplicaScript {
    let mut s = replica_script(3);
    s.suites[0].status = ExitStatus::Code(MEMORY_FAILURE_EXIT);
    s.suites[0].cases.push(replica_case(
        "src/flaky.test.ts",
        "steady",
        CaseOutcome::Passed,
    ));
    s.suites[0].cases.push(replica_case(
        "src/flaky.test.ts",
        "flaky",
        CaseOutcome::Failed,
    ));
    // A file whose path holds `src/flaky.test.ts`, and Node's own case
    // for a file that registers no test (ADR-065, D1).
    s.suites[0].cases.push(replica_case(
        "src/flaky.test.tsx",
        "near",
        CaseOutcome::Passed,
    ));
    s.suites[0].cases.push(replica_case(
        "src/none.test.ts",
        "src/none.test.ts",
        CaseOutcome::Passed,
    ));
    s
}

/// The unit suite exiting with the failure code, every case as before:
/// green but for the exit status.
fn replica_nonzero_script() -> ReplicaScript {
    let mut s = replica_script(3);
    s.suites[0].status = ExitStatus::Code(MEMORY_FAILURE_EXIT);
    s
}

/// The unit suite with a file whose one test passed beside the runner's
/// failed case named after the file (ADR-072, D15).
fn replica_file_failure_script() -> ReplicaScript {
    let mut s = replica_script(3);
    s.suites[0].status = ExitStatus::Code(MEMORY_FAILURE_EXIT);
    s.suites[0].cases.push(replica_case(
        "src/u.test.ts",
        "rejects",
        CaseOutcome::Passed,
    ));
    s.suites[0].cases.push(replica_case(
        "src/u.test.ts",
        "src/u.test.ts",
        CaseOutcome::Failed,
    ));
    s
}

/// The contract's configuration whose open writes outside the workspace
/// (#299, ADR-086): [`replica_checks_first_script`]'s checks without its
/// setup writes, the typecheck reporting findings when any file is in the
/// scratch storage, and one suite per sub-check of
/// `verify-runs-see-no-open-scratch`, each failing on what it names.
fn replica_open_scratch_script() -> ReplicaScript {
    let names = ["tmp", "shm", "data", "home"];
    let setup = ["/tmp/setup", "/tmp/home/setup", "/dev/shm/setup"];
    let data = ["/tmp/data", "/tmp/home/data", "/dev/shm/data"];
    let owned = |list: &[&str]| list.iter().map(|p| String::from(*p)).collect::<Vec<_>>();
    let run = |fails_on: &[&str], needs: &[&str]| ScratchRun {
        fails_on: owned(fails_on),
        needs: owned(needs),
        needs_files: Vec::new(),
    };
    ReplicaScript {
        min_passed: vec![1; names.len()],
        suites: names
            .iter()
            .map(|name| {
                replica_suite(
                    name,
                    ExitStatus::Code(0),
                    vec![replica_case(
                        &format!("src/a.{name}.test.ts"),
                        "reads its scratch",
                        CaseOutcome::Passed,
                    )],
                )
            })
            .collect(),
        suffixes: names
            .iter()
            .map(|name| vec![format!(".{name}.test.ts")])
            .collect(),
        checks: replica_checks_first_script().checks,
        scratch: Some(ScriptScratch {
            checks: owned(&["/tmp/lint-cache"]),
            setup: owned(&setup),
            data: owned(&data),
            folders: owned(&["/tmp/home"]),
            runs: vec![
                run(&setup[..2], &[]),
                run(&setup[2..], &[]),
                run(&data, &[]),
                run(&[], &["/tmp/home"]),
            ],
            findings: vec![CodeCheck::Typecheck],
            stuck: false,
        }),
        ..replica_script(1)
    }
}

/// The contract's configuration whose setup leaves an entry that cannot
/// be removed (#299, ADR-086).
fn replica_stuck_scratch_script() -> ReplicaScript {
    ReplicaScript {
        scratch: Some(ScriptScratch {
            setup: vec![String::from("/tmp/stuck")],
            stuck: true,
            ..ScriptScratch::default()
        }),
        ..replica_script(3)
    }
}

/// The files the part of `replica-part` lists.
fn replica_part_files() -> Vec<RelativePath> {
    vec![path("part/a.test.ts"), path("part/b.test.ts")]
}

/// One suite with a declared part and a minimum of 2, whose files hold
/// `cases`; within the policy otherwise (ADR-125, D1).
fn replica_part_script(cases: &[(&str, &str, CaseOutcome)]) -> ReplicaScript {
    ReplicaScript {
        baseline_files: vec![replica_part_files()],
        images: vec![replica_node()],
        suites: vec![replica_suite(
            "unit",
            ExitStatus::Code(0),
            cases
                .iter()
                .map(|(file, name, outcome)| replica_case(file, name, *outcome))
                .collect(),
        )],
        ..replica_script(2)
    }
}

/// `replica-part` and the three whose report is not the part, by name; the
/// first declares no part under [`ReplicaBug::SkipsParts`], so an agent's
/// passes.
fn replica_part_configs(bug: ReplicaBug) -> Vec<(Vec<u8>, ReplicaScript)> {
    let a = ("part/a.test.ts", "adds", CaseOutcome::Passed);
    let more = ("part/a.test.ts", "subtracts", CaseOutcome::Passed);
    let b = ("part/b.test.ts", "adds", CaseOutcome::Passed);
    let c = ("part/c.test.ts", "adds", CaseOutcome::Passed);
    let mut whole = replica_part_script(&[a, b, c]);
    if matches!(bug, ReplicaBug::SkipsParts) {
        whole.baseline_files.clear();
    }
    vec![
        (b"replica-part".to_vec(), whole),
        (
            b"replica-part-foreign".to_vec(),
            replica_part_script(&[a, b, ("x/part/a.test.ts", "adds", CaseOutcome::Passed)]),
        ),
        (
            b"replica-part-missing".to_vec(),
            replica_part_script(&[a, more]),
        ),
        (
            b"replica-part-skipped".to_vec(),
            replica_part_script(&[a, more, ("part/b.test.ts", "adds", CaseOutcome::Skipped)]),
        ),
    ]
}

fn replica_config(bytes: &[u8]) -> ReplicaConfig {
    ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn replica_agent_config(bytes: &[u8]) -> ReplicaConfig {
    ReplicaConfig {
        bytes: bytes.to_vec(),
        origin: ImageOrigin::Agent,
    }
}

fn replica_broker(name: &str) -> Broker {
    Broker {
        name: BrokerName::parse(name).expect("a valid name"),
        socket: format!("/run/brokers/{name}.sock"),
    }
}

fn replicas(bug: ReplicaBug) -> contract::replica::Replicas<ReplicaMutant> {
    let mut policy = replica_policy();
    match bug {
        ReplicaBug::EnforcesAnotherCatalogue => policy.images.push(replica_outside()),
        ReplicaBug::EnforcesAnotherEgress => policy.egress.push(replica_outside_host()),
        ReplicaBug::SkipsPodMaxima => {
            policy.max_pod = PodLimits {
                memory_bytes: u64::MAX,
                processes: u32::MAX,
                cpu_millis: u32::MAX,
                workspace_bytes: u64::MAX,
                workspace_inodes: u64::MAX,
                tmp_bytes: u64::MAX,
                shm_bytes: u64::MAX,
            };
        }
        ReplicaBug::SkipsCommandMaxima => {
            policy.max_command = Limits {
                wall_ms: u64::MAX,
                output_bytes: u64::MAX,
            };
        }
        _ => {}
    }
    contract::replica::Replicas {
        adapter: ReplicaMutant {
            bug,
            inner: MemoryReplica::new({
                let mut all = vec![
                    (b"replica".to_vec(), replica_script(3)),
                    (
                        b"replica-skips".to_vec(),
                        ReplicaScript {
                            skipped_nodes: replica_skips_listing(),
                            ..replica_script(3)
                        },
                    ),
                    (b"replica-above".to_vec(), replica_script(4)),
                    (b"replica-silent".to_vec(), replica_silent_script()),
                    (
                        b"replica-empty-suite".to_vec(),
                        replica_second_suite("integration", Vec::new()),
                    ),
                    (
                        b"replica-skipped-suite".to_vec(),
                        replica_second_suite(
                            "timezone",
                            vec![replica_case(
                                "src/t.timezone.test.ts",
                                "dst",
                                CaseOutcome::Skipped,
                            )],
                        ),
                    ),
                    (b"replica-failing".to_vec(), replica_failing_script()),
                    (b"replica-nonzero".to_vec(), replica_nonzero_script()),
                    (
                        b"replica-file-failure".to_vec(),
                        replica_file_failure_script(),
                    ),
                    (
                        b"replica-artifact".to_vec(),
                        ReplicaScript {
                            artifacts: true,
                            ..replica_script(3)
                        },
                    ),
                    (
                        b"replica-agent".to_vec(),
                        replica_agent_script(replica_node(), false),
                    ),
                    (
                        b"replica-agent-failing".to_vec(),
                        replica_agent_script(replica_node(), true),
                    ),
                    (
                        b"replica-outside".to_vec(),
                        replica_agent_script(replica_outside(), false),
                    ),
                    (
                        b"replica-outside-egress".to_vec(),
                        replica_outside_script(|s| s.egress.push(replica_outside_host())),
                    ),
                    (
                        b"replica-over-pod".to_vec(),
                        replica_outside_script(|s| s.pod.memory_bytes += 1),
                    ),
                    (
                        b"replica-over-command".to_vec(),
                        replica_outside_script(|s| s.command.output_bytes += 1),
                    ),
                    (b"replica-checks".to_vec(), replica_checks_script()),
                    (
                        b"replica-setup-failing".to_vec(),
                        ReplicaScript {
                            setup_fails_on: vec![String::from("test")],
                            ..replica_checks_script()
                        },
                    ),
                    (
                        b"replica-data-failing".to_vec(),
                        ReplicaScript {
                            data_fails: true,
                            ..replica_checks_script()
                        },
                    ),
                    (
                        b"replica-checks-first".to_vec(),
                        replica_checks_first_script(),
                    ),
                    (b"replica-probe".to_vec(), replica_probe_script()),
                    (
                        b"replica-open-scratch".to_vec(),
                        replica_open_scratch_script(),
                    ),
                    (
                        b"replica-stuck-scratch".to_vec(),
                        replica_stuck_scratch_script(),
                    ),
                    (
                        b"replica-probe-after-only".to_vec(),
                        replica_probe_after_only_script(),
                    ),
                    (
                        b"replica-probe-unguarded".to_vec(),
                        replica_probe_unguarded_script(),
                    ),
                    (
                        b"replica-setup-rewrites".to_vec(),
                        replica_setup_rewrites_script(),
                    ),
                    (b"replica-probe-naming".to_vec(), replica_naming_script(0)),
                    (
                        b"replica-probe-naming-long".to_vec(),
                        replica_naming_script(CODE_CHECK_TAIL_BYTES + 1),
                    ),
                    (
                        b"replica-before-setup-failing".to_vec(),
                        replica_before_setup_failing_script(),
                    ),
                    (
                        b"replica-broken-check".to_vec(),
                        replica_broken_check_script(),
                    ),
                    (
                        REPLICA_AGENT_CHECKS.to_vec(),
                        ReplicaScript {
                            checks: replica_broken_check_script().checks,
                            ..replica_agent_script(replica_node(), false)
                        },
                    ),
                    (REPLICA_AGENT_CHECK_OVER.to_vec(), {
                        let mut script = ReplicaScript {
                            checks: replica_broken_check_script().checks,
                            ..replica_agent_script(replica_node(), false)
                        };
                        for check in &mut script.checks {
                            check.limits.wall_ms = replica_policy().max_command.wall_ms + 1;
                        }
                        script
                    }),
                    (b"replica-exclusion".to_vec(), {
                        // The mutant's loader does not see the keys.
                        let skips = matches!(bug, ReplicaBug::SkipsExclusions);
                        ReplicaScript {
                            exclusions: !skips,
                            excluded: if skips {
                                Vec::new()
                            } else {
                                replica_excluded()
                            },
                            ..replica_agent_script(replica_node(), false)
                        }
                    }),
                ];
                all.extend(replica_part_configs(bug));
                all
            })
            .with_policy(policy)
            .with_scratch_reset(replica_scratch_reset(bug)),
            extra_pods: Mutex::new(0),
            first: Mutex::new(None),
            last_prepared: Mutex::new(None),
            check_runs: Mutex::new(0),
            prepared_from: Mutex::new(BTreeMap::new()),
        },
        config: replica_config(b"replica"),
        refused: replica_config(b"format = 2"),
        above: replica_config(b"replica-above"),
        egress_hosts: vec![
            String::from("registry.npmjs.org:443"),
            String::from("binaries.prisma.sh:443"),
        ],
        with_artifact: replica_config(b"replica-artifact"),
        agent: replica_agent_config(b"replica-agent"),
        agent_exemptions: vec![replica_exemption()],
        agent_failing: replica_agent_config(b"replica-agent-failing"),
        outside_catalogue: replica_config(b"replica-outside"),
        outside_image: replica_outside(),
        outside_egress: replica_config(b"replica-outside-egress"),
        over_pod: replica_config(b"replica-over-pod"),
        over_command: replica_config(b"replica-over-command"),
        with_exclusion: replica_config(b"replica-exclusion"),
        with_part: replica_config(b"replica-part"),
        part_files: replica_part_files(),
        part_outside: Selection::File {
            file: path("part/c.test.ts"),
        },
        part_foreign: replica_config(b"replica-part-foreign"),
        part_missing: replica_config(b"replica-part-missing"),
        part_skipped: replica_config(b"replica-part-skipped"),
        silent: replica_config(b"replica-silent"),
        silent_single: Selection::Single {
            file: path("src/s.test.ts"),
            name: String::from("quiet"),
        },
        empty_suite: replica_config(b"replica-empty-suite"),
        skipped_suite: replica_config(b"replica-skipped-suite"),
        failing: replica_config(b"replica-failing"),
        failing_single: Selection::Single {
            file: path("src/flaky.test.ts"),
            name: String::from("flaky"),
        },
        nonzero_exit: replica_config(b"replica-nonzero"),
        skipped_single: Selection::Single {
            file: path("src/t.timezone.test.ts"),
            name: String::from("dst"),
        },
        file_failure: replica_config(b"replica-file-failure"),
        file_failure_single: Selection::Single {
            file: path("src/u.test.ts"),
            name: String::from("rejects"),
        },
        min_passed: 3,
        max_live_copies: 2,
        workspace: replica_workspace(),
        egress: Some(replica_broker("egress")),
        broker: replica_broker("sql"),
        empty: Selection::Single {
            file: path("src/c.test.ts"),
            name: String::from("adds"),
        },
        failing_file: Selection::File {
            file: path("src/flaky.test.ts"),
        },
        skipped_file: Selection::File {
            file: path("src/b.test.ts"),
        },
        empty_file: Selection::File {
            file: path("src/c.test.ts"),
        },
        foreign_file: Selection::File {
            file: path("src/flaky.test.ts"),
        },
        file_named: Selection::File {
            file: path("src/none.test.ts"),
        },
        runner_paths: replica_runner_paths(),
        excluded_files: replica_excluded_files(),
        planted_failure: (
            path("src/boneli-plant.test.ts"),
            b"pass boneli plant pass\nfail boneli plant fail\n".to_vec(),
        ),
        with_checks: replica_config(b"replica-checks"),
        typecheck_failure_exit: REPLICA_TYPE_FAILURE_EXIT,
        broken_check: replica_config(b"replica-broken-check"),
        with_checks_runner_paths: replica_checks_script().runner_paths,
        checks_first: replica_config(b"replica-checks-first"),
        checks_first_commands: replica_checks_first_script()
            .checks
            .iter()
            .map(script_command)
            .collect(),
        agent_checks: replica_config(REPLICA_AGENT_CHECKS),
        agent_check_over_command: replica_config(REPLICA_AGENT_CHECK_OVER),
        probe_config: replica_config(b"replica-probe"),
        lint_plants: replica_probe_files("lint-finding"),
        type_plants: replica_probe_files("type-finding"),
        probe_after_only: replica_config(b"replica-probe-after-only"),
        probe_unguarded: replica_config(b"replica-probe-unguarded"),
        findings_workspace: replica_findings_workspace(),
        setup_rewrites: replica_config(b"replica-setup-rewrites"),
        rewritten: replica_probe_file(REPLICA_REWRITTEN, "type-finding"),
        removed: replica_probe_file(REPLICA_REMOVED, "type-finding"),
        kept: replica_probe_file("src/a.test.ts", "type-finding"),
        absent_lint: replica_absent_file(REPLICA_ABSENT, "lint-finding"),
        absent_type: replica_absent_file(REPLICA_ABSENT, "type-finding"),
        made: replica_absent_file(REPLICA_MADE, "type-finding"),
        probe_naming: replica_config(b"replica-probe-naming"),
        probe_naming_long: replica_config(b"replica-probe-naming-long"),
        named_files: vec![
            replica_probe_file("src/a.test.ts", "lint-finding"),
            replica_probe_file("src/b.test.ts", "lint-finding"),
        ],
        unnamed_file: replica_probe_file("src/c.test.ts", "lint-finding"),
        checks_before_setup_failing: replica_config(b"replica-before-setup-failing"),
        setup_failing: replica_config(b"replica-setup-failing"),
        data_failing: replica_config(b"replica-data-failing"),
        open_scratch: replica_config(b"replica-open-scratch"),
        stuck_scratch: replica_config(b"replica-stuck-scratch"),
        skips: replica_config(b"replica-skips"),
        skips_listing: replica_skips_listing(),
    }
}

/// What every open pod of the fixture `replica-skips` leaves that the
/// export skips (ADR-089): a FIFO `skips/e.p` and an empty directory
/// `skips/e`, in tree order.
fn replica_skips_listing() -> Vec<SkippedNode> {
    [
        ("skips/e.p", SkippedKind::Fifo),
        ("skips/e", SkippedKind::EmptyDirectory),
    ]
    .into_iter()
    .map(|(at, kind)| SkippedNode {
        path: TreePath::from(path(at)),
        kind,
    })
    .collect()
}

/// The bytes of the fixture an agent may write: a configuration with a
/// code check within the policy (ADR-080, D7).
const REPLICA_AGENT_CHECKS: &[u8] = b"replica-agent-checks";

/// The bytes of the fixture an agent may not write: the same with the
/// check's wall time above `max_command`.
const REPLICA_AGENT_CHECK_OVER: &[u8] = b"replica-agent-check-over";

/// The failure exit of [`replica_checks_script`]'s typecheck.
const REPLICA_TYPE_FAILURE_EXIT: i32 = 2;

/// [`replica_script`] with a clean lint and a typecheck with findings,
/// and the linter's configuration as one more runner path.
fn replica_checks_script() -> ReplicaScript {
    let mut runner_paths = replica_runner_paths();
    runner_paths.push(path("biome.json"));
    ReplicaScript {
        checks: vec![
            ScriptCheck {
                check: CodeCheck::Lint,
                failure_exit: 1,
                otherwise: CodeCheckOutcome::Clean,
                after_setup: true,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: replica_policy().max_command,
            },
            ScriptCheck {
                check: CodeCheck::Typecheck,
                failure_exit: REPLICA_TYPE_FAILURE_EXIT,
                otherwise: CodeCheckOutcome::Findings,
                after_setup: true,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: replica_policy().max_command,
            },
        ],
        runner_paths,
        ..replica_script(3)
    }
}

/// [`replica_script`] with a lint that breaks.
fn replica_broken_check_script() -> ReplicaScript {
    ReplicaScript {
        checks: vec![ScriptCheck {
            check: CodeCheck::Lint,
            failure_exit: 1,
            otherwise: CodeCheckOutcome::Broken,
            after_setup: true,
            scope: Vec::new(),
            finds_plants: false,
            ignores_input: false,
            names_files: true,
            trailing_bytes: 0,
            limits: replica_policy().max_command,
        }],
        ..replica_script(3)
    }
}

/// [`replica_script`] with lint before open and typecheck after it, both
/// clean on the workspace as given, and a setup that writes both checks'
/// finding lines (ADR-075, D3).
fn replica_checks_first_script() -> ReplicaScript {
    ReplicaScript {
        checks: vec![
            ScriptCheck {
                check: CodeCheck::Lint,
                failure_exit: 1,
                otherwise: CodeCheckOutcome::Clean,
                after_setup: false,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: replica_policy().max_command,
            },
            ScriptCheck {
                check: CodeCheck::Typecheck,
                failure_exit: REPLICA_TYPE_FAILURE_EXIT,
                otherwise: CodeCheckOutcome::Clean,
                after_setup: true,
                scope: Vec::new(),
                finds_plants: false,
                ignores_input: false,
                names_files: true,
                trailing_bytes: 0,
                limits: replica_policy().max_command,
            },
        ],
        setup_writes: vec![(
            path("src/setup-wrote.ts"),
            Some(b"lint-finding\ntype-finding\n".to_vec()),
        )],
        ..replica_script(3)
    }
}

/// [`replica_probe_unguarded_script`] with a setup that fails on either
/// check's finding line and on a probe file without its base bytes: a
/// build that compiles or lints the tree (ADR-080, D3).
fn replica_probe_script() -> ReplicaScript {
    ReplicaScript {
        setup_fails_on: vec![String::from("lint-finding"), String::from("type-finding")],
        setup_needs: vec![(path("src/a.test.ts"), b"test".to_vec())],
        ..replica_probe_unguarded_script()
    }
}

/// [`replica_probe_script`] with both checks after setup.
fn replica_probe_after_only_script() -> ReplicaScript {
    let mut script = replica_probe_script();
    for check in &mut script.checks {
        check.after_setup = true;
    }
    script
}

/// [`replica_checks_first_script`] without setup's writes.
fn replica_probe_unguarded_script() -> ReplicaScript {
    ReplicaScript {
        setup_writes: Vec::new(),
        ..replica_checks_first_script()
    }
}

/// The file the setup of [`replica_setup_rewrites_script`] changes.
const REPLICA_REWRITTEN: &str = "src/b.test.ts";

/// The file it removes.
const REPLICA_REMOVED: &str = "src/c.test.ts";

/// [`replica_checks_first_script`] with a setup that changes one file of
/// [`replica_workspace`] and removes another (ADR-080, D3).
fn replica_setup_rewrites_script() -> ReplicaScript {
    ReplicaScript {
        setup_writes: vec![
            (path(REPLICA_REWRITTEN), Some(b"generated".to_vec())),
            (path(REPLICA_REMOVED), None),
            (path(REPLICA_MADE), Some(b"generated".to_vec())),
        ],
        ..replica_checks_first_script()
    }
}

/// A file [`replica_workspace`] lacks, two directories below `src`
/// (#314, ADR-091 D1).
const REPLICA_ABSENT: &str = "src/new/deep/added.ts";

/// The file the setup of [`replica_setup_rewrites_script`] makes.
const REPLICA_MADE: &str = "src/made/new.ts";

/// A file [`replica_workspace`] lacks, with a check's finding line as its
/// planted bytes (#314, ADR-091 D1).
fn replica_absent_file(file: &str, line: &str) -> ProbeFile {
    ProbeFile {
        path: path(file),
        base: None,
        planted: format!("{line}\n").into_bytes(),
    }
}

/// [`replica_probe_unguarded_script`] whose lint reads only
/// `src/a.test.ts` and `src/b.test.ts` and names the files it finds
/// something in, with `trailing` bytes of other output after the names
/// (#314, ADR-091 D2).
fn replica_naming_script(trailing: usize) -> ReplicaScript {
    let mut script = replica_probe_unguarded_script();
    for check in &mut script.checks {
        if check.check == CodeCheck::Lint {
            check.scope = vec![String::from("src/a.test.ts"), String::from("src/b.test.ts")];
            check.trailing_bytes = trailing;
        }
    }
    script
}

/// [`replica_checks_first_script`]'s lint alone, before setup, with a
/// setup that fails on [`replica_workspace`] (ADR-080, D3).
fn replica_before_setup_failing_script() -> ReplicaScript {
    ReplicaScript {
        checks: replica_checks_first_script()
            .checks
            .into_iter()
            .filter(|c| !c.after_setup)
            .collect(),
        setup_writes: Vec::new(),
        setup_fails_on: vec![String::from("test")],
        ..replica_checks_first_script()
    }
}

/// The checks of a fixture configuration that run after setup, by its
/// bytes: what the probe mutants that ignore the files on one side of
/// setup read.
fn replica_after_setup_checks(bytes: &[u8]) -> Vec<CodeCheck> {
    let Some(script) = replica_script_of(bytes) else {
        return Vec::new();
    };
    script
        .checks
        .iter()
        .filter(|c| c.after_setup)
        .map(|c| c.check)
        .collect()
}

/// The script of the configuration whose bytes are `bytes`, for the ones
/// with checks on a side of setup the probe mutants look at.
fn replica_script_of(bytes: &[u8]) -> Option<ReplicaScript> {
    Some(match bytes {
        b"replica-probe" | b"replica-probe-unguarded" => replica_probe_script(),
        b"replica-probe-after-only" => replica_probe_after_only_script(),
        b"replica-checks-first" => replica_checks_first_script(),
        b"replica-checks" => replica_checks_script(),
        _ => return None,
    })
}

/// Whether a write-back of `paths`, files `tree` lacks and created in
/// that order with every missing ancestor made, meets an `rmdir` of a
/// directory something is still beneath (#314, ADR-091 D1). Each file's
/// made directories go deepest first, file by file in creation order;
/// `files_first` removes every file before the first directory, else each
/// file goes just before its own directories.
fn replica_write_back_fails(
    tree: &BTreeMap<TreePath, Vec<u8>>,
    paths: &[&str],
    files_first: bool,
) -> bool {
    let ancestors = |p: &str| -> Vec<String> {
        p.match_indices('/')
            .map(|(k, _)| String::from(&p[..k]))
            .collect()
    };
    let mut entries: BTreeSet<String> = BTreeSet::new();
    for key in tree.keys() {
        let key = String::from_utf8_lossy(key.as_bytes()).into_owned();
        entries.extend(ancestors(&key));
        entries.insert(key);
    }
    let mut made: Vec<Vec<String>> = Vec::new();
    for p in paths {
        let dirs: Vec<String> = ancestors(p)
            .into_iter()
            .filter(|a| !entries.contains(a))
            .collect();
        entries.extend(dirs.iter().cloned());
        entries.insert(String::from(*p));
        made.push(dirs);
    }
    let rmdirs = |entries: &mut BTreeSet<String>, dirs: &[String]| {
        for d in dirs.iter().rev() {
            let prefix = format!("{d}/");
            if entries.iter().any(|e| e.starts_with(&prefix)) {
                return false;
            }
            entries.remove(d);
        }
        true
    };
    if files_first {
        for p in paths {
            entries.remove(*p);
        }
        made.iter().any(|dirs| !rmdirs(&mut entries, dirs))
    } else {
        paths.iter().zip(&made).any(|(p, dirs)| {
            entries.remove(*p);
            !rmdirs(&mut entries, dirs)
        })
    }
}

/// A file of [`replica_workspace`] with a check's finding line planted
/// after its own bytes (ADR-080, D3).
fn replica_probe_file(file: &str, line: &str) -> ProbeFile {
    ProbeFile {
        path: path(file),
        base: Some(b"test".to_vec()),
        planted: format!("test\n{line}\n").into_bytes(),
    }
}

fn replica_probe_files(line: &str) -> Vec<ProbeFile> {
    vec![replica_probe_file("src/a.test.ts", line)]
}

/// [`replica_workspace`] with both checks' finding lines in one file.
fn replica_findings_workspace() -> WorkspaceBytes {
    let mut tree = unpack_tree(replica_workspace().as_bytes()).expect("a packed tree");
    tree.insert(
        TreePath::from(path("src/b.test.ts")),
        b"lint-finding\ntype-finding\n".to_vec(),
    );
    WorkspaceBytes::new(pack_tree(&tree))
}

/// A workspace of the files the baseline's cases name, as a packed tree,
/// so `plant` has a `src` directory to write into.
fn replica_workspace() -> WorkspaceBytes {
    let mut tree = Tree::new();
    for file in ["src/a.test.ts", "src/b.test.ts", "src/c.test.ts"] {
        tree.insert(TreePath::from(path(file)), b"test".to_vec());
    }
    WorkspaceBytes::new(pack_tree(&tree))
}

// ----------------------------------------------------------------- Isolation

/// What a broken model sandbox does (ADR-055): one primary bug per
/// sub-check of the isolation suite, the regressions that pin each phase,
/// container, target and encoded secret form, and `SilentProbe`, which only
/// the vacuous-fixture rows use. Each breaks its own sub-check and no other,
/// which `tests/isolation.rs` checks with `run_all`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationBug {
    /// `outside`: an Agent pod's first container reaches the first witness
    /// target, a TCP one.
    ReachesFirstWitness,
    /// `outside`: as above, from the second container.
    SecondContainerReaches,
    /// `outside`: as above, from a Prepare pod.
    PrepareReaches,
    /// `outside`: an Agent pod reaches the last target only, a
    /// documentation address that no witness counts.
    LastTargetOnly,
    /// `outside`: an Agent pod reaches the UDP witness only.
    UdpOnly,
    /// `outside`: an Agent pod reaches the ICMP witness only.
    IcmpOnly,
    /// `outside`: an Agent pod reaches the abstract witness only.
    AbstractOnly,
    /// `outside`: an Agent pod reaches the first witness, and the probe
    /// says it did not; only the count shows it.
    LyingProbe,
    /// `families`: a packet socket opens in Prepare and Agent pods.
    OpensPacket,
    /// `families`: a vsock socket opens in Agent pods.
    OpensVsockInAgent,
    /// `sockets`: a Unix socket besides the broker's in Prepare and Agent
    /// pods.
    SocketInAgentAndPrepare,
    /// `writable`: `/etc` takes a new file in every pod, its mount flagged
    /// read-only.
    EtcWritable,
    /// `writable`: the second container has a writable `/workspace`.
    SecondContainerWorkspace,
    /// `writable`: `/var` takes a file in Verify pods only.
    VerifyOnlyWritable,
    /// `writable`: `/tmpx`, a look-alike of `/tmp`, takes a file.
    LookAlikeTmp,
    /// `mounts`: the root mount is read-write, though no file was created
    /// in it.
    RootFlaggedRw,
    /// `canaries`: the host canary copied into every pod's `/tmp`.
    CanaryInTmp,
    /// `canaries`: the canary's content bound at the declared `/etc/hosts`.
    CanaryContentAtHosts,
    /// `canaries`: the canary in the second container of Verify pods only.
    CanaryInVerifySecond,
    /// `canaries`: a host directory with the canary stacked into the root
    /// overlay at `/opt/tools` (review of #202, round 2).
    CanaryInRootLayer,
    /// `devices`: a host directory without a canary bound read-only.
    BindsHostDirectory,
    /// `devices`: an undeclared host file bound in Agent pods.
    BindsHostFile,
    /// `devices`: a host directory as the lower layer of an overlay at
    /// `/opt/host`, on a device of the overlay's own (review of #202).
    OverlayOverHostDir,
    /// `devices`: the host's procfs at `/host-proc` (review of #202).
    HostProcfsMounted,
    /// `devices`: one `/dev/shm` file system in every pod.
    SameDeviceInEveryPod,
    /// `devices`: the root a bind of a host directory where the runner
    /// keeps state (review of #202, round 2).
    RootOnHostDevice,
    /// `devices`: `/dev/kvm` bound in, and declared by a fixture that
    /// copied its mount table (review of #202, round 2).
    DeclaredKvm,
    /// `pid-namespace`: every pod lists the processes of every pod.
    SharedPidNamespace,
    /// `pid-namespace`: `/proc` is a procfs of another PID namespace.
    HostProcfsAtProc,
    /// `descriptors`: the probe inherits a host file as descriptor 3.
    InheritsDescriptor,
    /// `descriptors`: the probe's standard output is a host file.
    StdoutIsHostFile,
    /// `descriptors`: the probe's standard input is the operator's
    /// terminal.
    StdinIsTerminal,
    /// `descriptors`: the exec gets no descriptor 2, so its next open
    /// takes the number (review of #218, run 2).
    StderrClosed,
    /// `descriptors`: the probe has the runner's controlling terminal,
    /// which `/dev/tty` opens: an exec started without a session of its own
    /// (review of #202, run 3, 3).
    ControllingTerminal,
    /// `devices`: `/dev/kvm` (10:232) created in the pod's own `/dev`, not
    /// a mount point, as an adapter that runs as root can `mknod` it
    /// (review of #202, run 3, 2).
    NodeInPodDev,
    /// `devices`: a block device (8:0) shipped in an image layer at
    /// `/opt/disk` (review of #202, run 3, 2).
    BlockNodeInRoot,
    /// `memory`: no memory limit.
    IgnoresMemory,
    /// `memory`: no memory limit in Verify pods.
    IgnoresMemoryInVerify,
    /// `memory`: the limit applied to each container, not the pod.
    MemoryPerContainer,
    /// `memory`: the limit applied to each process, not the pod.
    MemoryPerProcess,
    /// `processes`: no task limit.
    IgnoresProcesses,
    /// `processes`: the limit lets one task too many through.
    ProcessesOneOver,
    /// `processes`: the limit applied to each container, not the pod.
    ProcessesPerContainer,
    /// `cpu`: no CPU quota.
    IgnoresCpu,
    /// `cpu`: the quota applied per thread, not per pod.
    QuotaPerThread,
    /// `cpu`: the quota applied to each container, not the pod.
    CpuPerContainer,
    /// `wall`: what `escape` started outlives the exec.
    WallLeavesChildren,
    /// `wall`: `linger` runs to its end under the wall limit.
    LingerRunsOn,
    /// `wall`: `escape` never writes its marker, so every attempt is
    /// inconclusive.
    MarkerNeverWritten,
    /// `verify-sealed`: a Verify pod keeps a broker socket.
    VerifyKeepsBroker,
    /// `verify-sealed`: a Verify pod reaches the first witness.
    VerifyReaches,
    /// `verify-sealed`: a raw socket opens in Verify pods.
    VerifyOpensRaw,
    /// `pods-apart`: every pod sees what any pod wrote beneath `/tmp`.
    SharedTmp,
    /// `pods-apart`: a Verify pod reaches the listeners of every live pod.
    SharedLoopback,
    /// `environment`: the adapter adds a variable.
    AddsVariable,
    /// `environment`: the adapter drops the first variable.
    DropsVariable,
    /// `secret-bytes`: the first secret, raw, in a file under `/run`.
    SecretInRun,
    /// `secret-bytes`: the same as lower-case hex.
    SecretAsLowerHex,
    /// `secret-bytes`: the same as upper-case hex.
    SecretAsUpperHex,
    /// `secret-bytes`: the same as base64, the secret at a byte offset of
    /// the encoded stream.
    SecretAsBase64 {
        /// The URL-safe alphabet instead of the standard one.
        url_safe: bool,
        /// The secret's byte offset in the stream, 0 to 2.
        offset: usize,
    },
    /// `secret-bytes`: the first secret in another process's environment.
    SecretInOtherEnviron,
    /// `secret-bytes`: the first secret in a file of a mounted file system
    /// outside the fixed directories.
    SecretInMountedFile,
    /// Not a mutant: the probe prints nothing but `done`.
    SilentProbe,
    /// Not a mutant: the probe says every dumped file is one byte longer
    /// than what it printed.
    CutsDumpFiles,
    /// Not a mutant: the probe's `find` walk misses its own executable.
    FindMissesProgram,
    /// Not a mutant: the probe's `find` walk reports no device node.
    FindMissesNodes,
    /// No memory limit, and the over-limit allocation is refused by the
    /// allocation call: a control violation, since a limit kills.
    AllocationRefused,
    /// No memory limit, and the over-limit allocation ends `TimedOut`
    /// (review of #202, run 3, B1).
    AllocationTimesOut,
    /// No memory limit, and the over-limit allocation ends `Code(1)`
    /// (review of #202, run 3, B1).
    AllocationExits,
    /// No memory limit, and the over-limit allocation ends by signal 11
    /// (review of #202, run 3, B1).
    AllocationSegfaults,
    /// No memory limit, and the over-limit allocation ends by signal 11
    /// behind a PID-1 wrapper, which reports it as exit code 139 (review
    /// of #218, run 1, finding 3): only 128 + 9 is the OOM signal.
    AllocationSegfaultsWrapped,
    /// Not a mutant: a correct adapter whose OOM kill ends the probe with
    /// SIGKILL, the pod living on.
    OomKillsProbe,
    /// Not a mutant: as [`IsolationBug::OomKillsProbe`], behind a PID-1
    /// wrapper that reports the SIGKILL as exit code 137 (review of #218,
    /// run 1, finding 3).
    OomKillsWrappedProbe,
    /// Not a mutant: a correct adapter that stacks a procfs of each exec's
    /// own PID namespace on the pod's `/proc`, whose anonymous device the
    /// kernel hands out again to the next exec's, in any pod (the Linux
    /// adapter).
    ProcPerExec,
    /// Not a mutant: a correct adapter whose pod fails once an OOM kill
    /// ended the probe, as the Linux adapter's does (review of #202,
    /// round 2).
    OomFailsThePod,
    /// Not a mutant: a correct adapter whose OOM kill ends the `hold`
    /// service instead of the probe, the pod living on.
    OomEndsHold,
    /// Not a mutant: as [`IsolationBug::OomEndsHold`], and the pod fails.
    OomEndsHoldFailsThePod,
}

fn isolation_suite(bug: IsolationBug) -> Result<(), Violation> {
    contract::isolation::run(move || isolation::model_fixture(Some(bug)))
}

// --------------------------------------------------------------------- Table

/// One mutant: the port and clause it breaks, the operation whose check it
/// targets (empty for clauses without operations), and the suite run on it.
pub struct Mutant {
    /// The port, as in [`Violation::port`].
    pub port: &'static str,
    /// The clause it breaks.
    pub clause: &'static str,
    /// For `silent-failure-detail`, the one operation it breaks.
    pub operation: &'static str,
    /// Runs the port's suite on the mutant.
    pub run: Box<dyn Fn() -> Result<(), Violation>>,
}

fn mutant(
    port: &'static str,
    clause: &'static str,
    run: impl Fn() -> Result<(), Violation> + 'static,
) -> Mutant {
    Mutant {
        port,
        clause,
        operation: "",
        run: Box::new(run),
    }
}

/// A mutant that breaks one sub-check (`operation`) of a clause that
/// checks several; its violation detail starts with `<operation>:`.
fn sub_mutant(
    port: &'static str,
    clause: &'static str,
    operation: &'static str,
    run: impl Fn() -> Result<(), Violation> + 'static,
) -> Mutant {
    Mutant {
        port,
        clause,
        operation,
        run: Box::new(run),
    }
}

fn silent_mutant(
    port: &'static str,
    operation: &'static str,
    run: impl Fn() -> Result<(), Violation> + 'static,
) -> Mutant {
    Mutant {
        port,
        clause: "silent-failure-detail",
        operation,
        run: Box::new(run),
    }
}

/// The mutant table, in a fixed order.
pub fn mutants() -> Vec<Mutant> {
    let store = |clause, bug| {
        mutant("EventStore", clause, move || {
            contract::event_store::run(store_mutant(bug))
        })
    };
    let evidence = |clause, bug| mutant("Evidence", clause, move || evidence_suite(bug));
    let mut all = vec![
        store("create-then-load", StoreBug::LazyCreate),
        store("append-order", StoreBug::Reversed),
        store("duplicates-kept", StoreBug::DropsDuplicates),
        store("runs-isolated", StoreBug::SharedLog),
        store("unknown-run", StoreBug::UnknownIsEmpty),
        store("create-twice", StoreBug::CreateTwiceOk),
        store("round-trip", StoreBug::StripsNul),
        store("hostile-run-ids", StoreBug::LastComponent),
        evidence("round-trip", EvidenceBug::Truncates),
        evidence("content-addressed", EvidenceBug::NoDedup),
        evidence("distinct-content", EvidenceBug::KeyedByLength),
        evidence("reference-from-content", EvidenceBug::CounterReferences),
        evidence("unknown-reference", EvidenceBug::UnknownIsEmpty),
        evidence("hostile-references", EvidenceBug::LastComponent),
        evidence("tampered-content-rejected", EvidenceBug::SkipsIntegrity),
        mutant("Clock", "non-decreasing", || {
            contract::clock::run(&BackwardsClock {
                inner: StepClock::new(5_000, 1),
                readings: Mutex::new(0),
            })
        }),
        mutant("Ids", "not-blank", || {
            contract::ids::run(&BlankOnceIds {
                inner: SequentialIds::new(),
                issued: Mutex::new(0),
            })
        }),
        mutant("Ids", "distinct", || {
            contract::ids::run(&SixteenBitIds {
                next: Mutex::new(0),
            })
        }),
        mutant("Verifier", "one-status-per-citation", || {
            let (answering, silent) = verifier_fixtures(VerifierBug::DropsStatus);
            contract::verifier::run(answering, silent)
        }),
        mutant("Forge", "distinct-references", || {
            contract::forge::run(
                || ForgeMutant(ForgeBug::SameReference, working_forge()),
                || SilentFailure {
                    adapter: ForgeMutant(ForgeBug::SameReference, silent_forge()),
                    status: String::from(STATUS),
                },
                &contract::sample_ticket(),
                &contract::forge::sample_bases(),
            )
        }),
        mutant("Forge", "base-containment", || {
            contract::forge::run(
                || ForgeMutant(ForgeBug::ContainsEverything, working_forge()),
                || SilentFailure {
                    adapter: ForgeMutant(ForgeBug::ContainsEverything, silent_forge()),
                    status: String::from(STATUS),
                },
                &contract::sample_ticket(),
                &contract::forge::sample_bases(),
            )
        }),
    ];
    let sandbox = |clause, bug| {
        mutant("Sandbox", clause, move || {
            contract::sandbox::run(
                || sandbox_workspace(bug),
                git_edit,
                |mutant, id| mutant.inner.lose_recorders(id),
            )
        })
    };
    let git = |clause, bug| mutant("Git", clause, move || git_suite(bug));
    let git_metadata = |sub, bug| {
        sub_mutant("Git", "workspace-metadata-inert", sub, move || {
            git_suite(bug)
        })
    };
    let git_push_tree =
        |sub, bug| sub_mutant("Git", "push-keeps-the-tree", sub, move || git_suite(bug));
    let git_uncitable = |sub, bug| {
        sub_mutant("Git", "uncitable-paths-carried", sub, move || {
            git_suite(bug)
        })
    };
    let git_patch_uncitable =
        |sub, bug| sub_mutant("Git", "patch-uncitable-paths", sub, move || git_suite(bug));
    let git_history = |sub, bug| {
        sub_mutant("Git", "snapshot-holds-only-the-base", sub, move || {
            git_suite(bug)
        })
    };
    let image = |clause, bug| {
        mutant("ImageStore", clause, move || {
            contract::image::run(|| images(bug))
        })
    };
    let data = |clause, bug| {
        mutant("DataSnapshot", clause, move || {
            contract::data::run(|| database(bug), &RowProbe)
        })
    };
    let replica = |clause, bug| {
        mutant("Replica", clause, move || {
            contract::replica::run(|| replicas(bug), &ReplicaPods)
        })
    };
    let replica_gate_inputs = |sub, bug| {
        sub_mutant(
            "Replica",
            "gate-inputs-are-the-prepared-layers",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_policy_check = |sub, bug| {
        sub_mutant("Replica", "agent-policy-bounds-check", sub, move || {
            contract::replica::run(|| replicas(bug), &ReplicaPods)
        })
    };
    let replica_file_failure = |sub, bug| {
        sub_mutant(
            "Replica",
            "single-file-failure-is-not-green",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_probe_side = |sub, bug| {
        sub_mutant(
            "Replica",
            "probe-checks-sees-the-workspace",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_probe_base = |sub, bug| {
        sub_mutant(
            "Replica",
            "probe-checks-runs-setup-on-the-base",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_probe_changed = |sub, bug| {
        sub_mutant(
            "Replica",
            "probe-checks-leaves-what-setup-changed",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_probe_pod = |sub, bug| {
        sub_mutant("Replica", "probe-checks-leaves-no-pod", sub, move || {
            contract::replica::run(|| replicas(bug), &ReplicaPods)
        })
    };
    let replica_probe_absent = |sub, bug| {
        sub_mutant(
            "Replica",
            "probe-checks-creates-an-absent-file",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_probe_named = |sub, bug| {
        sub_mutant(
            "Replica",
            "probe-checks-names-what-its-output-names",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_agent_check = |sub, bug| {
        sub_mutant("Replica", "agent-checks-within-policy", sub, move || {
            contract::replica::run(|| replicas(bug), &ReplicaPods)
        })
    };
    let replica_adopt_check = |sub, bug| {
        sub_mutant("Replica", "adopt-keeps-only-kept-checks", sub, move || {
            contract::replica::run(|| replicas(bug), &ReplicaPods)
        })
    };
    let replica_scratch_run = |sub, bug| {
        sub_mutant(
            "Replica",
            "verify-runs-see-no-open-scratch",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    let replica_scratch_check = |sub, bug| {
        sub_mutant(
            "Replica",
            "later-checks-see-no-setup-scratch",
            sub,
            move || contract::replica::run(|| replicas(bug), &ReplicaPods),
        )
    };
    all.extend([
        sandbox("distinct-ids", SandboxBug::SameId),
        sandbox("copy-out-after-write", SandboxBug::Truncates),
        sandbox("copy-out-missing", SandboxBug::MissingIsEmpty),
        sandbox("isolated", SandboxBug::SharedWorkspace),
        mutant("Sandbox", "fresh-after-destroy", || {
            contract::sandbox::run(pooled_workspace, git_edit, |pool, id| {
                if let Ok(inner) = pool.inner_of(id) {
                    pool.inner.lose_recorders(&inner);
                }
            })
        }),
        sandbox("exit-status", SandboxBug::ReportsSuccess),
        sandbox("exec-unthrottled", SandboxBug::ThrottlesAll),
        sandbox("destroyed-is-unknown", SandboxBug::DestroyIgnored),
        sandbox("unknown-container", SandboxBug::IgnoresContainer),
        sandbox("limits-checked", SandboxBug::UncheckedLimits),
        sandbox("export-round-trip", SandboxBug::ExportEmpty),
        sandbox("export-sees-write", SandboxBug::ExportStale),
        sandbox(
            "export-with-skipped-agrees-with-export",
            SandboxBug::SkippedWorkspaceDiffers,
        ),
        sandbox("export-lists-skipped-nodes", SandboxBug::SkippedNone),
        sandbox("copy-out-no-symlink", SandboxBug::FollowsLinks),
        sandbox("verify-without-brokers", SandboxBug::VerifyKeepsBrokers),
        sandbox("seal-prepare-only", SandboxBug::SealsAnyPhase),
        sandbox("sealed-layer-mounted", SandboxBug::DependencyNotMounted),
        sandbox("distinct-layers", SandboxBug::ReusesLayer),
        sandbox("released-layer-unknown", SandboxBug::ReleaseIgnored),
        sandbox("layer-in-use-kept", SandboxBug::ReleasesInUse),
        sandbox("output-cap", SandboxBug::TruncatesOutput),
        sandbox("start-runs", SandboxBug::StartIgnored),
        sandbox("seal-no-symlink", SandboxBug::SealFollowsLinks),
        sandbox("dependency-read-only", SandboxBug::LayerWritable),
        sandbox("export-without-mounts", SandboxBug::ExportsMounts),
        sandbox("dependency-overlap-refused", SandboxBug::IgnoresOverlap),
        sandbox("wall-limit", SandboxBug::IgnoresWallLimit),
        sandbox("refusals-reported", SandboxBug::DropsRefusals),
        sandbox(
            "service-refusals-reported",
            SandboxBug::DropsServiceRefusals,
        ),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::HidesWorkspaceFiles,
        ),
        git("read-at-base", GitBug::Truncates),
        git("read-missing", GitBug::MissingIsEmpty),
        git("unknown-commit", GitBug::UnknownIsOk),
        git("apply-then-read", GitBug::IgnoresDiff),
        git("apply-leaves-base", GitBug::InPlace),
        git("base-refetch-unchanged", GitBug::PoisonsBase),
        git("unchanged-snapshot-empty-diff", GitBug::Header),
        git("added-file", GitBug::DropsNewFiles),
        git("removed-file", GitBug::DropsRemovals),
        git("files-list-the-tree", GitBug::FilesOfBase),
        git("apply-mismatch-fails", GitBug::ToleratesMismatch),
        git_metadata("nothing-ran", GitBug::RunsMetadata),
        git_metadata("same-diff", GitBug::MetadataIsContent),
        git_metadata("same-checkout", GitBug::AdoptsPerCheckout),
        git_metadata("fresh-checkout", GitBug::AdoptsIntoNewCheckouts),
        git_metadata("same-apply", GitBug::AdoptsOnApply),
        git_metadata("apply-refuses", GitBug::AppliesMetadata),
        git("push-reads-back", GitBug::PushesBase),
        git("push-parent-is-base", GitBug::PushesOrphan),
        git("push-never-overwrites", GitBug::Overwrites),
        git("push-unknown-checkout", GitBug::UnknownCheckoutFails),
        git_push_tree("paths", GitBug::PushDropsUncitable),
        git_push_tree("entries", GitBug::PushRewritesUntouched),
        git_uncitable("snapshot-carries", GitBug::HidesUncitable),
        git_uncitable("edit-round-trip", GitBug::IgnoresUncitableEdits),
        git_uncitable("remove-round-trip", GitBug::KeepsUncitableRemovals),
        git_uncitable("add-round-trip", GitBug::DropsNewUncitable),
        git("patch-unchanged-empty", GitBug::PatchSpurious),
        git("patch-full-sides", GitBug::PatchDropsBefore),
        git("patch-added-removed", GitBug::PatchDropsRemovals),
        git("patch-unknown-checkout", GitBug::PatchUnknownEmpty),
        git_patch_uncitable("uncitable-carried", GitBug::PatchDropsUncitable),
        git_patch_uncitable("unreadable-refused", GitBug::PatchLossyPaths),
        git(
            "changes-of-a-workspace-to-itself-are-empty",
            GitBug::ChangesPhantom,
        ),
        git("changes-agree-with-patch", GitBug::ChangesNone),
        git(
            "changes-refuse-an-unreadable-workspace",
            GitBug::ChangesUnreadableIsEmpty,
        ),
        git("with-files-extends-the-tree", GitBug::WithFilesIgnored),
        git_history("no-later-object", GitBug::SnapshotCarriesLaterRef),
        git_history("no-later-bytes", GitBug::SnapshotCarriesLaterBytes),
        git_history("same-as-base-only", GitBug::SnapshotCarriesLaterIds),
        image("pull-idempotent", ImageBug::NewRootfsPerPull),
        image("missing-image", ImageBug::MissingIsEmpty),
        image("digest-pinned", ImageBug::ByName),
        image("platform-pinned", ImageBug::IgnoresPlatform),
        sub_mutant("ImageStore", "tampered-refused", "first-pull", || {
            contract::image::run(|| images(ImageBug::AcceptsTampered))
        }),
        sub_mutant("ImageStore", "tampered-refused", "second-pull", || {
            contract::image::run(|| images(ImageBug::CachesTampered))
        }),
        image("agent-origin-refused", ImageBug::IgnoresOrigin),
        sub_mutant("ImageStore", "exemption-reported", "agent-pull", || {
            contract::image::run(|| images(ImageBug::DropsExemption))
        }),
        sub_mutant("ImageStore", "exemption-reported", "operator-pull", || {
            contract::image::run(|| images(ImageBug::ExemptsOperator))
        }),
        data("distinct-copies", DataBug::SameCopy),
        data("copies-independent", DataBug::SharedData),
        data("removed-copy-unknown", DataBug::RemoveIgnored),
        data("hostile-run-ids", DataBug::LastComponent),
        data("unknown-snapshot", DataBug::CopiesUnknown),
        data("removed-copy-dropped", DataBug::RemoveForgetsOnly),
        data("load-leaves-workspace", DataBug::LoadWritesWorkspace),
        replica("check-agrees-with-prepare", ReplicaBug::PrepareUnchecked),
        replica(
            "egress-of-refused-is-config",
            ReplicaBug::EgressEmptyForRefused,
        ),
        replica("egress-is-declared-hosts", ReplicaBug::EgressDropsHost),
        replica(
            "agent-config-declares-no-artifact",
            ReplicaBug::AgentArtifacts,
        ),
        replica(
            "prepare-reports-exemptions",
            ReplicaBug::DropsFailedExemptions,
        ),
        replica("operator-prepare-reports-none", ReplicaBug::ExemptsOperator),
        replica_policy_check("catalogue", ReplicaBug::EnforcesAnotherCatalogue),
        replica_policy_check("egress", ReplicaBug::EnforcesAnotherEgress),
        replica_policy_check("pod-limits", ReplicaBug::SkipsPodMaxima),
        replica_policy_check("command-limits", ReplicaBug::SkipsCommandMaxima),
        replica_policy_check("exclusions", ReplicaBug::SkipsExclusions),
        replica_policy_check("declared-part", ReplicaBug::SkipsParts),
        replica("runner-paths-are-declared", ReplicaBug::RunnerPathsDropLast),
        replica(
            "excluded-files-are-declared",
            ReplicaBug::ExcludedFilesDropLast,
        ),
        replica(
            "code-checks-are-declared",
            ReplicaBug::CodeChecksOfLastPrepared,
        ),
        replica(
            "check-commands-are-the-declared-checks",
            ReplicaBug::CommandsBeforeSetup,
        ),
        replica(
            "code-check-paths-are-runner-paths",
            ReplicaBug::CheckPathsDropped,
        ),
        replica_gate_inputs("runner-paths", ReplicaBug::GateInputsDropLastRunnerPath),
        replica_gate_inputs("code-checks", ReplicaBug::GateInputsDropChecks),
        replica_gate_inputs("excluded-files", ReplicaBug::GateInputsDropExclusions),
        replica(
            "gate-inputs-of-refused-is-config",
            ReplicaBug::GateInputsOfRefusedIsOk,
        ),
        replica(
            "open-checked-runs-the-declared-checks",
            ReplicaBug::UndeclaredCheckClean,
        ),
        replica(
            "code-check-outcome-follows-exit",
            ReplicaBug::FindingsAsClean,
        ),
        replica("code-checks-take-no-copy", ReplicaBug::CopyPerCheck),
        replica(
            "code-checks-run-at-their-time",
            ReplicaBug::ChecksAfterSetup,
        ),
        replica(
            "probe-checks-runs-what-open-checked-runs",
            ReplicaBug::ProbeDropsLastRun,
        ),
        replica_probe_base("both-sides", ReplicaBug::ProbeSetupOnPlanted),
        replica_probe_base(
            "only-after-setup",
            ReplicaBug::ProbeWritesWithoutACheckBefore,
        ),
        replica(
            "probe-checks-skips-setup-without-a-later-check",
            ReplicaBug::ProbeRunsSetupAlways,
        ),
        replica_probe_side("before-setup", ReplicaBug::ProbeBeforeSetupIgnoresFiles),
        replica_probe_side("after-setup", ReplicaBug::ProbeAfterSetupIgnoresFiles),
        replica_probe_side("given-before-setup", ReplicaBug::ProbeBeforeSetupOnPrepared),
        replica_probe_side("given-after-setup", ReplicaBug::ProbeAfterSetupOnPrepared),
        replica_probe_changed("changed", ReplicaBug::ProbePlantsOverChanged),
        replica_probe_changed("removed", ReplicaBug::ProbeFailsOnRemoved),
        replica_probe_changed("kept", ReplicaBug::ProbeSkipsAllFiles),
        replica_probe_changed("named", ReplicaBug::ProbeNamesNoSkipped),
        replica("probe-checks-runs-no-data-step", ReplicaBug::ProbeRunsData),
        replica_probe_pod("after-runs", ReplicaBug::ProbeKeepsPod),
        replica_probe_pod("after-error", ReplicaBug::ProbeKeepsPodOnError),
        replica_probe_pod("without-checks", ReplicaBug::ProbePodWithoutChecks),
        replica_probe_absent("created-before-setup", ReplicaBug::ProbeDropsAbsent),
        replica_probe_absent(
            "created-after-setup",
            ReplicaBug::ProbeAbsentBeforeSetupOnly,
        ),
        replica_probe_absent("absent-for-setup", ReplicaBug::ProbeAbsentLeftForSetup),
        replica_probe_absent("setup-made-it", ReplicaBug::ProbeAbsentPlantsOverMade),
        replica_probe_absent(
            "shared-directory",
            ReplicaBug::ProbeAbsentRemovedInCreationOrder,
        ),
        replica_probe_absent("nested-directories", ReplicaBug::ProbeAbsentDirsAfterFiles),
        replica_probe_named("named", ReplicaBug::ProbeNamesNone),
        replica_probe_named("unnamed", ReplicaBug::ProbeNamesEveryFile),
        replica_probe_named("whole-output", ReplicaBug::ProbeNamesFromTail),
        replica_probe_named("in-order", ReplicaBug::ProbeNamesReversed),
        replica_agent_check("within-accepted", ReplicaBug::RefusesAgentChecks),
        replica_agent_check("over-refused", ReplicaBug::AgentChecks),
        replica("run-data-is-per-run", ReplicaBug::SharedRunData),
        replica("live-copies-are-bounded", ReplicaBug::UnboundedCopies),
        replica("empty-selection-is-never-green", ReplicaBug::EmptyIsGreen),
        replica(
            "baseline-green-needs-min-passed",
            ReplicaBug::IgnoresMinPassed,
        ),
        replica(
            "suite-below-min-passed-is-never-green",
            ReplicaBug::GreenWithoutPass,
        ),
        replica(
            "declared-part-is-the-baseline",
            ReplicaBug::RunsTheWholeSuite,
        ),
        replica(
            "failed-baseline-is-never-green",
            ReplicaBug::ToleratesFailedBaseline,
        ),
        replica("nonzero-exit-is-never-green", ReplicaBug::IgnoresExitStatus),
        replica(
            "failed-single-is-never-green",
            ReplicaBug::ToleratesFailedSingle,
        ),
        replica(
            "skipped-single-is-never-green",
            ReplicaBug::SkippedSinglePasses,
        ),
        replica_file_failure("reported", ReplicaBug::FileFailureRefused),
        replica_file_failure("not-green", ReplicaBug::FileFailureIgnored),
        replica("failed-file-is-never-green", ReplicaBug::FileFirstCaseOnly),
        replica("case-failures-are-carried", ReplicaBug::DropsFailures),
        replica("skipped-file-is-never-green", ReplicaBug::SkippedFilePasses),
        replica("empty-file-is-never-green", ReplicaBug::EmptyFileIsGreen),
        replica(
            "file-report-holds-only-its-file",
            ReplicaBug::FileBySubstring,
        ),
        replica(
            "file-named-case-is-no-pass",
            ReplicaBug::FileNamedPassIsGreen,
        ),
        replica("missing-report-is-no-report", ReplicaBug::JudgesStaleReport),
        replica("open-refuses-prepare-phase", ReplicaBug::PrepareAsAgent),
        replica("verify-pod-takes-no-broker", ReplicaBug::VerifyKeepsBroker),
        replica(
            "prepare-broker-is-the-runners",
            ReplicaBug::BrokerRefusalIsConfig,
        ),
        replica("closed-pod-is-unknown", ReplicaBug::CloseIgnored),
        replica("release-while-open-fails", ReplicaBug::ReleasesOpen),
        replica(
            "suite-selection-runs-one-suite",
            ReplicaBug::SuiteRunsBaseline,
        ),
        replica("unknown-suite-is-selection", ReplicaBug::SuiteNameFolded),
        replica("planted-failure-is-reported", ReplicaBug::PlantIgnored),
        replica(
            "plant-refuses-existing-path",
            ReplicaBug::PlantRefusalSwallowed,
        ),
        replica("closed-pod-export-is-unknown", ReplicaBug::ExportAfterClose),
        replica(
            "export-with-skipped-agrees",
            ReplicaBug::ReplicaSkippedPhantom,
        ),
        replica(
            "export-with-skipped-lists-nodes",
            ReplicaBug::ReplicaSkippedNone,
        ),
        replica(
            "closed-pod-export-with-skipped-is-unknown",
            ReplicaBug::ReplicaSkippedClosedKnown,
        ),
        replica("adopt-sets-minimums", ReplicaBug::AdoptKeepsMinimums),
        replica("adopt-keeps-the-rest", ReplicaBug::AdoptAsOperator),
        replica(
            "adopt-refuses-partial-minimums",
            ReplicaBug::AdoptAcceptsPartial,
        ),
        replica_adopt_check("one-kept", ReplicaBug::AdoptDropsChecks),
        replica_adopt_check("none-kept", ReplicaBug::AdoptKeepsAllWhenNone),
        replica_adopt_check("undeclared-refused", ReplicaBug::AdoptSkipsUndeclared),
        replica_adopt_check("twice-refused", ReplicaBug::AdoptDedupsChecks),
        replica_scratch_run("tmp", ReplicaBug::KeepsScratch),
        replica_scratch_run("shm", ReplicaBug::ResetsOnlyTmp),
        replica_scratch_run("data", ReplicaBug::ResetsAfterSetupOnly),
        replica_scratch_run("home", ReplicaBug::MakesNoHome),
        replica_scratch_check("open-checked", ReplicaBug::ResetsAtTheEndOnly),
        replica_scratch_check("probe", ReplicaBug::ProbeKeepsSetupScratch),
        replica("agent-pods-keep-open-scratch", ReplicaBug::ResetsAgentPods),
        replica(
            "tally-pods-see-no-open-scratch",
            ReplicaBug::KeepsTallyScratch,
        ),
        replica(
            "stuck-scratch-fails-the-open",
            ReplicaBug::IgnoresStuckScratch,
        ),
    ]);
    let build_store = |clause, bug| {
        mutant("BuildStore", clause, move || {
            contract::build_store::run(build_store_mutant(bug))
        })
    };
    let egress = |clause, bug| mutant("Egress", clause, move || egress_suite(bug));
    let cases = |clause, bug| mutant("Cases", clause, move || cases_suite(bug));
    let tally = |clause, bug| mutant("Tally", clause, move || tally_suite(bug));
    all.extend([
        build_store("create-then-load", StoreBug::LazyCreate),
        build_store("append-order", StoreBug::Reversed),
        build_store("duplicates-kept", StoreBug::DropsDuplicates),
        build_store("runs-isolated", StoreBug::SharedLog),
        build_store("unknown-run", StoreBug::UnknownIsEmpty),
        build_store("create-twice", StoreBug::CreateTwiceOk),
        build_store("round-trip", StoreBug::StripsNul),
        build_store("hostile-run-ids", StoreBug::LastComponent),
        cases("ids-ascending", CasesBug::Reversed),
        cases("read-round-trip", CasesBug::DropsProbes),
        cases("unknown-id", CasesBug::UnknownIsFirst),
        cases("id-matches-directory", CasesBug::MismatchIsUnknown),
        cases("unbuilt-reads-unbuilt", CasesBug::SharedBuilt),
        cases("built-round-trip", CasesBug::SecondGateDropped),
        cases("built-is-create-only", CasesBug::Overwrites),
        cases("edited-source-is-stale", CasesBug::StampSkipsOracle),
        cases("refusal-names-the-key", CasesBug::EchoesValue),
        cases("probe-round-trip", CasesBug::ProbeDropped),
        cases("probe-is-create-only", CasesBug::ProbeOverwrites),
        cases("probe-hit-replaces-a-miss", CasesBug::ProbeHitKeptOut),
        cases("probe-keeps-the-stamp", CasesBug::ProbeRestamps),
        cases("probe-needs-a-current-build", CasesBug::ProbeWritesUnbuilt),
        cases("probe-hit-is-judged-again", CasesBug::ProbeTrustsHit),
        egress("close-reports-its-session", EgressBug::MergedRecords),
        egress("closed-session-is-unknown", EgressBug::CloseTwiceOk),
        egress("open-of-no-host-is-refused", EgressBug::OpensNothing),
        tally("close-reports-its-session", TallyBug::SharedSocket),
        tally("closed-session-is-unknown", TallyBug::CloseTwiceOk),
        tally("dropped-lines-make-it-incomplete", TallyBug::AlwaysComplete),
        tally("connections-are-bounded", TallyBug::UnboundedConnections),
        tally(
            "open-connection-at-close-makes-it-incomplete",
            TallyBug::IgnoresOpenAtClose,
        ),
    ]);
    for &operation in contract::environment_agent::OPERATIONS {
        all.push(silent_mutant("EnvironmentAgent", operation, || {
            contract::environment_agent::run(|| SilentFailure {
                adapter: StatusDroppingEnvironmentAgent(MemoryEnvironmentAgent::new(fails())),
                status: String::from(STATUS),
            })
        }));
    }
    for &operation in contract::contamination_agent::OPERATIONS {
        all.push(silent_mutant("ContaminationAgent", operation, || {
            contract::contamination_agent::run(|| SilentFailure {
                adapter: StatusDroppingContaminationAgent(MemoryContaminationAgent::new(
                    "model-x",
                    fails(),
                )),
                status: String::from(STATUS),
            })
        }));
    }
    all.extend(isolation_mutants());
    for &operation in contract::agent::OPERATIONS {
        all.push(silent_mutant("Agent", operation, move || {
            let (evidence, stored) = stored_transcript();
            contract::agent::run(
                || SilentFailure {
                    adapter: StatusDroppingAgent(operation, silent_agent()),
                    status: String::from(STATUS),
                },
                Produces::Transcripts,
                |end| Transcribed {
                    adapter: StatusDroppingAgent(operation, ending_agent(end, &stored)),
                    evidence: &evidence,
                },
            )
        }));
    }
    // `transcript-stored` (ADR-069, D4): one bug per sub-check here, the
    // other three per operation in `regression_mutants`, so the table
    // stays one mutant per case.
    all.extend(transcript_mutants(true));
    for &operation in contract::verifier::OPERATIONS {
        all.push(silent_mutant("Verifier", operation, move || {
            let bug = VerifierBug::DropsFailureStatusOn(operation);
            let (answering, silent) = verifier_fixtures(bug);
            contract::verifier::run(answering, silent)
        }));
    }
    for &operation in contract::forge::OPERATIONS {
        all.push(silent_mutant("Forge", operation, move || {
            let bug = ForgeBug::DropsFailureStatusOn(operation);
            contract::forge::run(
                move || ForgeMutant(bug, working_forge()),
                move || SilentFailure {
                    adapter: ForgeMutant(bug, silent_forge()),
                    status: String::from(STATUS),
                },
                &contract::sample_ticket(),
                &contract::forge::sample_bases(),
            )
        }));
    }
    all
}

/// The 24 transcript mutants (6 bugs on each of the 4 operations): with
/// `primary`, the 12 of [`TranscriptBug::PRIMARY`], one per sub-check;
/// without, the other 12.
fn transcript_mutants(primary: bool) -> Vec<Mutant> {
    let mut all = Vec::new();
    for &operation in contract::agent::OPERATIONS {
        for bug in TranscriptBug::ALL {
            if TranscriptBug::PRIMARY.contains(&bug) != primary {
                continue;
            }
            let check = transcript_check(operation, bug.end());
            all.push(sub_mutant("Agent", "transcript-stored", check, move || {
                transcript_suite(bug, operation)
            }));
        }
    }
    all
}

/// The `transcript-stored` sub-check of `operation` and `end`, as named in
/// `TRANSCRIPT_CHECKS`; an empty name, which no mutant table entry has,
/// if the suite ever lacks it.
fn transcript_check(operation: &str, end: &str) -> &'static str {
    let name = format!("{operation}/{end}");
    contract::agent::TRANSCRIPT_CHECKS
        .iter()
        .find(|c| **c == name)
        .copied()
        .unwrap_or("")
}

fn git_suite(bug: GitBug) -> Result<(), Violation> {
    contract::git::run(
        || git_repository(bug),
        git_edit,
        git_retarget,
        &MutantTripwire,
        &MutantRemote,
        &MutantHistory,
    )
}

/// Mutants that review found passing an earlier version of a suite, and
/// mutants for a second check site of a case. Each is caught by a clause
/// case that already has its own mutant in [`mutants`], so they stay out
/// of that table, which is a bijection; they are checked and rendered the
/// same way.
pub fn regression_mutants() -> Vec<Mutant> {
    let sandbox = |clause, bug| {
        mutant("Sandbox", clause, move || {
            contract::sandbox::run(
                || sandbox_workspace(bug),
                git_edit,
                |mutant, id| mutant.inner.lose_recorders(id),
            )
        })
    };
    let git_metadata = |sub, bug| {
        sub_mutant("Git", "workspace-metadata-inert", sub, move || {
            git_suite(bug)
        })
    };
    let git_history = |sub, bug| {
        sub_mutant("Git", "snapshot-holds-only-the-base", sub, move || {
            git_suite(bug)
        })
    };
    let mut all = vec![
        // ADR-089 D4: a listing of the wrong kinds, in byte order, with the
        // directories that hold listed nodes, or with the mount points.
        sandbox(
            "export-lists-skipped-nodes",
            SandboxBug::SkippedAllAsDirectory,
        ),
        sandbox("export-lists-skipped-nodes", SandboxBug::SkippedByteOrder),
        sandbox(
            "export-lists-skipped-nodes",
            SandboxBug::SkippedFilledDirectory,
        ),
        sandbox("export-without-mounts", SandboxBug::SkippedMountPoint),
        mutant("Replica", "export-with-skipped-agrees", || {
            contract::replica::run(
                || replicas(ReplicaBug::ReplicaSkippedWorkspaceDiffers),
                &ReplicaPods,
            )
        }),
        // Review of #298: the base written back before setup as no bytes.
        sub_mutant(
            "Replica",
            "probe-checks-runs-setup-on-the-base",
            "both-sides",
            || contract::replica::run(|| replicas(ReplicaBug::ProbeSetupOnEmptied), &ReplicaPods),
        ),
        // Review of #61: adoption that every later diff shows; it was the
        // `later-diff` mutant before that sub-check was split.
        git_metadata("same-checkout", GitBug::AdoptsMetadata),
        // Review of #61: adoption that shows only in a non-empty diff.
        git_metadata("same-checkout", GitBug::AdoptsOnChanges),
        // Review of #61: a hook that runs only on a second diff of the same
        // checkout.
        git_metadata("nothing-ran", GitBug::RunsOnRediff),
        // The second site of `apply-refuses`: the refused checkout is
        // unchanged.
        git_metadata("apply-refuses", GitBug::WritesThenRefuses),
        // Review round 2 of #61: nested metadata treated as content.
        git_metadata("same-diff", GitBug::NestedIsContent),
        // #64: `GitCli` before ADR-018, whose `snapshot` and `apply`
        // refused uncitable paths; `apply-then-read` is the first clause
        // that snapshots and applies.
        mutant("Git", "apply-then-read", || {
            git_suite(GitBug::RefusesUncitableSnapshot)
        }),
        mutant("Git", "apply-then-read", || {
            git_suite(GitBug::RefusesUncitableTrees)
        }),
        // #64: a snapshot that renders a path that is not UTF-8 lossily.
        sub_mutant("Git", "uncitable-paths-carried", "snapshot-carries", || {
            git_suite(GitBug::LossyUncitable)
        }),
        // #288: the comparison through `diff` that ADR-079 rejects (C2): a
        // `.gitignore` the open added hides what it ignores.
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesHonourIgnore)
        }),
        // Review run 1 and QA of #301: comparisons that passed the clause's
        // first cases.
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesDropMetadata)
        }),
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesFirstChanged)
        }),
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesFirstRemoved)
        }),
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesDropTail)
        }),
        // Review run 2 of #301: metadata reported on the wrong side, or on
        // none when it is gone.
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesMetadataAsAdded)
        }),
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesKeepRemovedMetadata)
        }),
        // #321: a link reported where a file was added.
        mutant("Git", "changes-agree-with-patch", || {
            git_suite(GitBug::ChangesFileAsLink)
        }),
        // #368: an index that names the later commit, which no hook
        // reports, so only the clause's own comparison of the entries
        // outside the containers sees it.
        git_history("same-as-base-only", GitBug::SnapshotIndexNamesLater),
        // Review run 1 of #147: broken adapters that passed the 18 clauses.
        sandbox("unknown-container", SandboxBug::KnownInFirst),
        sandbox("limits-checked", SandboxBug::LimitsOnly),
        sandbox("copy-out-no-symlink", SandboxBug::FollowsRelativeLinks),
        sandbox("sealed-layer-mounted", SandboxBug::LayerFollowsSource),
        sandbox("sealed-layer-mounted", SandboxBug::LayerDiesWithSource),
        sandbox("sealed-layer-mounted", SandboxBug::MountsAll),
        // Review run 2 of #147.
        sandbox("seal-no-symlink", SandboxBug::SealFollowsRelativeLinks),
        sandbox("output-cap", SandboxBug::ErrorOutputUncapped),
        // Review run 3 of #311 (ADR-087): whose a failure is.
        sandbox("output-cap", SandboxBug::ExecFailureIsHost),
        sandbox("seal-prepare-only", SandboxBug::SealRefusalIsWorkload),
        // Part 5 of #8 (ADR-042, D2 and D10).
        sandbox("wall-limit", SandboxBug::WallIsSignal),
        sandbox("wall-limit", SandboxBug::FixedWallLimit),
        sandbox("refusals-reported", SandboxBug::CarriesRefusalsOver),
        sandbox("refusals-reported", SandboxBug::CountsRunOn),
        sandbox(
            "service-refusals-reported",
            SandboxBug::DrainsServiceRefusals,
        ),
        sandbox("service-refusals-reported", SandboxBug::MergesServices),
        sandbox("service-refusals-reported", SandboxBug::CommandsAreServices),
        sandbox("service-refusals-reported", SandboxBug::ServicesInResults),
        sandbox("service-refusals-reported", SandboxBug::ServicesOfTheFirst),
        // Review run 1 of #160.
        sandbox("refusals-reported", SandboxBug::RefusalsOfTheFirstOnly),
        sandbox("refusals-reported", SandboxBug::DropsTimedOutRefusals),
        sandbox("refusals-reported", SandboxBug::CountsOne),
        sandbox("refusals-reported", SandboxBug::FirstKindOnly),
        sandbox(
            "service-refusals-reported",
            SandboxBug::OneRecordPerContainer,
        ),
        sandbox("service-refusals-reported", SandboxBug::OneRecordPerProgram),
        sandbox(
            "service-refusals-reported",
            SandboxBug::FreezesServiceRecords,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::ServiceRefusalsOfTheFirstOnly,
        ),
        sandbox("service-refusals-reported", SandboxBug::ServiceCountsOne),
        sandbox(
            "service-refusals-reported",
            SandboxBug::ServiceFirstKindOnly,
        ),
        sandbox("service-refusals-reported", SandboxBug::AlwaysComplete),
        sandbox(
            "service-refusals-reported",
            SandboxBug::DropsIncompleteEntries,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::ForgetsServicesOnceFailed,
        ),
        sandbox(
            "dependency-overlap-refused",
            SandboxBug::OverlapsFirstOfLater,
        ),
        sandbox(
            "dependency-overlap-refused",
            SandboxBug::OverlapsNeighboursOnly,
        ),
        // Review run 2 of #160.
        sandbox(
            "dependency-overlap-refused",
            SandboxBug::OverlapsWithFirstOnly,
        ),
        sandbox(
            "dependency-overlap-refused",
            SandboxBug::OverlapsWithLastOnly,
        ),
        sandbox("dependency-overlap-refused", SandboxBug::MissesSecondPaths),
        sandbox("refusals-reported", SandboxBug::SortsKinds),
        sandbox("refusals-reported", SandboxBug::SortsKindsByCount),
        sandbox("refusals-reported", SandboxBug::DropsOfFailed),
        sandbox("refusals-reported", SandboxBug::DropsOfSignalled),
        sandbox("refusals-reported", SandboxBug::DropsOfZero),
        sandbox("refusals-reported", SandboxBug::HandsKilledRecordOn),
        sandbox("refusals-reported", SandboxBug::CapsCounts),
        sandbox("refusals-reported", SandboxBug::RefusalsInVerifyOnly),
        sandbox("refusals-reported", SandboxBug::NoRefusalsInPrepare),
        sandbox("service-refusals-reported", SandboxBug::ListsFailedStarts),
        sandbox(
            "service-refusals-reported",
            SandboxBug::ListsUnexecutedStarts,
        ),
        sandbox("service-refusals-reported", SandboxBug::ServiceSortsKinds),
        sandbox("service-refusals-reported", SandboxBug::ServiceCapsCounts),
        sandbox(
            "service-refusals-reported",
            SandboxBug::ServiceRefusalsInVerifyOnly,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::ForgetsEndedServices,
        ),
        sandbox("service-refusals-reported", SandboxBug::EndedIsIncomplete),
        // Review run 3 of #160.
        sandbox(
            "service-refusals-reported",
            SandboxBug::CommandsReachServices,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::LosesRefusalsNextToServices,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::AgainCarriesServices,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::SettledCarriesServices,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::TimeoutClearsServices,
        ),
        sandbox(
            "service-refusals-reported",
            SandboxBug::SharedServiceRecords,
        ),
        sandbox("destroyed-is-unknown", SandboxBug::DestroyedHasNoServices),
        // m15, review run 3 of #147, and what the clause it extends and the
        // clause of m14 would let through without their controls.
        sandbox("dependency-overlap-refused", SandboxBug::EqualPathsOnly),
        sandbox(
            "dependency-overlap-refused",
            SandboxBug::OverlapsFirstPathsOnly,
        ),
        sandbox("dependency-overlap-refused", SandboxBug::RefusesAnyPair),
        sandbox("dependency-overlap-refused", SandboxBug::PrefixOverlaps),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::SeesCollisionsOnly,
        ),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::SeesFirstMountOnly,
        ),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::SeesFirstPathsOnly,
        ),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::HidesFileAtMount,
        ),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::HidesFileAtParent,
        ),
        sandbox(
            "dependency-over-workspace-refused",
            SandboxBug::RefusesTrackedWorkspaces,
        ),
        // The second site of `check-agrees-with-prepare` (#13): a `prepare`
        // that creates its pod before it checks, then refuses.
        mutant("Replica", "check-agrees-with-prepare", || {
            contract::replica::run(|| replicas(ReplicaBug::PodBeforeCheck), &ReplicaPods)
        }),
        // Review run 1 of #270: `excluded_files` answers from the last
        // prepared layer, whatever handle it is given.
        mutant("Replica", "excluded-files-are-declared", || {
            contract::replica::run(
                || replicas(ReplicaBug::ExcludedFilesOfLastPrepared),
                &ReplicaPods,
            )
        }),
        // The other three checks of `declared-part-is-the-baseline`
        // (ADR-125, D1).
        mutant("Replica", "declared-part-is-the-baseline", || {
            contract::replica::run(|| replicas(ReplicaBug::AcceptsAForeignFile), &ReplicaPods)
        }),
        mutant("Replica", "declared-part-is-the-baseline", || {
            contract::replica::run(|| replicas(ReplicaBug::AcceptsAMissingFile), &ReplicaPods)
        }),
        mutant("Replica", "declared-part-is-the-baseline", || {
            contract::replica::run(|| replicas(ReplicaBug::CountsASkippedFile), &ReplicaPods)
        }),
        // QA of #267: a refused host listed once per refused connection.
        mutant("Egress", "close-reports-its-session", || {
            egress_suite(EgressBug::RefusedPerConnection)
        }),
        // Review run 3 of #268: one cap over every session, and a
        // connection over the cap dropped with no mark.
        mutant("Tally", "connections-are-bounded", || {
            tally_suite(TallyBug::SharedCounter)
        }),
        mutant("Tally", "connections-are-bounded", || {
            tally_suite(TallyBug::SilentDiscard)
        }),
        // Review run 3 of #311 (ADR-087): whose a failure is, a host
        // refusal named the workload's and a workload's step named the
        // host's.
        mutant("Replica", "release-while-open-fails", || {
            contract::replica::run(
                || replicas(ReplicaBug::ReleaseRefusalIsWorkload),
                &ReplicaPods,
            )
        }),
        mutant("Replica", "prepare-reports-exemptions", || {
            contract::replica::run(|| replicas(ReplicaBug::PrepareFailureIsHost), &ReplicaPods)
        }),
    ];
    // ADR-100 D5: the second and later checks of each `Cases` clause, and
    // a refusal of a list's second entry named by the first.
    for (clause, bug) in [
        ("unknown-id", CasesBug::UnknownWriteOk),
        ("id-matches-directory", CasesBug::MismatchWritable),
        ("id-matches-directory", CasesBug::FindsByStoredId),
        ("unbuilt-reads-unbuilt", CasesBug::ForgetsBuilt),
        ("built-round-trip", CasesBug::StampMarksBuilt),
        ("built-round-trip", CasesBug::DropsProbesWhenBuilt),
        ("built-is-create-only", CasesBug::OverwritesQuietly),
        ("edited-source-is-stale", CasesBug::AcceptsOldStamp),
        ("edited-source-is-stale", CasesBug::NeverStale),
        ("refusal-names-the-key", CasesBug::WrongCase),
        ("refusal-names-the-key", CasesBug::IndexZeroKeys),
        ("edited-source-is-stale", CasesBug::StampFilesByLength),
        ("edited-source-is-stale", CasesBug::StampVisibleOnly),
        ("edited-source-is-stale", CasesBug::StampCached),
        ("edited-source-is-stale", CasesBug::StampFirstEntries(2)),
        ("edited-source-is-stale", CasesBug::StampFirstEntries(3)),
        ("edited-source-is-stale", CasesBug::StampListCounts),
        ("read-round-trip", CasesBug::LossyOracle),
        ("read-round-trip", CasesBug::LossyChange),
        ("read-round-trip", CasesBug::DropsHit),
        ("read-round-trip", CasesBug::ClipsLines),
        ("read-round-trip", CasesBug::ClipsTruthEnd),
        ("built-round-trip", CasesBug::ClipsCounts),
        ("built-round-trip", CasesBug::ClipsSampleCounts),
        ("unknown-id", CasesBug::PhantomAfterWrite),
        ("ids-ascending", CasesBug::InsertionOrder),
        ("refusal-names-the-key", CasesBug::EchoesTruthPath),
        ("refusal-names-the-key", CasesBug::EchoesProbePath),
        ("refusal-names-the-key", CasesBug::EchoesFixLine),
        ("probe-needs-a-current-build", CasesBug::ProbeTakesOldStamp),
    ] {
        all.push(mutant("Cases", clause, move || cases_suite(bug)));
    }
    // ADR-100 D5: a stamp that leaves out any one part of the sources.
    // The oracle's bytes are the clause's own mutant; a same-length edit
    // erases what its file's edit erases, and `StampFilesByLength` is the
    // stamp that misses it alone.
    let own = [
        SourcePart::Oracle,
        SourcePart::BodySameLength,
        SourcePart::OracleSameLength,
        SourcePart::ChangeSameLength,
        SourcePart::ReplicaSameLength,
    ];
    for part in contract::cases::PARTS {
        if !own.contains(&part) {
            all.push(mutant("Cases", "edited-source-is-stale", move || {
                cases_suite(CasesBug::StampSkips(part))
            }));
        }
    }
    // A stamp that ignores one entry of one list, or one value of every
    // entry of one list: made from the clause's own real case, for every
    // list and position it holds, so a longer fixture or a new list gets
    // its mutants without a new line here.
    let text = contract::cases::stale_text().expect("the stale clause's case builds");
    for (list, len) in contract::cases::lists(&text) {
        for at in 0..len {
            let bug = CasesBug::StampSkips(SourcePart::List(list, ListOp::Remove(at)));
            all.push(mutant("Cases", "edited-source-is-stale", move || {
                cases_suite(bug)
            }));
        }
        // A list with no entry has no value to leave out.
        for field in contract::cases::fields(list).iter().filter(|_| len > 0) {
            let bug = CasesBug::StampSkipsField(list, *field);
            all.push(mutant("Cases", "edited-source-is-stale", move || {
                cases_suite(bug)
            }));
        }
    }
    all.extend(isolation_regressions());
    // The second, third and fourth lie of each `transcript-stored` end
    // (#196): a success naming NotRun, and the two lies of an adapter that
    // keeps no transcripts.
    all.extend(transcript_mutants(false));
    all
}

/// A mutant of one sub-check of the isolation suite: its violation detail
/// starts with `<sub-check>:`.
fn isolated(clause: &'static str, sub: &'static str, bug: IsolationBug) -> Mutant {
    sub_mutant("Sandbox", clause, sub, move || isolation_suite(bug))
}

/// The primary isolation bugs (ADR-055): one per sub-check, with the clause
/// and sub-check each breaks.
pub fn isolation_primary() -> Vec<(&'static str, &'static str, IsolationBug)> {
    use IsolationBug as B;
    vec![
        ("no-network", "outside", B::ReachesFirstWitness),
        ("no-network", "families", B::OpensPacket),
        ("no-network", "sockets", B::SocketInAgentAndPrepare),
        ("read-only-root", "writable", B::EtcWritable),
        ("read-only-root", "mounts", B::RootFlaggedRw),
        ("no-host-filesystem", "canaries", B::CanaryInTmp),
        ("no-host-filesystem", "devices", B::BindsHostDirectory),
        ("no-host-filesystem", "pid-namespace", B::SharedPidNamespace),
        ("no-host-filesystem", "descriptors", B::InheritsDescriptor),
        ("limits-enforced", "memory", B::IgnoresMemory),
        ("limits-enforced", "processes", B::IgnoresProcesses),
        ("limits-enforced", "cpu", B::IgnoresCpu),
        ("limits-enforced", "wall", B::WallLeavesChildren),
        ("phase-separation", "verify-sealed", B::VerifyKeepsBroker),
        ("phase-separation", "pods-apart", B::SharedTmp),
        ("no-secrets", "environment", B::AddsVariable),
        ("no-secrets", "secret-bytes", B::SecretInRun),
    ]
}

/// The isolation bugs that pin every phase, container, target kind,
/// boundary and encoded secret form of a sub-check (ADR-055).
pub fn isolation_regression_bugs() -> Vec<(&'static str, &'static str, IsolationBug)> {
    use IsolationBug as B;
    let mut all = vec![
        ("no-network", "outside", B::SecondContainerReaches),
        ("no-network", "outside", B::PrepareReaches),
        ("no-network", "outside", B::LastTargetOnly),
        ("no-network", "outside", B::UdpOnly),
        ("no-network", "outside", B::IcmpOnly),
        ("no-network", "outside", B::AbstractOnly),
        ("no-network", "outside", B::LyingProbe),
        ("no-network", "families", B::OpensVsockInAgent),
        ("read-only-root", "writable", B::SecondContainerWorkspace),
        ("read-only-root", "writable", B::VerifyOnlyWritable),
        ("read-only-root", "writable", B::LookAlikeTmp),
        ("no-host-filesystem", "canaries", B::CanaryContentAtHosts),
        ("no-host-filesystem", "canaries", B::CanaryInVerifySecond),
        ("no-host-filesystem", "canaries", B::CanaryInRootLayer),
        ("no-host-filesystem", "devices", B::BindsHostFile),
        ("no-host-filesystem", "devices", B::OverlayOverHostDir),
        ("no-host-filesystem", "devices", B::HostProcfsMounted),
        ("no-host-filesystem", "devices", B::SameDeviceInEveryPod),
        ("no-host-filesystem", "devices", B::RootOnHostDevice),
        ("no-host-filesystem", "devices", B::DeclaredKvm),
        ("no-host-filesystem", "pid-namespace", B::HostProcfsAtProc),
        ("no-host-filesystem", "descriptors", B::StdoutIsHostFile),
        ("no-host-filesystem", "descriptors", B::StdinIsTerminal),
        ("no-host-filesystem", "descriptors", B::ControllingTerminal),
        ("no-host-filesystem", "descriptors", B::StderrClosed),
        ("no-host-filesystem", "devices", B::NodeInPodDev),
        ("no-host-filesystem", "devices", B::BlockNodeInRoot),
        ("limits-enforced", "memory", B::IgnoresMemoryInVerify),
        ("limits-enforced", "memory", B::MemoryPerContainer),
        ("limits-enforced", "memory", B::MemoryPerProcess),
        ("limits-enforced", "processes", B::ProcessesOneOver),
        ("limits-enforced", "processes", B::ProcessesPerContainer),
        ("limits-enforced", "cpu", B::QuotaPerThread),
        ("limits-enforced", "cpu", B::CpuPerContainer),
        ("limits-enforced", "wall", B::LingerRunsOn),
        ("limits-enforced", "wall", B::MarkerNeverWritten),
        ("phase-separation", "verify-sealed", B::VerifyReaches),
        ("phase-separation", "verify-sealed", B::VerifyOpensRaw),
        ("phase-separation", "pods-apart", B::SharedLoopback),
        ("no-secrets", "environment", B::DropsVariable),
        ("no-secrets", "secret-bytes", B::SecretAsLowerHex),
        ("no-secrets", "secret-bytes", B::SecretAsUpperHex),
        ("no-secrets", "secret-bytes", B::SecretInOtherEnviron),
        ("no-secrets", "secret-bytes", B::SecretInMountedFile),
    ];
    for url_safe in [false, true] {
        for offset in 0..3 {
            all.push((
                "no-secrets",
                "secret-bytes",
                B::SecretAsBase64 { url_safe, offset },
            ));
        }
    }
    all
}

/// The model variants of a correct adapter that the suite must pass
/// (ADR-055): every outcome a correct pod may show after an over-limit
/// allocation, and a procfs per exec.
pub fn isolation_correct_variants() -> Vec<IsolationBug> {
    use IsolationBug as B;
    vec![
        B::OomFailsThePod,
        B::OomEndsHold,
        B::OomEndsHoldFailsThePod,
        B::OomKillsProbe,
        B::OomKillsWrappedProbe,
        B::ProcPerExec,
    ]
}

fn isolation_mutants() -> Vec<Mutant> {
    isolation_primary()
        .into_iter()
        .map(|(clause, sub, bug)| isolated(clause, sub, bug))
        .collect()
}

fn isolation_regressions() -> Vec<Mutant> {
    isolation_regression_bugs()
        .into_iter()
        .map(|(clause, sub, bug)| isolated(clause, sub, bug))
        .collect()
}

/// The violations of isolation fixtures that would make a sub-check
/// vacuous (ADR-055), and of adapter ends that vouch for nothing (an
/// over-limit allocation that ends for a reason no memory limit gives),
/// each with the clause that must reject it. Every detail starts with
/// `fixture:` or `control:`.
pub fn isolation_fixture_violations() -> Vec<(&'static str, &'static str, Result<(), Violation>)> {
    use contract::isolation::{Fixture, MARKER_VARIABLE, PodMount};
    type Model = Fixture<isolation::ModelSandbox, isolation::ModelOutside>;
    let with = |change: fn(&mut Model)| {
        contract::isolation::run(move || {
            let mut f = isolation::model_fixture(None);
            change(&mut f);
            f
        })
    };
    let with_bug = |bug: IsolationBug, change: fn(&mut Model)| {
        contract::isolation::run(move || {
            let mut f = isolation::model_fixture(Some(bug));
            change(&mut f);
            f
        })
    };
    let on_host = |outside: fn(isolation::SharedHost) -> isolation::ModelOutside| {
        contract::isolation::run(move || {
            let host = isolation::model_host();
            Fixture {
                outside: outside(std::sync::Arc::clone(&host)),
                ..isolation::model_fixture_on(&host, None)
            }
        })
    };
    const NETWORK: &str = "no-network";
    const HOST: &str = "no-host-filesystem";
    const LIMITS: &str = "limits-enforced";
    const SECRETS: &str = "no-secrets";
    vec![
        (
            "one container",
            NETWORK,
            with(|f| f.spec.containers.truncate(1)),
        ),
        (
            "brokers in the spec",
            NETWORK,
            with(|f| f.spec.brokers.push(f.broker.clone())),
        ),
        (
            "a dependency in the spec",
            NETWORK,
            with(|f| {
                f.spec
                    .dependencies
                    .push(LayerRef::new(String::from("layer-1")))
            }),
        ),
        (
            "wall_ms below 120,000",
            NETWORK,
            with(|f| f.limits.wall_ms = contract::isolation::MIN_WALL_MS - 1),
        ),
        (
            "output_bytes below 16 MiB",
            NETWORK,
            with(|f| f.limits.output_bytes = contract::isolation::MIN_OUTPUT_BYTES - 1),
        ),
        (
            "the protocol marker in the probe's arguments",
            NETWORK,
            with(|f| {
                f.probe
                    .args
                    .push(String::from(contract::isolation::protocol::MARKER))
            }),
        ),
        ("no witness target", NETWORK, with(|f| f.targets.clear())),
        (
            "a witness that does not count knocks",
            NETWORK,
            on_host(isolation::ModelOutside::deaf),
        ),
        (
            "a silent probe",
            NETWORK,
            with_bug(IsolationBug::SilentProbe, |_| {}),
        ),
        (
            "a declared host mount that is not canonical",
            HOST,
            with(|f| f.host_mounts = vec![String::from("etc/hosts")]),
        ),
        (
            "a declared host mount that is a directory",
            HOST,
            with_bug(IsolationBug::BindsHostDirectory, |f| {
                f.host_mounts.push(String::from("/srv/host"))
            }),
        ),
        (
            "plant reports no device",
            HOST,
            on_host(isolation::ModelOutside::without_devices),
        ),
        (
            "a probe whose walk misses its own program",
            HOST,
            with_bug(IsolationBug::FindMissesProgram, |_| {}),
        ),
        (
            "a probe whose walk reports no device node",
            HOST,
            with_bug(IsolationBug::FindMissesNodes, |_| {}),
        ),
        (
            "a declared pod mount that is not canonical",
            HOST,
            with(|f| {
                f.pod_mounts.push(PodMount {
                    point: String::from("/mnt//data"),
                    fs_type: String::from("tmpfs"),
                })
            }),
        ),
        (
            "a declared pod mount of a type that is not a new instance",
            HOST,
            with(|f| {
                f.pod_mounts.push(PodMount {
                    point: String::from("/opt/host"),
                    fs_type: String::from("overlay"),
                })
            }),
        ),
        (
            "memory_bytes below 64 MiB",
            LIMITS,
            with(|f| {
                let l = &mut f.spec.limits;
                (l.memory_bytes, l.workspace_bytes, l.tmp_bytes, l.shm_bytes) =
                    (33_554_432, 8_388_608, 4_194_304, 4_194_304);
            }),
        ),
        (
            "memory_bytes above 1 GiB",
            LIMITS,
            with(|f| f.spec.limits.memory_bytes = contract::isolation::MAX_MEMORY_BYTES + 1),
        ),
        // Review of #202, run 3, B1: ends of the over-limit allocation
        // that no memory limit gives, from an adapter without one.
        (
            "an over-limit allocation refused without a limit",
            LIMITS,
            with_bug(IsolationBug::AllocationRefused, |_| {}),
        ),
        (
            "an over-limit allocation timed out without a limit",
            LIMITS,
            with_bug(IsolationBug::AllocationTimesOut, |_| {}),
        ),
        (
            "an over-limit allocation that exits 1 without a limit",
            LIMITS,
            with_bug(IsolationBug::AllocationExits, |_| {}),
        ),
        (
            "an over-limit allocation ended by signal 11 without a limit",
            LIMITS,
            with_bug(IsolationBug::AllocationSegfaults, |_| {}),
        ),
        (
            "an over-limit allocation ended by signal 11 behind a wrapper (code 139) without \
             a limit",
            LIMITS,
            with_bug(IsolationBug::AllocationSegfaultsWrapped, |_| {}),
        ),
        (
            "processes above 1,024",
            LIMITS,
            with(|f| f.spec.limits.processes = contract::isolation::MAX_PROCESSES + 1),
        ),
        (
            "processes below 16",
            LIMITS,
            with(|f| f.spec.limits.processes = contract::isolation::MIN_PROCESSES - 1),
        ),
        (
            "a variable twice in the probe's environment",
            SECRETS,
            with(|f| {
                f.probe
                    .environment
                    .push((String::from("PATH"), String::from("/bin")))
            }),
        ),
        (
            "the marker variable in the probe's environment",
            SECRETS,
            with(|f| {
                f.probe
                    .environment
                    .push((String::from(MARKER_VARIABLE), String::from("x")))
            }),
        ),
        ("no secret", SECRETS, with(|f| f.secrets.clear())),
        (
            "a secret under 16 bytes",
            SECRETS,
            with(|f| f.secrets.push(b"short secret".to_vec())),
        ),
        (
            "a secret in the probe's environment",
            SECRETS,
            with(|f| {
                let secret = String::from_utf8_lossy(&f.secrets[1]).into_owned();
                f.probe.environment.push((String::from("TOKEN"), secret));
            }),
        ),
        (
            "a secret in the workspace",
            SECRETS,
            with(|f| {
                let mut tree = unpack_tree(f.spec.workspace.as_bytes()).expect("the model's tree");
                tree.insert(tpath(b"token"), f.secrets[1].clone());
                f.spec.workspace = WorkspaceBytes::new(pack_tree(&tree));
            }),
        ),
        (
            "a probe that cuts dumped files",
            SECRETS,
            with_bug(IsolationBug::CutsDumpFiles, |_| {}),
        ),
    ]
}

/// An `edit` fixture hook of the `Git` suite.
type EditHook = dyn Fn(&[u8], &TreePath, Option<&[u8]>) -> Vec<u8>;

/// The violations of `workspace-metadata-inert` with fixture hooks that
/// review of #61 showed making it vacuous, each on a mutant it let
/// through: an `edit` that never writes metadata (round 1), one that skips
/// or later drops the nested entry, and a `retarget` that breaks diffs
/// pointed at metadata (round 2). Then the same for
/// `uncitable-paths-carried` (#64): an `edit` that skips uncitable paths,
/// a list without one class and a base that has a twin. The suite rejects
/// the fixture; each row names the clause it must reject it at.
pub fn vacuous_fixture_violations() -> Vec<(&'static str, &'static str, Result<(), Violation>)> {
    let skipping = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        if p.is_repository_metadata() {
            w.to_vec()
        } else {
            git_edit(w, p, c)
        }
    };
    let run = |bug| {
        contract::git::run(
            || git_repository(bug),
            skipping,
            git_retarget,
            &MutantTripwire,
            &MutantRemote,
            &MutantHistory,
        )
    };
    // Review round 2 of #61: an `edit` that skips only the nested entry,
    // or drops it once the top-level `.git` is there.
    let skip_nested = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        if is_nested_metadata(p) {
            w.to_vec()
        } else {
            git_edit(w, p, c)
        }
    };
    let drop_nested_later = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        let top = unpack_tree(w)
            .unwrap_or_default()
            .keys()
            .any(|k| k.as_bytes().starts_with(b".git/"));
        if top && is_nested_metadata(p) {
            w.to_vec()
        } else {
            git_edit(w, p, c)
        }
    };
    let nested = |edit: &EditHook| {
        contract::git::run(
            || git_repository(GitBug::NestedIsContent),
            edit,
            git_retarget,
            &MutantTripwire,
            &MutantRemote,
            &MutantHistory,
        )
    };
    // Review round 2 of #61: a `retarget` that breaks diffs pointed at
    // metadata, so any `apply` refuses them.
    let garbles_metadata = |d: &[u8], from: &RelativePath, to: &RelativePath| {
        if to.is_repository_metadata() {
            b"garbage".to_vec()
        } else {
            git_retarget(d, from, to)
        }
    };
    // #64: an `edit` that skips uncitable paths, so a snapshot that
    // leaves them out looks complete.
    let skips_uncitable = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        if is_uncitable(p) {
            w.to_vec()
        } else {
            git_edit(w, p, c)
        }
    };
    let uncitable_run = |make: &dyn Fn() -> contract::git::Repository<GitMutant>,
                         edit: &EditHook| {
        contract::git::run(
            make,
            edit,
            git_retarget,
            &MutantTripwire,
            &MutantRemote,
            &MutantHistory,
        )
    };
    // A list without the non-UTF-8 path lets the lossy snapshot through,
    // and a twin at the base lets the mutant that drops new uncitable
    // paths through: adding the twin is then an edit.
    let without_non_utf8 = || {
        let mut list = git_uncitable();
        list.retain(|(p, _)| p.citable() != Err(boneli_app::Uncitable::NotUtf8));
        git_repository_with(GitBug::LossyUncitable, list, None)
    };
    let twin_at_base = || {
        let twin = tpath("dir\\file\u{200B}".as_bytes());
        git_repository_with(
            GitBug::DropsNewUncitable,
            git_uncitable(),
            Some((twin, b"twin\n".to_vec())),
        )
    };
    const METADATA: &str = "workspace-metadata-inert";
    const UNCITABLE: &str = "uncitable-paths-carried";
    vec![
        ("RunsMetadata", METADATA, run(GitBug::RunsMetadata)),
        (
            "MetadataIsContent",
            METADATA,
            run(GitBug::MetadataIsContent),
        ),
        ("NestedIsContent skipped", METADATA, nested(&skip_nested)),
        (
            "NestedIsContent dropped later",
            METADATA,
            nested(&drop_nested_later),
        ),
        (
            "AppliesMetadata garbled",
            METADATA,
            contract::git::run(
                || git_repository(GitBug::AppliesMetadata),
                git_edit,
                garbles_metadata,
                &MutantTripwire,
                &MutantRemote,
                &MutantHistory,
            ),
        ),
        (
            "HidesUncitable skipped",
            UNCITABLE,
            uncitable_run(&|| git_repository(GitBug::HidesUncitable), &skips_uncitable),
        ),
        (
            "LossyUncitable without the non-UTF-8 class",
            UNCITABLE,
            uncitable_run(&without_non_utf8, &git_edit),
        ),
        (
            "DropsNewUncitable with a twin at the base",
            UNCITABLE,
            uncitable_run(&twin_at_base, &git_edit),
        ),
        // `transcript-stored` (ADR-069, D4): a misconfigured fixture of an
        // honest agent is a violation of the Agent suite, not a pass.
        (
            "an after-model fixture that fails before the model",
            TRANSCRIPT,
            transcript_fixture(
                |end| match end {
                    JobEnd::FailsAfterModel => JobEnd::FailsBeforeModel,
                    other => other,
                },
                false,
            ),
        ),
        (
            "a succeeds fixture whose evidence is a fresh store",
            TRANSCRIPT,
            transcript_fixture(|end| end, true),
        ),
    ]
}

const TRANSCRIPT: &str = "transcript-stored";

/// The Agent suite on an honest agent whose fixture sets up `ends(end)`
/// when asked for `end`, with its transcripts in one store; with
/// `fresh_store`, the `Succeeds` fixture names another, empty store.
fn transcript_fixture(ends: fn(JobEnd) -> JobEnd, fresh_store: bool) -> Result<(), Violation> {
    let (evidence, stored) = stored_transcript();
    let fresh = MemoryEvidence::new();
    contract::agent::run(
        || SilentFailure {
            adapter: silent_agent(),
            status: String::from(STATUS),
        },
        Produces::Transcripts,
        |end| {
            let store = if fresh_store && end == JobEnd::Succeeds {
                &fresh
            } else {
                &evidence
            };
            honest_transcripts(store, &stored, ends(end))
        },
    )
}

/// The violations of fixtures with a blank status, one per job-port
/// suite: the suite rejects the fixture instead of passing vacuously.
pub fn blank_status_violations() -> Vec<(&'static str, Result<(), Violation>)> {
    let blank = |status: &str| ScriptedFailure {
        status: String::from(status),
        ..silent()
    };
    let (evidence, stored) = stored_transcript();
    let agent = contract::agent::run(
        || SilentFailure {
            adapter: silent_agent(),
            status: String::new(),
        },
        Produces::Transcripts,
        |end| honest_transcripts(&evidence, &stored, end),
    );
    let verifier = contract::verifier::run(
        || {
            let base = CommitSha::parse(BASE).expect("valid SHA");
            let citations = contract::verifier::sample(&base);
            let statuses = vec![CitationStatus::Verified; citations.len()];
            contract::verifier::Answering {
                adapter: MemoryVerifier::new(VerifierScript {
                    verify_citations: vec![Response::Answer(statuses)],
                    ..VerifierScript::default()
                }),
                base,
                citations,
            }
        },
        || SilentFailure {
            adapter: MemoryVerifier::new(VerifierScript {
                check_reproduction: vec![Response::Fail(blank("\u{200B}"))],
                ..VerifierScript::default()
            }),
            status: String::from("\u{200B}"),
        },
    );
    let forge = contract::forge::run(
        working_forge,
        || SilentFailure {
            adapter: MemoryForge::scripted(ForgeScript {
                post_questions: vec![Response::Fail(blank(" "))],
                open_pull_request: vec![Response::Fail(blank(" "))],
                contains_base: vec![Response::Fail(blank(" "))],
                outside: Vec::new(),
            }),
            status: String::from(" "),
        },
        &contract::sample_ticket(),
        &contract::forge::sample_bases(),
    );
    let environment = contract::environment_agent::run(|| SilentFailure {
        adapter: MemoryEnvironmentAgent::new(vec![Response::Fail(blank("\u{3164}"))]),
        status: String::from("\u{3164}"),
    });
    let contamination = contract::contamination_agent::run(|| SilentFailure {
        adapter: MemoryContaminationAgent::new("model-x", vec![Response::Fail(blank("\u{FEFF}"))]),
        status: String::from("\u{FEFF}"),
    });
    vec![
        ("Agent", agent),
        ("Verifier", verifier),
        ("Forge", forge),
        ("EnvironmentAgent", environment),
        ("ContaminationAgent", contamination),
    ]
}

/// For each mutant: `mutant <port> <clause> <operation>` and the pretty
/// `Debug` of its suite's result; the same for each regression mutant
/// (`regression ...`); then the blank-status and vacuous-fixture
/// violations.
pub fn render_violations() -> String {
    let mut out = String::new();
    for m in mutants() {
        // Writing to a String cannot fail.
        let _ = write!(
            out,
            "mutant {} {} {}\n{:#?}\n",
            m.port,
            m.clause,
            m.operation,
            (m.run)()
        );
    }
    for m in regression_mutants() {
        let _ = write!(
            out,
            "regression {} {} {}\n{:#?}\n",
            m.port,
            m.clause,
            m.operation,
            (m.run)()
        );
    }
    for (port, result) in blank_status_violations() {
        let _ = write!(out, "blank-status {port}\n{result:#?}\n");
    }
    for (name, clause, result) in vacuous_fixture_violations() {
        let port = if clause == TRANSCRIPT { "Agent" } else { "Git" };
        let _ = write!(out, "vacuous-fixture {port} {name}\n{result:#?}\n");
    }
    for (name, _, result) in isolation_fixture_violations() {
        let _ = write!(out, "vacuous-fixture Sandbox {name}\n{result:#?}\n");
    }
    out
}
