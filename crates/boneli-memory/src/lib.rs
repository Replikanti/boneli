//! In-memory adapters of the Boneli ports (ADR-004, D2).
//!
//! One adapter crate holds the in-memory adapter of every port: there is no
//! dependency, `unsafe` or I/O boundary between them that separate crates
//! would protect, and every consumer needs several. The job adapters
//! ([`MemoryAgent`], [`MemoryVerifier`], [`MemoryForge`],
//! [`MemoryEnvironmentAgent`], [`MemoryContaminationAgent`]) answer from a
//! script of plain data and record every request (a scripted failure
//! carries the transcript it names, ADR-069); the stores keep their
//! data in a `BTreeMap`. [`MemorySandbox`] runs scripted [`Program`]s in a
//! workspace map per sandbox, [`MemoryGit`] holds fixed commits and has its
//! own snapshot and diff formats ([`pack_tree`]), [`MemoryImageStore`] a
//! fixed set of images, and [`MemoryDataSnapshot`] databases as lists of
//! rows; [`MemoryReplica`] serves scripted test reports and keeps one copy
//! of the data per run; [`MemoryEgress`] counts the connections a test
//! makes through a session and [`MemoryBuildStore`] keeps build logs;
//! [`MemoryCases`] keeps benchmark cases as their authors wrote them and
//! applies the case rules on every read (ADR-100, D5).
//! Each adapter passes its port's contract suite in
//! `boneli_app::contract` (`tests/contract.rs`; the `Evidence` suite in the
//! unit tests of `src/evidence.rs`), and the mutant table of
//! `boneli-replay-check` shows that every clause of those suites can fail.
//!
//! State sits behind a `std::sync::Mutex`, so the adapters are `Sync` and a
//! root can share them across threads. A poisoned lock is recovered with
//! `PoisonError::into_inner` (ADR-004, D8): every critical section is one
//! push, pop, insert or increment, which a panic cannot leave half done.
#![doc(test(attr(forbid(unsafe_code))))]

mod agent;
mod cases;
mod clock;
mod contamination;
mod data;
mod egress;
mod environment;
mod evidence;
mod forge;
mod git;
mod image;
mod replica;
mod sandbox;
mod store;
mod tally;
mod verifier;

use std::sync::{Mutex, MutexGuard, PoisonError};

use boneli_app::JobFailure;
use boneli_domain::Transcript;

pub use agent::{AgentRequest, AgentScript, MemoryAgent};
pub use cases::{MemoryCase, MemoryCases};
pub use clock::{SequentialIds, StepClock};
pub use contamination::MemoryContaminationAgent;
pub use data::MemoryDataSnapshot;
pub use egress::MemoryEgress;
pub use environment::MemoryEnvironmentAgent;
pub use evidence::MemoryEvidence;
pub use forge::{ForgeRequest, ForgeScript, MemoryForge};
pub use git::{
    GitCommit, MemoryGit, Tree, pack_diff, pack_tree, tree_changes, tree_patch, unpack_tree,
};
pub use image::MemoryImageStore;
pub use replica::{
    GuardGaps, MEMORY_BROKEN_EXIT, MEMORY_FAILURE_EXIT, MemoryReplica, Pipeline, Racy,
    ReplicaScript, Rerun, ScratchReset, ScratchRun, ScriptCheck, ScriptScratch, SetupCopy, Surface,
    UnhandledShape, script_command,
};
pub use sandbox::{MemorySandbox, Program, WORKSPACE, Write};
pub use store::{MemoryBuildStore, MemoryEventStore};
pub use tally::{MemoryTally, MemoryTallyHold};
pub use verifier::{MemoryVerifier, VerifierRequest, VerifierScript};

/// A scripted job failure: what [`JobFailure::new`] gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptedFailure {
    /// The job's error output.
    pub error_output: String,
    /// The job's status, for example `exit status 3`.
    pub status: String,
    /// What the job cost before it failed, in micro-USD.
    pub cost_micro_usd: u64,
    /// The transcript the failure names (ADR-069): `NotRun` for a job that
    /// failed before its model, and for every verifier and forge failure.
    pub transcript: Transcript,
}

impl ScriptedFailure {
    /// The failure as the port reports it, naming the scripted transcript.
    pub fn to_failure(&self) -> JobFailure {
        JobFailure::new(&self.error_output, &self.status, self.cost_micro_usd)
            .with_transcript(self.transcript.clone())
    }
}

/// One scripted answer of a job adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response<T> {
    /// The operation succeeds with this value.
    Answer(T),
    /// The operation fails.
    Fail(ScriptedFailure),
}

/// The answer when an operation's script is used up: a failure that names
/// the operation, never a panic, and no transcript (`NotRun`): no model
/// ran.
fn exhausted(operation: &str) -> JobFailure {
    JobFailure::new(&format!("no scripted response for {operation}"), "", 0)
}

/// Pops the next scripted response of an operation and turns it into the
/// port's result.
fn next<T>(
    queue: &Mutex<std::collections::VecDeque<Response<T>>>,
    operation: &str,
) -> Result<T, JobFailure> {
    match lock(queue).pop_front() {
        Some(Response::Answer(value)) => Ok(value),
        Some(Response::Fail(failure)) => Err(failure.to_failure()),
        None => Err(exhausted(operation)),
    }
}

/// Locks a mutex, recovering a poisoned one (ADR-004, D8).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
