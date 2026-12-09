//! The `BuildStore` port and build replay (ADR-072, D8).
//!
//! Every environment build has an append-only log, as every run has
//! (ADR-004, D1): how it started and the events it accepted, in order.
//! Replaying the log through `Build::handle` gives the build back. The
//! errors are the event store's [`StoreError`], read with "build" for
//! "run": a file store holds both under the same rules (ADR-072, D10).

use alloc::vec::Vec;

use boneli_domain::{Build, BuildBudget, BuildCommand, BuildEvent, BuildId, DomainError};

use crate::store::StoreError;

/// How a build started: what `Build::new` took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildStart {
    /// The build's limits.
    pub limits: BuildBudget,
}

/// A build's stored log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildLog {
    /// How the build started.
    pub start: BuildStart,
    /// The events the build accepted, in order.
    pub events: Vec<BuildEvent>,
}

/// The append-only log of every build.
pub trait BuildStore {
    /// Creates the log of a new build.
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError>;

    /// Appends one accepted event to a build's log. Appending the same
    /// event twice keeps both copies.
    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError>;

    /// The build's log as stored.
    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError>;
}

/// Replays a stored log: `Build::new` with the logged limits, then every
/// event through `Build::handle`. Returns the build and every command it
/// emitted, in order, or the first error.
pub fn replay_build(
    id: &BuildId,
    log: &BuildLog,
) -> Result<(Build, Vec<BuildCommand>), DomainError> {
    let mut build = Build::new(id.clone(), log.start.limits)?;
    let mut commands = Vec::new();
    for event in &log.events {
        let (next, more) = build.handle(event.clone())?;
        build = next;
        commands.extend(more);
    }
    Ok((build, commands))
}
