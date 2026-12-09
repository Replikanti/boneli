//! [`MemoryEventStore`] and [`MemoryBuildStore`]: the `EventStore` and
//! `BuildStore` ports in memory.

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{BuildLog, BuildStart, BuildStore, EventStore, RunLog, RunStart, StoreError};
use boneli_domain::{BuildEvent, BuildId, RunEvent, RunId};

use crate::lock;

/// An `EventStore` on a `BTreeMap` from run id to log. Any id is held in
/// isolation, so no id is invalid here.
#[derive(Debug, Default)]
pub struct MemoryEventStore {
    logs: Mutex<BTreeMap<RunId, RunLog>>,
}

impl MemoryEventStore {
    /// An empty store.
    pub fn new() -> MemoryEventStore {
        MemoryEventStore::default()
    }

    /// Every log, in `RunId` order.
    pub fn logs(&self) -> Vec<(RunId, RunLog)> {
        lock(&self.logs)
            .iter()
            .map(|(id, log)| (id.clone(), log.clone()))
            .collect()
    }
}

impl EventStore for MemoryEventStore {
    fn create(&self, id: &RunId, start: &RunStart) -> Result<(), StoreError> {
        let mut logs = lock(&self.logs);
        if logs.contains_key(id) {
            return Err(StoreError::AlreadyExists);
        }
        let log = RunLog {
            start: start.clone(),
            events: Vec::new(),
        };
        logs.insert(id.clone(), log);
        Ok(())
    }

    fn append(&self, id: &RunId, event: &RunEvent) -> Result<(), StoreError> {
        match lock(&self.logs).get_mut(id) {
            Some(log) => {
                log.events.push(event.clone());
                Ok(())
            }
            None => Err(StoreError::UnknownRun),
        }
    }

    fn load(&self, id: &RunId) -> Result<RunLog, StoreError> {
        lock(&self.logs)
            .get(id)
            .cloned()
            .ok_or(StoreError::UnknownRun)
    }
}

/// A `BuildStore` on a `BTreeMap` from build id to log, as
/// [`MemoryEventStore`] keeps runs.
#[derive(Debug, Default)]
pub struct MemoryBuildStore {
    logs: Mutex<BTreeMap<BuildId, BuildLog>>,
}

impl MemoryBuildStore {
    /// An empty store.
    pub fn new() -> MemoryBuildStore {
        MemoryBuildStore::default()
    }

    /// Every log, in `BuildId` order.
    pub fn logs(&self) -> Vec<(BuildId, BuildLog)> {
        lock(&self.logs)
            .iter()
            .map(|(id, log)| (id.clone(), log.clone()))
            .collect()
    }
}

impl BuildStore for MemoryBuildStore {
    fn create(&self, id: &BuildId, start: &BuildStart) -> Result<(), StoreError> {
        let mut logs = lock(&self.logs);
        if logs.contains_key(id) {
            return Err(StoreError::AlreadyExists);
        }
        let log = BuildLog {
            start: start.clone(),
            events: Vec::new(),
        };
        logs.insert(id.clone(), log);
        Ok(())
    }

    fn append(&self, id: &BuildId, event: &BuildEvent) -> Result<(), StoreError> {
        match lock(&self.logs).get_mut(id) {
            Some(log) => {
                log.events.push(event.clone());
                Ok(())
            }
            None => Err(StoreError::UnknownRun),
        }
    }

    fn load(&self, id: &BuildId) -> Result<BuildLog, StoreError> {
        lock(&self.logs)
            .get(id)
            .cloned()
            .ok_or(StoreError::UnknownRun)
    }
}
