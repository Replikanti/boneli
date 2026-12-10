//! [`MemoryTally`]: the `Tally` port in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boneli_app::{
    Broker, BrokerName, MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES, TALLY_BROKER,
    Tally, TallyError, TallyRecord, TallySession, TallySessionId,
};

use crate::lock;

/// One open session: its handle, what it kept and the connections it
/// holds open now.
#[derive(Debug)]
struct Open {
    id: TallySessionId,
    record: TallyRecord,
    held: BTreeSet<u64>,
}

#[derive(Debug, Default)]
struct State {
    sessions: BTreeMap<String, Open>,
    opened: u64,
    connections: u64,
}

/// A `Tally` that keeps its sessions in a map. A connection that writes
/// and ends is made by [`MemoryTally::send`], one that stays open by
/// [`MemoryTally::hold`], with the session's socket path, as a pod would
/// reach it; the bytes are split at `\n` and kept under the port's bounds.
/// A connection still held at `close` makes the record incomplete at
/// once: in memory no writer can end it during the wait.
#[derive(Debug, Default)]
pub struct MemoryTally {
    state: Arc<Mutex<State>>,
}

/// A connection [`MemoryTally::hold`] keeps open; dropping it ends it.
#[derive(Debug)]
pub struct MemoryTallyHold {
    state: Arc<Mutex<State>>,
    socket: String,
    connection: Option<u64>,
}

impl Drop for MemoryTallyHold {
    fn drop(&mut self) {
        if let Some(n) = self.connection
            && let Some(open) = lock(&self.state).sessions.get_mut(&self.socket)
        {
            open.held.remove(&n);
        }
    }
}

impl MemoryTally {
    /// No session open.
    pub fn new() -> MemoryTally {
        MemoryTally::default()
    }

    /// One connection to the broker socket `socket` carrying `bytes`,
    /// then ended. A socket of no open session sees nothing, as a connect
    /// to a closed socket fails; a connection over
    /// [`MAX_TALLY_CONNECTIONS`] is refused and makes the record
    /// incomplete.
    pub fn send_to(&self, socket: &str, bytes: &[u8]) {
        let mut state = lock(&self.state);
        let Some(open) = state.sessions.get_mut(socket) else {
            return;
        };
        if open.held.len() >= MAX_TALLY_CONNECTIONS {
            open.record.complete = false;
            return;
        }
        let record = &mut open.record;
        let mut parts: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
        // The empty piece after a final `\n` is no line.
        if parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
        for part in parts {
            let line = std::str::from_utf8(part).ok();
            match line {
                Some(line)
                    if line.len() <= MAX_TALLY_LINE_BYTES
                        && record.lines.len() < MAX_TALLY_LINES =>
                {
                    record.lines.push(line.to_owned());
                }
                _ => record.complete = false,
            }
        }
    }

    /// One connection to `session`'s broker carrying `bytes`, then ended.
    pub fn send(&self, session: &TallySession, bytes: &[u8]) {
        self.send_to(&session.broker.socket, bytes);
    }

    /// One connection to `session`'s broker that writes nothing and stays
    /// open until the hold is dropped. Over [`MAX_TALLY_CONNECTIONS`] it
    /// is refused at once, and the record is incomplete.
    pub fn hold(&self, session: &TallySession) -> MemoryTallyHold {
        let mut state = lock(&self.state);
        state.connections += 1;
        let n = state.connections;
        let socket = session.broker.socket.clone();
        let connection = match state.sessions.get_mut(&socket) {
            Some(open) if open.held.len() < MAX_TALLY_CONNECTIONS => {
                open.held.insert(n);
                Some(n)
            }
            Some(open) => {
                open.record.complete = false;
                None
            }
            None => None,
        };
        MemoryTallyHold {
            state: Arc::clone(&self.state),
            socket,
            connection,
        }
    }

    /// Ends every connection `session` holds open, as peers that hung up
    /// would.
    pub fn end_connections(&self, session: &TallySession) {
        if let Some(open) = lock(&self.state).sessions.get_mut(&session.broker.socket) {
            open.held.clear();
        }
    }

    /// The connections `session` holds open now.
    pub fn held(&self, session: &TallySession) -> usize {
        lock(&self.state)
            .sessions
            .get(&session.broker.socket)
            .map_or(0, |open| open.held.len())
    }

    /// The connections every session holds open now.
    pub fn held_connections(&self) -> usize {
        lock(&self.state)
            .sessions
            .values()
            .map(|open| open.held.len())
            .sum()
    }

    /// The handles of the sessions open now.
    pub fn open_sessions(&self) -> Vec<TallySessionId> {
        lock(&self.state)
            .sessions
            .values()
            .map(|open| open.id.clone())
            .collect()
    }
}

impl Tally for MemoryTally {
    fn open(&self) -> Result<TallySession, TallyError> {
        let mut state = lock(&self.state);
        state.opened += 1;
        let id = TallySessionId::new(format!("tally-{}", state.opened));
        let name = BrokerName::parse(TALLY_BROKER).map_err(|e| TallyError::Failed {
            detail: format!("broker name: {e}"),
        })?;
        let socket = format!("/memory/tally/{}.sock", id.as_str());
        let record = TallyRecord {
            lines: Vec::new(),
            complete: true,
        };
        state.sessions.insert(
            socket.clone(),
            Open {
                id: id.clone(),
                record,
                held: BTreeSet::new(),
            },
        );
        Ok(TallySession {
            id,
            broker: Broker { name, socket },
        })
    }

    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let mut state = lock(&self.state);
        match state.sessions.get(&session.broker.socket) {
            Some(open) if open.id == session.id => {}
            _ => return Err(TallyError::UnknownSession),
        }
        let open = state
            .sessions
            .remove(&session.broker.socket)
            .ok_or(TallyError::UnknownSession)?;
        let mut record = open.record;
        record.complete &= open.held.is_empty();
        Ok(record)
    }
}
