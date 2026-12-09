//! [`MemoryTally`]: the `Tally` port in memory.

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{
    Broker, BrokerName, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES, TALLY_BROKER, Tally, TallyError,
    TallyRecord, TallySession, TallySessionId,
};

use crate::lock;

/// A `Tally` that keeps its sessions in a map. A connection is made by
/// [`MemoryTally::send`], with the session's socket path, as a pod would
/// reach it; the bytes are split at `\n` and kept under the port's bounds.
#[derive(Debug, Default)]
pub struct MemoryTally {
    sessions: Mutex<BTreeMap<String, (TallySessionId, TallyRecord)>>,
    opened: Mutex<u64>,
}

impl MemoryTally {
    /// No session open.
    pub fn new() -> MemoryTally {
        MemoryTally::default()
    }

    /// One connection to the broker socket `socket` carrying `bytes`. A
    /// socket of no open session sees nothing, as a connect to a closed
    /// socket fails.
    pub fn send_to(&self, socket: &str, bytes: &[u8]) {
        let mut sessions = lock(&self.sessions);
        let Some((_, record)) = sessions.get_mut(socket) else {
            return;
        };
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

    /// One connection to `session`'s broker carrying `bytes`.
    pub fn send(&self, session: &TallySession, bytes: &[u8]) {
        self.send_to(&session.broker.socket, bytes);
    }

    /// The handles of the sessions open now.
    pub fn open_sessions(&self) -> Vec<TallySessionId> {
        lock(&self.sessions)
            .values()
            .map(|(id, _)| id.clone())
            .collect()
    }
}

impl Tally for MemoryTally {
    fn open(&self) -> Result<TallySession, TallyError> {
        let n = {
            let mut opened = lock(&self.opened);
            *opened += 1;
            *opened
        };
        let id = TallySessionId::new(format!("tally-{n}"));
        let name = BrokerName::parse(TALLY_BROKER).map_err(|e| TallyError::Failed {
            detail: format!("broker name: {e}"),
        })?;
        let socket = format!("/memory/tally/{}.sock", id.as_str());
        let record = TallyRecord {
            lines: Vec::new(),
            complete: true,
        };
        lock(&self.sessions).insert(socket.clone(), (id.clone(), record));
        Ok(TallySession {
            id,
            broker: Broker { name, socket },
        })
    }

    fn close(&self, session: &TallySession) -> Result<TallyRecord, TallyError> {
        let mut sessions = lock(&self.sessions);
        match sessions.get(&session.broker.socket) {
            Some((id, _)) if *id == session.id => {}
            _ => return Err(TallyError::UnknownSession),
        }
        sessions
            .remove(&session.broker.socket)
            .map(|(_, record)| record)
            .ok_or(TallyError::UnknownSession)
    }
}
